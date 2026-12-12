#!/usr/bin/env python3
import argparse
import csv
import json

from collections import defaultdict
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]


DISPLAY = {
    "claude_opus_4_6": "Claude Opus 4.6",
    "claude_opus_5_5": "Claude Opus 5.5",
    "qwen3_coder_30b": "Qwen3-Coder 30B",
    "qwen3_5_9b": "Qwen3.5 9B",
    "gpt_oss_20b": "GPT-OSS 20B",
    "gemma_4_12b": "Gemma 4 12B",
    "gemma_4_e2b": "Gemma 4 E2B",
    "ministral_3_8b": "Ministral 3 8B",
    "codegemma_7b": "CodeGemma 7B",
    "mistral_7b_instruct": "Mistral 7B Instruct",
    "gemma_7b": "Gemma 7B",
    "codellama_7b_instruct": "CodeLlama 7B Instruct",
    "gemma_2b": "Gemma 2B",
}


ORDER = [
    "Claude Opus 5.5",
    "Claude Opus 4.6",
    "GPT-OSS 20B",
    "Gemma 4 12B",
    "Qwen3-Coder 30B",
    "Qwen3.5 9B",
    "CodeGemma 7B",
    "Ministral 3 8B",
    "Mistral 7B Instruct",
    "Gemma 4 E2B",
    "Gemma 7B",
    "CodeLlama 7B Instruct",
    "Gemma 2B",
]


def esc(s):
    return (
        str(s)
        .replace("&", r"\&")
        .replace("_", r"\_")
        .replace("#", r"\#")
    )


def pct(n, d):
    return 100.0 * n / d if d else 0.0


def load_manifest(path):
    meta = {}
    pairs = defaultdict(list)

    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue

            r = json.loads(line)

            sid = str(r["id"])
            y = int(r["label"])
            lang = str(r.get("language"))
            cwe = str(r.get("cwe"))

            pair_id = r.get("pair_id")
            if pair_id is None:
                pair_id = sid.rsplit("::", 1)[0]

            key = (lang, cwe, str(pair_id))

            meta[sid] = (key, y)
            pairs[key].append((sid, y))

    # Keep only complete vulnerable/fixed binary pairs.
    complete = {}
    for key, rows in pairs.items():
        if len(rows) == 2 and {y for _, y in rows} == {0, 1}:
            complete[key] = rows

    return meta, complete


def load_preds(path):
    preds = {}
    model_raw = None

    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue

            r = json.loads(line)

            sid = str(r.get("id"))

            if model_raw is None:
                model_raw = r.get("model")

            pred = r.get("pred")
            preds[sid] = pred if pred in ("YES", "NO") else None

    return model_raw, preds


def classify_pairs(complete_pairs, preds):
    out = {
        "correct": 0,
        "both_yes": 0,
        "both_no": 0,
        "reversed": 0,
        "invalid": 0,
        "missing": 0,
    }

    for _, rows in complete_pairs.items():
        vuln_id = next(sid for sid, y in rows if y == 1)
        safe_id = next(sid for sid, y in rows if y == 0)

        if vuln_id not in preds or safe_id not in preds:
            out["missing"] += 1
            continue

        pv = preds[vuln_id]
        ps = preds[safe_id]

        if pv is None or ps is None:
            out["invalid"] += 1
        elif pv == "YES" and ps == "NO":
            out["correct"] += 1
        elif pv == "YES" and ps == "YES":
            out["both_yes"] += 1
        elif pv == "NO" and ps == "NO":
            out["both_no"] += 1
        elif pv == "NO" and ps == "YES":
            out["reversed"] += 1
        else:
            raise RuntimeError((pv, ps))

    out["pairs"] = len(complete_pairs)

    out["accounted"] = sum(
        out[k]
        for k in (
            "correct",
            "both_yes",
            "both_no",
            "reversed",
            "invalid",
            "missing",
        )
    )

    return out


def main():
    ap = argparse.ArgumentParser()

    ap.add_argument(
        "--manifest",
        default=str(
            REPO_ROOT
            / "dataset"
            / "juliet_paired_sanitized.jsonl"
        ),
    )

    ap.add_argument(
        "--predictions_dir",
        default=str(
            REPO_ROOT
            / "predictions"
            / "llm"
        ),
    )

    ap.add_argument(
        "--output",
        default=str(
            REPO_ROOT
            / "results"
            / "tables"
            / "table_pairs_all_models.tex"
        ),
    )

    ap.add_argument(
        "--csv",
        default=str(
            REPO_ROOT
            / "results"
            / "tables"
            / "table_pairs_all_models.csv"
        ),
    )

    args = ap.parse_args()

    _, complete = load_manifest(args.manifest)

    expected_pairs = len(complete)

    print(f"Complete pairs in manifest: {expected_pairs:,}")

    pred_dir = Path(args.predictions_dir)

    files = sorted(pred_dir.glob("*.jsonl"))

    if not files:
        raise SystemExit(
            f"No prediction JSONL files found in {pred_dir}"
        )

    rows = []
    seen_names = set()

    for path in files:
        raw_model, preds = load_preds(path)

        # Standardized release filename is the canonical model ID.
        model_id = path.stem

        name = DISPLAY.get(model_id)

        if name is None:
            print(
                f"WARNING: unrecognized prediction file: {path.name} "
                f"(model field={raw_model!r})"
            )
            continue

        if name in seen_names:
            print(f"WARNING: duplicate model skipped: {name}")
            continue

        seen_names.add(name)

        stats = classify_pairs(complete, preds)

        stats["model"] = name
        stats["model_id"] = model_id
        stats["path"] = str(path.relative_to(REPO_ROOT))

        rows.append(stats)

        print(
            f"{name:24} "
            f"pairs={stats['pairs']:,} "
            f"correct={stats['correct']:,} "
            f"bothYES={stats['both_yes']:,} "
            f"bothNO={stats['both_no']:,} "
            f"reversed={stats['reversed']:,} "
            f"invalid={stats['invalid']:,} "
            f"missing={stats['missing']:,}"
        )

    order_idx = {m: i for i, m in enumerate(ORDER)}
    rows.sort(
        key=lambda r: order_idx.get(r["model"], 999)
    )

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)

    lines = [
        r"\begin{table*}[t]",
        r"\centering",
        (
            rf"\caption{{Matched-pair outcomes "
            rf"(percent of {expected_pairs:,} complete pairs per model). "
            rf"Independent uniform binary predictions have expected "
            rf"joint correctness of 25\%.}}"
        ),
        r"\label{tab:pairs}",
        r"\small",
        r"\setlength{\tabcolsep}{4pt}",
        r"\begin{tabular}{lrrrrr}",
        r"\hline",
        (
            r"Model & Correct & Both YES & Both NO & "
            r"Reversed & Invalid \\"
        ),
        r"\hline",
    ]

    for r in rows:
        d = r["pairs"]

        lines.append(
            f"{esc(r['model'])} & "
            f"{pct(r['correct'], d):.2f} & "
            f"{pct(r['both_yes'], d):.2f} & "
            f"{pct(r['both_no'], d):.2f} & "
            f"{pct(r['reversed'], d):.2f} & "
            f"{pct(r['invalid'], d):.2f} \\\\"
        )

    lines += [
        r"\hline",
        r"\end{tabular}",
        r"\end{table*}",
    ]

    out.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )

    csv_path = Path(args.csv)
    csv_path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "model_id",
        "model",
        "pairs",
        "accounted",
        "correct",
        "both_yes",
        "both_no",
        "reversed",
        "invalid",
        "missing",
        "correct_pct",
        "both_yes_pct",
        "both_no_pct",
        "reversed_pct",
        "invalid_pct",
        "path",
    ]

    with csv_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as f:
        writer = csv.DictWriter(
            f,
            fieldnames=fieldnames,
        )

        writer.writeheader()

        for r in rows:
            d = r["pairs"]

            writer.writerow({
                **r,
                "correct_pct": pct(r["correct"], d),
                "both_yes_pct": pct(r["both_yes"], d),
                "both_no_pct": pct(r["both_no"], d),
                "reversed_pct": pct(r["reversed"], d),
                "invalid_pct": pct(r["invalid"], d),
            })

    print(f"\nWrote: {out}")
    print(f"Wrote: {csv_path}")

    missing_models = [
        m
        for m in ORDER
        if m not in seen_names
    ]

    if missing_models:
        print("\nWARNING: expected models not found:")
        for model in missing_models:
            print(f"  - {model}")


if __name__ == "__main__":
    main()