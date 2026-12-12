#!/usr/bin/env python3
import argparse
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

DISPLAY = {
    "claude_opus_5_5": "Claude Opus 5.5",
    "claude_opus_4_6": "Claude Opus 4.6",
    "gpt_oss_20b": "GPT-OSS 20B",
    "gemma_4_12b": "Gemma 4 12B",
    "qwen3_coder_30b": "Qwen3-Coder 30B",
    "qwen3_5_9b": "Qwen3.5 9B",
    "codegemma_7b": "CodeGemma 7B",
    "ministral_3_8b": "Ministral 3 8B",
    "mistral_7b_instruct": "Mistral 7B Instruct",
    "gemma_4_e2b": "Gemma 4 E2B",
    "gemma_7b": "Gemma 7B",
    "codellama_7b_instruct": "CodeLlama 7B Instruct",
    "gemma_2b": "Gemma 2B",
    "semgrep_security_audit": "Semgrep",
    "cppcheck_warning": "Cppcheck",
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

STATIC = ["Semgrep", "Cppcheck"]


def esc(s):
    return (
        str(s)
        .replace("&", r"\&")
        .replace("%", r"\%")
        .replace("_", r"\_")
        .replace("#", r"\#")
    )


def pct(v):
    return "--" if v is None else f"{100 * float(v):.2f}\\%"


def integer(v):
    return "--" if v is None else f"{int(v):,}"


def load_score(path):
    j = json.loads(path.read_text(encoding="utf-8"))

    model_id = path.stem
    name = DISPLAY.get(model_id)

    if name is None:
        return None

    ov = j.get("overall", {})
    counts = j.get("counts", {})

    return {
        "model_id": model_id,
        "name": name,
        "n": ov.get("n"),
        "invalid": counts.get("invalid_pred", 0),
        "accuracy": ov.get("accuracy"),
        "precision": ov.get("precision"),
        "recall": ov.get("recall"),
        "f1": ov.get("f1"),
        "by_language": j.get("by_language", {}) or {},
        "report": j,
    }


def collect(dirs):
    scores = {}

    for directory in dirs:
        directory = Path(directory)

        if not directory.exists():
            continue

        for path in sorted(directory.glob("*.json")):
            record = load_score(path)

            if record is None:
                print(f"WARNING: skipping unrecognized score file: {path.name}")
                continue

            scores[record["name"]] = record

    return scores


def write_table(path, caption, label, headers, rows, wide=True):
    env = "table*" if wide else "table"

    lines = [
        fr"\begin{{{env}}}[t]",
        r"\centering",
        fr"\caption{{{caption}}}",
        fr"\label{{tab:{label}}}",
        r"\small",
        r"\begin{tabular}{l" + "r" * (len(headers) - 1) + "}",
        r"\toprule",
        " & ".join(headers) + r" \\",
        r"\midrule",
    ]

    lines += [" & ".join(row) + r" \\" for row in rows]

    lines += [
        r"\bottomrule",
        r"\end{tabular}",
        fr"\end{{{env}}}",
    ]

    path.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )


def main():
    ap = argparse.ArgumentParser()

    ap.add_argument(
        "--score_dirs",
        nargs="+",
        required=True,
    )

    ap.add_argument(
        "--output",
        default=str(REPO_ROOT / "results" / "tables"),
    )

    args = ap.parse_args()

    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)

    scores = collect(args.score_dirs)

    llms = [
        scores[name]
        for name in ORDER
        if name in scores
    ]

    static = [
        scores[name]
        for name in STATIC
        if name in scores
    ]

    rows = [
        [
            esc(r["name"]),
            integer(r["n"]),
            integer(r["invalid"]),
            pct(r["accuracy"]),
            pct(r["precision"]),
            pct(r["recall"]),
            pct(r["f1"]),
        ]
        for r in llms
    ]

    write_table(
        out / "table_overall_llms.tex",
        (
            "Conservative vulnerability-triage performance on the "
            "sanitized matched Juliet benchmark. Invalid or unparseable "
            "LLM outputs are treated as positive vulnerability findings."
        ),
        "overall_results",
        [
            "Model",
            "$N$",
            "Invalid",
            "Accuracy",
            "Precision",
            "Recall",
            "F1",
        ],
        rows,
        True,
    )

    language_rows = []

    for r in llms:
        by = r["by_language"]

        language_rows.append([
            esc(r["name"]),
            pct((by.get("c") or {}).get("accuracy")),
            pct((by.get("java") or {}).get("accuracy")),
            pct((by.get("csharp") or {}).get("accuracy")),
        ])

    write_table(
        out / "table_language_llms.tex",
        (
            "Conservative classification accuracy by programming language. "
            "Invalid or unparseable LLM outputs are treated as positive "
            "vulnerability findings."
        ),
        "language_results",
        ["Model", "C", "Java", r"C\#"],
        language_rows,
        True,
    )

    confusion_rows = []

    for r in llms:
        ov = r["report"].get("overall", {})

        confusion_rows.append([
            esc(r["name"]),
            integer(ov.get("tp")),
            integer(ov.get("fp")),
            integer(ov.get("tn")),
            integer(ov.get("fn")),
        ])

    write_table(
        out / "table_confusion_llms.tex",
        (
            "Confusion-matrix counts for the LLM experiments under the "
            "conservative invalid-to-positive policy."
        ),
        "confusion_counts",
        ["Model", "TP", "FP", "TN", "FN"],
        confusion_rows,
        True,
    )

    if static:
        static_rows = [
            [
                esc(r["name"]),
                integer(r["n"]),
                integer(r["invalid"]),
                pct(r["accuracy"]),
                pct(r["precision"]),
                pct(r["recall"]),
                pct(r["f1"]),
            ]
            for r in static
        ]

        write_table(
            out / "table_static_baselines.tex",
            (
                "Static-analysis baseline performance. Analyzer/parser "
                "failures are reported as invalid and are not converted "
                "to positive findings; coverage differs by analyzer, "
                "so $N$ is reported explicitly."
            ),
            "static_baselines",
            [
                "Analyzer",
                "$N$",
                "Invalid",
                "Acc.",
                "Prec.",
                "Recall",
                "F1",
            ],
            static_rows,
            False,
        )

    includes = [
        r"\input{table_overall_llms.tex}",
        r"\input{table_language_llms.tex}",
        r"\input{table_confusion_llms.tex}",
    ]

    if static:
        includes.append(r"\input{table_static_baselines.tex}")

    (out / "all_tables.tex").write_text(
        "\n".join(includes) + "\n",
        encoding="utf-8",
    )

    (out / "table_manifest.json").write_text(
        json.dumps(
            {
                "llms": [r["name"] for r in llms],
                "static": [r["name"] for r in static],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    print(f"Generated tables in {out}")
    print(
        f"LLMs ({len(llms)}): "
        + ", ".join(r["name"] for r in llms)
    )
    print(
        f"Static analyzers ({len(static)}): "
        + ", ".join(r["name"] for r in static)
    )

    missing = [
        model
        for model in ORDER
        if model not in scores
    ]

    if missing:
        print("WARNING: missing expected LLM score files:")
        for model in missing:
            print("  -", model)


if __name__ == "__main__":
    main()