#!/usr/bin/env python3
import argparse
import json
import math
import re
from pathlib import Path

import numpy as np
import matplotlib.pyplot as plt

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def clean_model_name(name: str) -> str:
    if not name:
        return "UNKNOWN"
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
    if name in DISPLAY:
        return DISPLAY[name]

    # fallback cleanup
    name = name.replace("_", " ")
    name = re.sub(r"\s+", " ", name).strip()
    return name


def load_score_json(path: Path):
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def collect_model_cwe_accuracy(scores_dir: Path):
    model_to_cwe = {}
    model_to_acc = {}

    score_files = sorted(scores_dir.glob("*.json"))
    if not score_files:
        raise SystemExit(f"No *.json files found in {scores_dir}")

    for sf in score_files:
        j = load_score_json(sf)
        model_raw = j.get("model") or sf.stem
        model = clean_model_name(model_raw)

        overall = j.get("overall", {})
        overall_acc = overall.get("accuracy", overall.get("acc", None))
        model_to_acc[model] = overall_acc

        rows = j.get("per_cwe", [])
        cwe_map = {}
        for r in rows:
            cwe = r.get("cwe")
            acc = r.get("accuracy", r.get("acc", None))
            if cwe is None or acc is None:
                continue
            cwe_map[cwe] = float(acc)

        if cwe_map:
            model_to_cwe[model] = cwe_map

    return model_to_cwe, model_to_acc


def choose_top_disagreement_cwes(model_to_cwe, top_n=30, min_models=3):
    all_cwes = sorted(set().union(*[set(v.keys()) for v in model_to_cwe.values()]))

    ranked = []
    for cwe in all_cwes:
        vals = [model_to_cwe[m][cwe] for m in model_to_cwe if cwe in model_to_cwe[m]]
        if len(vals) < min_models:
            continue
        std = float(np.std(vals))
        mean = float(np.mean(vals))
        ranked.append((std, mean, cwe, len(vals)))

    ranked.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return ranked[:top_n]


def build_matrix(model_to_cwe, chosen_cwes, model_order=None):
    if model_order is None:
        models = sorted(model_to_cwe.keys())
    else:
        models = [m for m in model_order if m in model_to_cwe]

    cwes = [c for _, _, c, _ in chosen_cwes]

    mat = np.full((len(models), len(cwes)), np.nan)
    for i, m in enumerate(models):
        for j, c in enumerate(cwes):
            if c in model_to_cwe[m]:
                mat[i, j] = 100.0 * model_to_cwe[m][c]

    return models, cwes, mat


def save_disagreement_table(out_csv: Path, chosen_cwes, model_to_cwe):
    with out_csv.open("w", encoding="utf-8") as f:
        f.write("cwe,std,mean,n_models,best_model,best_acc,worst_model,worst_acc\n")
        for std, mean, cwe, n_models in chosen_cwes:
            vals = []
            for model, cwe_map in model_to_cwe.items():
                if cwe in cwe_map:
                    vals.append((model, cwe_map[cwe]))
            vals.sort(key=lambda x: x[1], reverse=True)
            best_model, best_acc = vals[0]
            worst_model, worst_acc = vals[-1]
            f.write(
                f"{cwe},{std:.6f},{mean:.6f},{n_models},"
                f"{best_model},{best_acc:.6f},{worst_model},{worst_acc:.6f}\n"
            )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scores_dir", required=True, help="Directory containing *.json files")
    ap.add_argument("--out_dir", required=True, help="Output directory for figure and summary CSV")
    ap.add_argument("--top_n", type=int, default=30, help="Number of most-disagreed CWEs to plot")
    ap.add_argument("--min_models", type=int, default=3, help="Minimum models with a value for a CWE")
    ap.add_argument("--sort_models", default="accuracy", choices=["accuracy", "name"])
    args = ap.parse_args()

    scores_dir = Path(args.scores_dir)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    model_to_cwe, model_to_acc = collect_model_cwe_accuracy(scores_dir)

    chosen = choose_top_disagreement_cwes(
        model_to_cwe, top_n=args.top_n, min_models=args.min_models
    )
    if not chosen:
        raise SystemExit("No eligible CWEs found for plotting.")

    if args.sort_models == "accuracy":
        model_order = sorted(
            model_to_cwe.keys(),
            key=lambda m: (model_to_acc.get(m) is not None, model_to_acc.get(m) or 0.0),
            reverse=True,
        )
    else:
        model_order = sorted(model_to_cwe.keys())

    models, cwes, mat = build_matrix(model_to_cwe, chosen, model_order=model_order)

    # Figure sizing scales with model/CWE count
    fig_w = max(14, 0.45 * len(cwes) + 6)
    fig_h = max(6, 0.55 * len(models) + 2.5)

    plt.figure(figsize=(fig_w, fig_h))
    im = plt.imshow(mat, aspect="auto", vmin=0, vmax=100)

    cbar = plt.colorbar(im)
    cbar.set_label("Accuracy (%)")

    plt.xticks(np.arange(len(cwes)), cwes, rotation=90, fontsize=9)
    plt.yticks(np.arange(len(models)), models, fontsize=11)
    plt.xlabel("CWE", fontsize=12)
    plt.ylabel("Model", fontsize=12)
    plt.title(
        f"Per-CWE accuracy for the {len(cwes)} CWEs with greatest model disagreement",
        fontsize=16
    )

    plt.tight_layout()

    png_path = out_dir / f"fig_cwe_heatmap_top{len(cwes)}_all_models.png"
    pdf_path = out_dir / f"fig_cwe_heatmap_top{len(cwes)}_all_models.pdf"
    csv_path = out_dir / f"fig_cwe_heatmap_top{len(cwes)}_all_models_summary.csv"

    plt.savefig(png_path, dpi=200, bbox_inches="tight")
    plt.savefig(pdf_path, bbox_inches="tight")
    plt.close()

    save_disagreement_table(csv_path, chosen, model_to_cwe)

    print(f"Wrote heatmap PNG: {png_path}")
    print(f"Wrote heatmap PDF: {pdf_path}")
    print(f"Wrote disagreement summary CSV: {csv_path}")

    print("\nTop disagreement CWEs:")
    print("=" * 100)
    print(f"{'CWE':10} {'STD':>10} {'MEAN':>10} {'N_MODELS':>10}")
    print("-" * 100)
    for std, mean, cwe, n_models in chosen:
        print(f"{cwe:10} {100*std:9.2f}% {100*mean:9.2f}% {n_models:10d}")


if __name__ == "__main__":
    main()