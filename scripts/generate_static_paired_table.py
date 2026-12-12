#!/usr/bin/env python3
import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

def load_manifest(path):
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
            pid = r.get("pair_id") or sid.rsplit("::", 1)[0]
            key = (lang, cwe, str(pid))
            pairs[key].append((sid, y, lang))
    return {
        k: rows for k, rows in pairs.items()
        if len(rows) == 2 and {y for _, y, _ in rows} == {0, 1}
    }

def load_preds(path):
    preds = {}
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            p = r.get("pred")
            preds[str(r["id"])] = p if p in ("YES", "NO") else None
    return preds

def score_pairs(pairs, preds, language=None):
    out = defaultdict(int)
    for key, members in pairs.items():
        lang = key[0]
        if language is not None and lang != language:
            continue
        vuln_id = next(sid for sid, y, _ in members if y == 1)
        safe_id = next(sid for sid, y, _ in members if y == 0)
        pv = preds.get(vuln_id)
        ps = preds.get(safe_id)
        out["pairs"] += 1
        if pv not in ("YES", "NO") or ps not in ("YES", "NO"):
            out["invalid"] += 1
        elif pv == "YES" and ps == "NO":
            out["correct"] += 1
        elif pv == "YES" and ps == "YES":
            out["both_yes"] += 1
        elif pv == "NO" and ps == "NO":
            out["both_no"] += 1
        else:
            out["reversed"] += 1
    return out

def pct(x, n):
    return 100.0 * x / n if n else 0.0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--manifest",
        default=str(REPO_ROOT / "dataset" / "juliet_paired_sanitized.jsonl"),
    )
    ap.add_argument(
        "--semgrep",
        default=str(REPO_ROOT / "predictions" / "static" / "semgrep_security_audit.jsonl"),
    )
    ap.add_argument(
        "--cppcheck",
        default=str(REPO_ROOT / "predictions" / "static" / "cppcheck_warning.jsonl"),
    )
    ap.add_argument(
        "--outdir",
        default=str(REPO_ROOT / "results" / "tables"),
    )
    args = ap.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    pairs = load_manifest(args.manifest)
    rows = []

    if Path(args.semgrep).exists():
        rows.append(("Semgrep", "All", score_pairs(pairs, load_preds(args.semgrep))))
    if Path(args.cppcheck).exists():
        rows.append(("Cppcheck", "C only", score_pairs(pairs, load_preds(args.cppcheck), language="c")))

    print("STATIC ANALYZER PAIRED BEHAVIOR")
    print("=" * 105)
    print(f"{'Analyzer':12} {'Scope':10} {'Pairs':>7} {'Correct':>10} {'Both YES':>10} {'Both NO':>10} {'Reversed':>10} {'Invalid':>10}")
    print("=" * 105)
    for name, scope, g in rows:
        n = g["pairs"]
        print(f"{name:12} {scope:10} {n:7,d} {pct(g['correct'], n):9.2f}% {pct(g['both_yes'], n):9.2f}% {pct(g['both_no'], n):9.2f}% {pct(g['reversed'], n):9.2f}% {pct(g['invalid'], n):9.2f}%")

    csv_path = outdir / "table_pairs_static_analyzers.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["analyzer","scope","pairs","correct","both_yes","both_no","reversed","invalid","correct_pct","both_yes_pct","both_no_pct","reversed_pct","invalid_pct"])
        for name, scope, g in rows:
            n = g["pairs"]
            w.writerow([name, scope, n, g["correct"], g["both_yes"], g["both_no"], g["reversed"], g["invalid"], pct(g["correct"], n), pct(g["both_yes"], n), pct(g["both_no"], n), pct(g["reversed"], n), pct(g["invalid"], n)])

    tex = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Matched-pair outcomes for static analyzers. Percentages are calculated over applicable complete pairs. Analyzer or parser failures on either member are counted as invalid pairs. Cppcheck is evaluated only on the C subset.}",
        r"\label{tab:static-pairs}",
        r"\small",
        r"\setlength{\tabcolsep}{4pt}",
        r"\begin{tabular}{llrrrrrr}",
        r"\hline",
        r"Analyzer & Scope & Pairs & Correct & Both YES & Both NO & Reversed & Invalid \\",
        r"\hline",
    ]
    for name, scope, g in rows:
        n = g["pairs"]
        tex.append(f"{name} & {scope} & {n:,} & {pct(g['correct'], n):.2f} & {pct(g['both_yes'], n):.2f} & {pct(g['both_no'], n):.2f} & {pct(g['reversed'], n):.2f} & {pct(g['invalid'], n):.2f} \\")
    tex += [r"\hline", r"\end{tabular}", r"\end{table}"]

    tex_path = outdir / "table_pairs_static_analyzers.tex"
    tex_path.write_text("\n".join(tex) + "\n", encoding="utf-8")

    print("\nWrote:")
    print(" ", csv_path)
    print(" ", tex_path)

if __name__ == "__main__":
    main()
