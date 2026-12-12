#!/usr/bin/env python3
import argparse
import csv
import json
import re
from pathlib import Path

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

YESNO_RE = re.compile(r"\b(YES|NO)\b", re.I)

def strict_one_word(text):
    s = (text or "").strip().upper()
    return s in ("YES", "NO")

def parser_audit(text):
    """
    Returns:
      classification: YES / NO / None
      token_count: number of standalone YES/NO tokens
      unique_tokens: sorted unique YES/NO tokens
      both_present: True if both YES and NO occur
      resolved_by_final_line: True if both occur but final line is standalone YES/NO
      strict: entire response is exactly YES or NO
    """
    raw = text or ""
    tokens = [m.upper() for m in YESNO_RE.findall(raw)]
    uniq = sorted(set(tokens))
    both = ("YES" in uniq and "NO" in uniq)

    final_line = raw.strip().splitlines()[-1].strip().upper() if raw.strip() else ""
    final_is_exact = final_line in ("YES", "NO")

    if not tokens:
        cls = None
        resolved = False
    elif len(set(tokens)) == 1:
        cls = tokens[-1]
        resolved = False
    elif final_is_exact:
        cls = final_line
        resolved = True
    else:
        cls = None
        resolved = False

    return {
        "classification": cls,
        "token_count": len(tokens),
        "unique_tokens": "|".join(uniq),
        "both_present": both,
        "resolved_by_final_line": resolved,
        "strict": strict_one_word(raw),
        "final_line": final_line,
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--predictions",
        default=str(REPO_ROOT / "predictions" / "llm" / "claude_opus_5_5.jsonl"),
    )
    ap.add_argument(
        "--outdir",
        default=str(REPO_ROOT / "results" / "tables" / "format_compliance"),
    )
    args = ap.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    rows = []
    with Path(args.predictions).open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            audit = parser_audit(r.get("raw_response") or "")
            r["_audit"] = audit
            rows.append(r)

    n = len(rows)
    strict_n = sum(r["_audit"]["strict"] for r in rows)
    parseable_n = sum(r["_audit"]["classification"] in ("YES","NO") for r in rows)
    noncompliant_but_parseable = sum(
        (not r["_audit"]["strict"]) and
        (r["_audit"]["classification"] in ("YES","NO"))
        for r in rows
    )
    both_n = sum(r["_audit"]["both_present"] for r in rows)
    both_resolved_n = sum(
        r["_audit"]["both_present"] and r["_audit"]["resolved_by_final_line"]
        for r in rows
    )
    both_unresolved_n = sum(
        r["_audit"]["both_present"] and not r["_audit"]["resolved_by_final_line"]
        for r in rows
    )
    no_token_n = sum(r["_audit"]["token_count"] == 0 for r in rows)

    # Compare stored prediction vs safer audit parser.
    stored_valid_n = sum(r.get("pred") in ("YES","NO") for r in rows)
    disagreements = []
    for r in rows:
        stored = r.get("pred")
        audited = r["_audit"]["classification"]
        if stored != audited:
            disagreements.append({
                "id": r.get("id"),
                "label": r.get("label"),
                "stored_pred": stored,
                "audited_pred": audited,
                "strict": r["_audit"]["strict"],
                "both_present": r["_audit"]["both_present"],
                "resolved_by_final_line": r["_audit"]["resolved_by_final_line"],
                "token_count": r["_audit"]["token_count"],
                "final_line": r["_audit"]["final_line"],
                "raw_response": r.get("raw_response"),
            })

    def pct(x):
        return 100.0 * x / n if n else 0.0

    print("OPUS 5.5 FORMAT / PARSER AUDIT")
    print("=" * 78)
    print(f"Total responses:                    {n:8,d}")
    print(f"Stored valid predictions:           {stored_valid_n:8,d} ({pct(stored_valid_n):6.2f}%)")
    print(f"Strict one-word compliant:          {strict_n:8,d} ({pct(strict_n):6.2f}%)")
    print(f"Parseable by safer audit parser:    {parseable_n:8,d} ({pct(parseable_n):6.2f}%)")
    print(f"Parseable but noncompliant:         {noncompliant_but_parseable:8,d} ({pct(noncompliant_but_parseable):6.2f}%)")
    print(f"No YES/NO token:                    {no_token_n:8,d} ({pct(no_token_n):6.2f}%)")
    print(f"Contains both YES and NO:           {both_n:8,d} ({pct(both_n):6.2f}%)")
    print(f"  resolved by final exact line:     {both_resolved_n:8,d} ({pct(both_resolved_n):6.2f}%)")
    print(f"  unresolved/ambiguous:             {both_unresolved_n:8,d} ({pct(both_unresolved_n):6.2f}%)")
    print(f"Stored-vs-audit disagreements:      {len(disagreements):8,d} ({pct(len(disagreements)):6.2f}%)")

    # Summary CSV
    summary_path = outdir / "format_compliance_summary.csv"
    with summary_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["metric","count","percent"])
        for name,count in [
            ("total", n),
            ("stored_valid", stored_valid_n),
            ("strict_one_word", strict_n),
            ("audit_parseable", parseable_n),
            ("parseable_noncompliant", noncompliant_but_parseable),
            ("no_yesno_token", no_token_n),
            ("both_yes_no", both_n),
            ("both_resolved_final_line", both_resolved_n),
            ("both_unresolved", both_unresolved_n),
            ("stored_audit_disagreement", len(disagreements)),
        ]:
            w.writerow([name, count, 100.0*count/n if n else 0.0])

    # Per-response audit CSV
    audit_path = outdir / "format_parser_audit.csv"
    with audit_path.open("w", newline="", encoding="utf-8") as f:
        fields = [
            "id","label","stored_pred","audited_pred","strict",
            "token_count","unique_tokens","both_present",
            "resolved_by_final_line","final_line"
        ]
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in rows:
            a = r["_audit"]
            w.writerow({
                "id": r.get("id"),
                "label": r.get("label"),
                "stored_pred": r.get("pred"),
                "audited_pred": a["classification"],
                "strict": a["strict"],
                "token_count": a["token_count"],
                "unique_tokens": a["unique_tokens"],
                "both_present": a["both_present"],
                "resolved_by_final_line": a["resolved_by_final_line"],
                "final_line": a["final_line"],
            })

    # Disagreement details, including raw text.
    disagreement_path = outdir / "parser_disagreements.jsonl"
    with disagreement_path.open("w", encoding="utf-8") as f:
        for r in disagreements:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    # Examples of noncompliant but parseable responses.
    examples_path = outdir / "noncompliant_parseable_examples.jsonl"
    written = 0
    with examples_path.open("w", encoding="utf-8") as f:
        for r in rows:
            a = r["_audit"]
            if (not a["strict"]) and a["classification"] in ("YES","NO"):
                f.write(json.dumps({
                    "id": r.get("id"),
                    "label": r.get("label"),
                    "stored_pred": r.get("pred"),
                    "audited_pred": a["classification"],
                    "both_present": a["both_present"],
                    "final_line": a["final_line"],
                    "raw_response": r.get("raw_response"),
                }, ensure_ascii=False) + "\n")
                written += 1
                if written >= 100:
                    break

    # Compact LaTeX table.
    tex = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Claude Opus 5.5 response-format compliance and parser audit.}",
        r"\label{tab:opus-format-compliance}",
        r"\small",
        r"\begin{tabular}{lrr}",
        r"\hline",
        r"Metric & Count & Percent \\",
        r"\hline",
        f"Strict one-word compliant & {strict_n:,} & {pct(strict_n):.2f}\\% \\\\",
        f"Parseable but noncompliant & {noncompliant_but_parseable:,} & {pct(noncompliant_but_parseable):.2f}\\% \\\\",
        f"Contains both YES and NO & {both_n:,} & {pct(both_n):.2f}\\% \\\\",
        f"Ambiguous after final-line rule & {both_unresolved_n:,} & {pct(both_unresolved_n):.2f}\\% \\\\",
        f"Stored/audit disagreement & {len(disagreements):,} & {pct(len(disagreements)):.2f}\\% \\\\",
        r"\hline",
        r"\end{tabular}",
        r"\end{table}",
    ]
    tex_path = outdir / "table_format_compliance.tex"
    tex_path.write_text("\n".join(tex) + "\n", encoding="utf-8")

    print("\nWrote:")
    for p in sorted(outdir.iterdir()):
        print(" ", p)

    if disagreements:
        print("\nFirst parser disagreements:")
        for r in disagreements[:10]:
            print(
                f"  {r['id']} stored={r['stored_pred']} "
                f"audit={r['audited_pred']} both={r['both_present']} "
                f"final={r['final_line']!r}"
            )

if __name__ == "__main__":
    main()
