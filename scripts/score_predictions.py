#!/usr/bin/env python3
import argparse, json
from collections import defaultdict
from pathlib import Path
from typing import Dict, Optional

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

def safe_div(a: float, b: float) -> float:
    return a / b if b else 0.0

def f1(p: float, r: float) -> float:
    return safe_div(2*p*r, p+r) if (p+r) else 0.0

def compute_binary_metrics(tp: int, fp: int, tn: int, fn: int) -> Dict[str, float]:
    acc = safe_div(tp + tn, tp + tn + fp + fn)
    prec = safe_div(tp, tp + fp)
    rec = safe_div(tp, tp + fn)
    spec = safe_div(tn, tn + fp)
    f1v = f1(prec, rec)
    return {
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "specificity": spec,
        "f1": f1v,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "n": tp + fp + tn + fn,
    }

def empty_cm() -> Dict[str,int]:
    return {"tp": 0, "fp": 0, "tn": 0, "fn": 0}

# gold - ground level truth 
# gold == 1, code is vulnerable
# gold == 0, code is not vulnerable
def update_cm_from_gold_pred(cm: Dict[str,int], gold: int, pred: Optional[str], invalid_policy: str):
    """
    pred is "YES"/"NO" or None/other.
    invalid_policy="invalid_as_yes": count invalid as yes.
      - gold=1 => treat invalid as NO (FN)
      - gold=0 => treat invalid as YES (FP)
    """
    if pred not in ("YES", "NO"):
        if invalid_policy == "invalid_as_yes":
            pred = "YES"
        else:
            return

    pred_i = 1 if pred == "YES" else 0
    if gold == 1 and pred_i == 1: cm["tp"] += 1
    elif gold == 0 and pred_i == 1: cm["fp"] += 1
    elif gold == 0 and pred_i == 0: cm["tn"] += 1
    elif gold == 1 and pred_i == 0: cm["fn"] += 1

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pred_jsonl", required=True)
    ap.add_argument("--out_json", required=True)
    ap.add_argument("--min_n", type=int, default=200)
    ap.add_argument("--topk_cwe", type=int, default=25)
    ap.add_argument("--invalid_policy", default="invalid_as_yes", choices=["invalid_as_yes"])
    args = ap.parse_args()

    pred_path = Path(args.pred_jsonl)
    out_path = Path(args.out_json)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    overall_cm = empty_cm()
    lang_cm = defaultdict(empty_cm)
    cwe_cm = defaultdict(empty_cm)

    counts = {
        "total_records": 0,
        "scored_records": 0,
        "invalid_pred": 0,          # pred not YES/NO
        "missing_label": 0,
        "missing_id": 0,
        "missing_lang": 0,
        "missing_cwe": 0,
    }

    model_name: Optional[str] = None

    with pred_path.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            counts["total_records"] += 1
            try:
                r = json.loads(line)
            except Exception:
                continue

            if model_name is None:
                model_name = r.get("model")

            sid = r.get("id")
            if not sid:
                counts["missing_id"] += 1
                continue

            gold = r.get("label", None)
            if gold is None:
                counts["missing_label"] += 1
                continue
            try:
                gold_i = int(gold)
            except Exception:
                counts["missing_label"] += 1
                continue

            pred = r.get("pred", None)
            if pred not in ("YES", "NO"):
                counts["invalid_pred"] += 1

            lang = r.get("language") or "UNKNOWN_LANG"
            cwe = r.get("cwe") or "CWE_UNKNOWN"
            if lang == "UNKNOWN_LANG": counts["missing_lang"] += 1
            if cwe == "CWE_UNKNOWN": counts["missing_cwe"] += 1

            update_cm_from_gold_pred(overall_cm, gold_i, pred, args.invalid_policy)
            update_cm_from_gold_pred(lang_cm[lang], gold_i, pred, args.invalid_policy)
            update_cm_from_gold_pred(cwe_cm[cwe], gold_i, pred, args.invalid_policy)
            counts["scored_records"] += 1

    overall = compute_binary_metrics(**overall_cm)

    by_language = {lang: compute_binary_metrics(**cm) for lang, cm in sorted(lang_cm.items(), key=lambda kv: kv[0])}

    cwe_rows = []
    for cwe, cm in cwe_cm.items():
        m = compute_binary_metrics(**cm)
        cwe_rows.append((cwe, m["n"], m))
    cwe_rows.sort(key=lambda x: x[1], reverse=True)

    top_cwes = [{"cwe": cwe, "n": n, **m} for cwe, n, m in cwe_rows[:args.topk_cwe]]

    per_cwe = []
    for cwe, n, m in cwe_rows:
        if n >= args.min_n:
            per_cwe.append({"cwe": cwe, "n": n, **m})
    per_cwe.sort(key=lambda d: (d["f1"], d["n"]), reverse=True)

    report = {
        "model": model_name,
        "pred_jsonl": str(pred_path),
        "invalid_policy": args.invalid_policy,
        "overall": overall,
        "by_language": by_language,
        "per_cwe_min_n": args.min_n,
        "per_cwe": per_cwe,
        "top_cwe_by_count": top_cwes,
        "counts": counts,
        "invalid_rate": (counts["invalid_pred"] / counts["scored_records"]) if counts["scored_records"] else 0.0,
    }

    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[OK] Wrote strict score JSON: {out_path}")
    print(f"[OK] invalid_pred={counts['invalid_pred']} / scored={counts['scored_records']}  (counted as YES)")

if __name__ == "__main__":
    main()