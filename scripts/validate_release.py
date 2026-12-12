#!/usr/bin/env python3

import json
import math
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "dataset" / "juliet_paired_sanitized.jsonl"
PRED_DIR = ROOT / "predictions" / "llm"
SCORE_DIR = ROOT / "results" / "scores"


EXPECTED = {
    "claude_opus_5_5": {
        "invalid": 59,
        "tp": 12898, "fp": 2580, "tn": 12347, "fn": 2029,
        "pairs": (10541, 2300, 1769, 258, 59),
    },
    "claude_opus_4_6": {
        "invalid": 4,
        "tp": 9926, "fp": 4772, "tn": 10155, "fn": 5001,
        "pairs": (5754, 4168, 4401, 600, 4),
    },
    "gpt_oss_20b": {
        "invalid": 0,
        "tp": 6648, "fp": 3401, "tn": 11526, "fn": 8279,
        "pairs": (4240, 2408, 7286, 993, 0),
    },
    "gemma_4_12b": {
        "invalid": 0,
        "tp": 9780, "fp": 6768, "tn": 8159, "fn": 5147,
        "pairs": (3741, 6039, 4418, 729, 0),
    },
    "qwen3_coder_30b": {
        "invalid": 0,
        "tp": 7880, "fp": 4887, "tn": 10040, "fn": 7047,
        "pairs": (3595, 4285, 6445, 602, 0),
    },
    "qwen3_5_9b": {
        "invalid": 0,
        "tp": 7858, "fp": 5063, "tn": 9864, "fn": 7069,
        "pairs": (3495, 4363, 6369, 700, 0),
    },
    "codegemma_7b": {
        "invalid": 0,
        "tp": 11288, "fp": 9604, "tn": 5323, "fn": 3639,
        "pairs": (2426, 8862, 2897, 742, 0),
    },
    "ministral_3_8b": {
        "invalid": 17,
        "tp": 13698, "fp": 12477, "tn": 2450, "fn": 1229,
        "pairs": (1483, 12199, 966, 262, 17),
    },
    "mistral_7b_instruct": {
        "invalid": 28,
        "tp": 13983, "fp": 13219, "tn": 1708, "fn": 944,
        "pairs": (1120, 12835, 580, 364, 28),
    },
    "gemma_4_e2b": {
        "invalid": 43,
        "tp": 3134, "fp": 1933, "tn": 12994, "fn": 11793,
        "pairs": (1623, 1476, 11367, 423, 38),
    },
    "codellama_7b_instruct": {
        "invalid": 282,
        "tp": 1179, "fp": 1108, "tn": 13819, "fn": 13748,
        "pairs": (597, 408, 13083, 586, 253),
    },
    "gemma_7b": {
        "invalid": 0,
        "tp": 14816, "fp": 14801, "tn": 126, "fn": 111,
        "pairs": (63, 14753, 63, 48, 0),
    },
    "gemma_2b": {
        "invalid": 2802,
        "tp": 14920, "fp": 14918, "tn": 9, "fn": 7,
        "pairs": (7, 12735, 1, 1, 2183),
    },
}


def load_dataset():
    labels = {}
    pair_members = defaultdict(list)

    with DATASET.open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue

            r = json.loads(line)

            sid = str(r["id"])
            label = int(r["label"])
            pair_id = str(r["pair_id"])

            labels[sid] = label
            pair_members[pair_id].append((sid, label))

    complete_pairs = {}

    for pid, rows in pair_members.items():
        if len(rows) == 2 and {y for _, y in rows} == {0, 1}:
            complete_pairs[pid] = rows

    return labels, complete_pairs


def load_predictions(path):
    preds = {}
    rows = 0

    with path.open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue

            r = json.loads(line)
            sid = str(r["id"])

            p = r.get("pred")
            if p not in ("YES", "NO"):
                p = None

            preds[sid] = p
            rows += 1

    return preds, rows


def metrics(labels, preds):
    tp = fp = tn = fn = invalid = missing = 0

    for sid, y in labels.items():
        if sid not in preds:
            missing += 1
            continue

        raw = preds[sid]

        if raw is None:
            invalid += 1
            pred_yes = True      # conservative triage policy
        else:
            pred_yes = raw == "YES"

        if y == 1 and pred_yes:
            tp += 1
        elif y == 1 and not pred_yes:
            fn += 1
        elif y == 0 and pred_yes:
            fp += 1
        else:
            tn += 1

    n = tp + fp + tn + fn

    acc = (tp + tn) / n if n else 0
    prec = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = (
        2 * prec * recall / (prec + recall)
        if prec + recall
        else 0
    )

    return {
        "n": n,
        "invalid": invalid,
        "missing": missing,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": acc,
        "precision": prec,
        "recall": recall,
        "f1": f1,
    }


def pair_metrics(pairs, preds):
    correct = both_yes = both_no = reversed = invalid = missing = 0

    for rows in pairs.values():
        vuln_id = next(s for s, y in rows if y == 1)
        safe_id = next(s for s, y in rows if y == 0)

        if vuln_id not in preds or safe_id not in preds:
            missing += 1
            continue

        pv = preds[vuln_id]
        ps = preds[safe_id]

        if pv is None or ps is None:
            invalid += 1
        elif pv == "YES" and ps == "NO":
            correct += 1
        elif pv == "YES" and ps == "YES":
            both_yes += 1
        elif pv == "NO" and ps == "NO":
            both_no += 1
        elif pv == "NO" and ps == "YES":
            reversed += 1

    return (
        correct,
        both_yes,
        both_no,
        reversed,
        invalid,
        missing,
    )


def check_score_json(model_id, expected, computed):
    path = SCORE_DIR / f"{model_id}.json"

    if not path.exists():
        return ["score JSON missing"]

    with path.open(encoding="utf-8") as f:
        s = json.load(f)

    problems = []

    overall = s.get("overall", {})
    counts = s.get("counts", {})

    for k in ("tp", "fp", "tn", "fn"):
        if overall.get(k) != computed[k]:
            problems.append(
                f"score JSON {k}={overall.get(k)} "
                f"expected={computed[k]}"
            )

    score_invalid = counts.get("invalid_pred")

    if score_invalid != computed["invalid"]:
        problems.append(
            f"score JSON invalid={score_invalid} "
            f"expected={computed['invalid']}"
        )

    policy = s.get("invalid_policy")

    if policy not in (
        "vulnerability_positive",
        "invalid_as_yes",
        "vulnerability-positive",
    ):
        problems.append(
            f"invalid_policy metadata={policy!r}"
        )

    return problems


def main():
    labels, pairs = load_dataset()

    positives = sum(labels.values())
    negatives = len(labels) - positives

    print("=" * 105)
    print("DATASET")
    print("=" * 105)
    print(f"Samples:       {len(labels):,}")
    print(f"Vulnerable:    {positives:,}")
    print(f"Non-vulnerable:{negatives:,}")
    print(f"Complete pairs:{len(pairs):,}")
    print()

    assert len(labels) == 29854
    assert positives == 14927
    assert negatives == 14927
    assert len(pairs) == 14927

    print("=" * 105)
    print("MODEL VALIDATION")
    print("=" * 105)

    overall_ok = True

    for model_id, exp in EXPECTED.items():
        path = PRED_DIR / f"{model_id}.jsonl"

        if not path.exists():
            print(f"[FAIL] {model_id}: FILE MISSING")
            overall_ok = False
            continue

        preds, raw_rows = load_predictions(path)
        m = metrics(labels, preds)
        pm = pair_metrics(pairs, preds)

        problems = []

        if raw_rows != 29854:
            problems.append(f"rows={raw_rows:,}")

        if len(preds) != 29854:
            problems.append(
                f"unique IDs={len(preds):,}"
            )

        if m["missing"]:
            problems.append(
                f"missing predictions={m['missing']}"
            )

        for key in ("invalid", "tp", "fp", "tn", "fn"):
            if m[key] != exp[key]:
                problems.append(
                    f"{key}={m[key]} expected={exp[key]}"
                )

        expected_pairs = exp["pairs"]
        actual_pairs = pm[:5]

        if actual_pairs != expected_pairs:
            problems.append(
                f"pairs={actual_pairs} expected={expected_pairs}"
            )

        if pm[5] != 0:
            problems.append(
                f"pair missing={pm[5]}"
            )

        problems.extend(
            check_score_json(model_id, exp, m)
        )

        status = "PASS" if not problems else "FAIL"

        if problems:
            overall_ok = False

        print(
            f"[{status}] "
            f"{model_id:25} "
            f"Acc={100*m['accuracy']:6.2f}% "
            f"Prec={100*m['precision']:6.2f}% "
            f"Rec={100*m['recall']:6.2f}% "
            f"F1={100*m['f1']:6.2f}% "
            f"Invalid={m['invalid']:4}"
        )

        for p in problems:
            print(f"       -> {p}")

    print()
    print("=" * 105)

    if overall_ok:
        print("ALL RELEASE VALIDATION CHECKS PASSED")
    else:
        print("ONE OR MORE RELEASE VALIDATION CHECKS FAILED")

    print("=" * 105)


if __name__ == "__main__":
    main()