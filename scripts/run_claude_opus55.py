#!/usr/bin/env python3
"""
run_claude_opus55_batches_1000.py

Run Claude Opus 5.5 over the Juliet paired benchmark as sequential
Anthropic Message Batches of 1,000 samples (configurable).

Key features
------------
- Default batch size: 1000
- Default model: claude-opus-5-5
- Default max_tokens: 512
- Default effort: low
- Appends all collected results to one scorer-compatible JSONL
- Maintains a state file so interrupted runs can resume
- Prints per-batch and cumulative token/cost totals
- Optional per-batch and total-cost safety limits

Requirements
------------
pip install -U anthropic
export ANTHROPIC_API_KEY="..."
"""

import argparse
import json
import math
import os
import re
import sys
import time
from pathlib import Path
from typing import Dict, Optional, List

import anthropic

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

YESNO_RE = re.compile(r"\b(YES|NO)\b", re.IGNORECASE)

PROMPT_TEMPLATE = """You are a security expert skilled in static analysis. Decide whether the following code contains a security vulnerability.

Answer with exactly one word: YES or NO.
<CODE>
{code}
</CODE>
"""

# Opus 5.5 Message Batch pricing (50% of standard API pricing).
BATCH_INPUT_PER_1M = 2.0
BATCH_OUTPUT_PER_1M = 10.0


def normalize_yesno(text: str) -> Optional[str]:
    m = YESNO_RE.search((text or "").strip())
    return m.group(1).upper() if m else None


def write_json_atomic(path: Path, obj) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2), encoding="utf-8")
    tmp.replace(path)


def load_state(path: Path) -> Dict:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def count_jsonl(path: Path) -> int:
    if not path.exists():
        return 0
    with path.open("r", encoding="utf-8") as f:
        return sum(1 for line in f if line.strip())


def load_done_ids(path: Path):
    done = set()
    if not path.exists():
        return done
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                r = json.loads(line)
                if r.get("id"):
                    done.add(r["id"])
            except Exception:
                pass
    return done


def load_dataset(path: Path) -> List[Dict]:
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def text_from_message(message) -> str:
    parts = []
    for block in message.content:
        if getattr(block, "type", None) == "text":
            parts.append(getattr(block, "text", "") or "")
    return "\n".join(parts).strip()


def usage_to_dict(message) -> Dict:
    u = getattr(message, "usage", None)
    if u is None:
        return {
            "input_tokens": 0,
            "output_tokens": 0,
            "total_tokens": 0,
            "estimated": False,
            "raw": {},
        }

    try:
        raw = u.model_dump()
    except Exception:
        raw = {}

    inp = int(getattr(u, "input_tokens", 0) or 0)
    out = int(getattr(u, "output_tokens", 0) or 0)

    return {
        "input_tokens": inp,
        "output_tokens": out,
        "total_tokens": inp + out,
        "estimated": False,
        "raw": raw,
    }


def batch_cost(usage: Dict) -> float:
    return (
        usage.get("input_tokens", 0) / 1_000_000.0 * BATCH_INPUT_PER_1M
        + usage.get("output_tokens", 0) / 1_000_000.0 * BATCH_OUTPUT_PER_1M
    )


def collect_existing_totals(out_path: Path) -> Dict:
    totals = {
        "records": 0,
        "valid": 0,
        "invalid": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "thinking_tokens": 0,
        "cost_usd": 0.0,
    }
    if not out_path.exists():
        return totals

    with out_path.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except Exception:
                continue

            totals["records"] += 1
            if r.get("pred") in ("YES", "NO"):
                totals["valid"] += 1
            else:
                totals["invalid"] += 1

            u = r.get("usage") or {}
            totals["input_tokens"] += int(u.get("input_tokens", 0) or 0)
            totals["output_tokens"] += int(u.get("output_tokens", 0) or 0)

            raw = u.get("raw") or {}
            details = raw.get("output_tokens_details") or {}
            totals["thinking_tokens"] += int(details.get("thinking_tokens", 0) or 0)

            c = r.get("estimated_cost_usd")
            if c is not None:
                totals["cost_usd"] += float(c)

    return totals


def make_custom_id(global_index: int) -> str:
    return f"juliet_{global_index:05d}"


def submit_batch(client, args, selected_rows, global_start: int):
    requests = []

    for local_i, ex in enumerate(selected_rows):
        global_i = global_start + local_i
        requests.append({
            "custom_id": make_custom_id(global_i),
            "params": {
                "model": args.model,
                "max_tokens": args.max_tokens,
                "thinking": {"type": "adaptive"},
                "output_config": {"effort": args.effort},
                "messages": [{
                    "role": "user",
                    "content": PROMPT_TEMPLATE.format(code=ex.get("code_clean", "")),
                }],
            },
        })

    batch = client.messages.batches.create(requests=requests)
    return batch


def print_batch_status(batch):
    c = batch.request_counts
    print(
        f"Status={batch.processing_status} | "
        f"processing={c.processing:,} succeeded={c.succeeded:,} "
        f"errored={c.errored:,} canceled={c.canceled:,} expired={c.expired:,}",
        flush=True,
    )


def collect_batch(client, batch_id: str, row_by_custom_id: Dict[str, Dict], out_path: Path, args):
    stats = {
        "records": 0,
        "valid": 0,
        "invalid": 0,
        "succeeded": 0,
        "errored": 0,
        "canceled": 0,
        "expired": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "thinking_tokens": 0,
        "cost_usd": 0.0,
    }

    done_ids = load_done_ids(out_path)

    with out_path.open("a", encoding="utf-8") as fout:
        for item in client.messages.batches.results(batch_id):
            cid = item.custom_id
            meta = row_by_custom_id.get(cid)
            if meta is None:
                print(f"[WARN] Unknown result custom_id={cid}", file=sys.stderr)
                continue

            if meta["id"] in done_ids:
                continue

            outcome = item.result
            result_type = outcome.type

            pred = None
            raw_response = ""
            stop_reason = None
            error = None
            usage = {
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
                "estimated": False,
                "raw": {},
            }

            if result_type == "succeeded":
                stats["succeeded"] += 1
                msg = outcome.message
                raw_response = text_from_message(msg)
                pred = normalize_yesno(raw_response)
                usage = usage_to_dict(msg)
                stop_reason = getattr(msg, "stop_reason", None)

                if pred in ("YES", "NO"):
                    stats["valid"] += 1
                else:
                    stats["invalid"] += 1

            elif result_type == "errored":
                stats["errored"] += 1
                try:
                    error = outcome.error.model_dump()
                except Exception:
                    error = str(outcome.error)
                raw_response = f"ERROR: {error}"

            elif result_type == "canceled":
                stats["canceled"] += 1
                raw_response = "ERROR: batch request canceled"

            elif result_type == "expired":
                stats["expired"] += 1
                raw_response = "ERROR: batch request expired"

            c = batch_cost(usage)

            stats["records"] += 1
            stats["input_tokens"] += usage["input_tokens"]
            stats["output_tokens"] += usage["output_tokens"]
            stats["cost_usd"] += c

            details = (usage.get("raw") or {}).get("output_tokens_details") or {}
            stats["thinking_tokens"] += int(details.get("thinking_tokens", 0) or 0)

            rec = {
                "id": meta["id"],
                "language": meta.get("language"),
                "cwe": meta.get("cwe"),
                "label": int(meta.get("label", 0)),
                "provider": "anthropic",
                "model": args.model,
                "pred": pred,
                "raw_response": raw_response,
                "latency_s": None,
                "reprompt_used": False,
                "batch_id": batch_id,
                "batch_custom_id": cid,
                "batch_result_type": result_type,
                "stop_reason": stop_reason,
                "effort": args.effort,
                "max_tokens": args.max_tokens,
                "usage": usage,
                "pricing": {
                    "input_per_1m": BATCH_INPUT_PER_1M,
                    "output_per_1m": BATCH_OUTPUT_PER_1M,
                    "pricing_mode": "anthropic_batch",
                },
                "estimated_cost_usd": c,
                "error": error,
            }

            fout.write(json.dumps(rec, ensure_ascii=False) + "\n")
            done_ids.add(meta["id"])

        fout.flush()

    return stats


def print_cost_summary(batch_num, total_batches, batch_stats, cumulative):
    print("\n" + "=" * 72)
    print(f"BATCH {batch_num}/{total_batches} COST SUMMARY")
    print("=" * 72)
    print(f"Samples collected:       {batch_stats['records']:,}")
    print(f"Valid / invalid:         {batch_stats['valid']:,} / {batch_stats['invalid']:,}")
    print(f"Input tokens:            {batch_stats['input_tokens']:,}")
    print(f"Output tokens:           {batch_stats['output_tokens']:,}")
    print(f"Thinking tokens:         {batch_stats['thinking_tokens']:,}")
    print(f"Batch cost:              ${batch_stats['cost_usd']:.4f}")
    if batch_stats["records"]:
        print(f"Cost per sample:         ${batch_stats['cost_usd']/batch_stats['records']:.6f}")
    print("-" * 72)
    print(f"Cumulative samples:      {cumulative['records']:,}")
    print(f"Cumulative input:        {cumulative['input_tokens']:,}")
    print(f"Cumulative output:       {cumulative['output_tokens']:,}")
    print(f"Cumulative thinking:     {cumulative['thinking_tokens']:,}")
    print(f"Cumulative cost:         ${cumulative['cost_usd']:.4f}")
    if cumulative["records"]:
        print(f"Mean cost/sample:        ${cumulative['cost_usd']/cumulative['records']:.6f}")
    print("=" * 72 + "\n")


def main():
    ap = argparse.ArgumentParser()

    ap.add_argument(
        "--dataset",
        default=str(REPO_ROOT / "dataset" / "juliet_paired_sanitized.jsonl"),
    )
    ap.add_argument(
        "--out_jsonl",
        default=str(REPO_ROOT / "predictions" / "llm" / "claude_opus_5_5.jsonl"),
    )
    ap.add_argument("--model", default="claude-opus-5-5")
    ap.add_argument("--batch_size", type=int, default=1000)
    ap.add_argument("--max_tokens", type=int, default=512)
    ap.add_argument("--effort", default="low", choices=["low", "medium", "high", "xhigh", "max"])
    ap.add_argument("--poll_seconds", type=int, default=30)

    # Safety controls. 0 = disabled.
    ap.add_argument(
        "--max_batch_cost",
        type=float,
        default=0.0,
        help="Stop after a completed batch if that batch exceeds this USD amount. 0 disables.",
    )
    ap.add_argument(
        "--max_total_cost",
        type=float,
        default=0.0,
        help="Do not submit another batch once cumulative cost reaches/exceeds this USD amount. 0 disables.",
    )
    ap.add_argument(
        "--start_batch",
        type=int,
        default=1,
        help="1-based batch number to start from when output file is empty. Normally leave at 1.",
    )
    ap.add_argument(
        "--max_batches",
        type=int,
        default=0,
        help="Maximum number of new batches to process in this invocation. 0 = all remaining.",
    )
    args = ap.parse_args()

    if not os.getenv("ANTHROPIC_API_KEY"):
        raise SystemExit("ANTHROPIC_API_KEY is not set.")

    dataset_path = Path(args.dataset)
    out_path = Path(args.out_jsonl)
    state_path = out_path.with_suffix(out_path.suffix + ".batch_state.json")

    if not dataset_path.exists():
        raise SystemExit(f"Dataset not found: {dataset_path}")
    if args.batch_size <= 0:
        raise SystemExit("--batch_size must be > 0")

    out_path.parent.mkdir(parents=True, exist_ok=True)

    rows = load_dataset(dataset_path)
    total_samples = len(rows)
    total_batches = math.ceil(total_samples / args.batch_size)

    cumulative = collect_existing_totals(out_path)
    done_ids = load_done_ids(out_path)

    print("=" * 72)
    print("CLAUDE OPUS 5.5 SEQUENTIAL MESSAGE BATCHES")
    print("=" * 72)
    print(f"Dataset samples:         {total_samples:,}")
    print(f"Batch size:              {args.batch_size:,}")
    print(f"Total batches:           {total_batches}")
    print(f"Existing output samples: {len(done_ids):,}")
    print(f"Existing cost:           ${cumulative['cost_usd']:.4f}")
    print(f"Model:                   {args.model}")
    print(f"Effort:                  {args.effort}")
    print(f"Max tokens:              {args.max_tokens}")
    if args.max_batch_cost:
        print(f"Max batch cost guard:    ${args.max_batch_cost:.2f}")
    if args.max_total_cost:
        print(f"Max total cost guard:    ${args.max_total_cost:.2f}")
    print("=" * 72)

    client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])

    state = load_state(state_path)
    processed_this_invocation = 0

    # Resume an active batch first if one exists in state.
    active = state.get("active_batch")
    if active:
        batch_num = int(active["batch_num"])
        batch_id = active["batch_id"]
        start = int(active["start"])
        end = int(active["end"])

        print(f"\nResuming active batch {batch_num}/{total_batches}: {batch_id}")
        batch = client.messages.batches.retrieve(batch_id)
        while batch.processing_status != "ended":
            print_batch_status(batch)
            time.sleep(args.poll_seconds)
            batch = client.messages.batches.retrieve(batch_id)

        selected_rows = rows[start:end]
        mapping = {
            make_custom_id(start + i): {
                "id": ex.get("id"),
                "language": ex.get("language"),
                "cwe": ex.get("cwe"),
                "label": int(ex.get("label", 0)),
            }
            for i, ex in enumerate(selected_rows)
        }

        stats = collect_batch(client, batch_id, mapping, out_path, args)

        for k in ("records", "valid", "invalid", "input_tokens", "output_tokens", "thinking_tokens"):
            cumulative[k] += stats[k]
        cumulative["cost_usd"] += stats["cost_usd"]

        state["active_batch"] = None
        state["last_completed_batch"] = batch_num
        state["cumulative"] = cumulative
        write_json_atomic(state_path, state)

        print_cost_summary(batch_num, total_batches, stats, cumulative)
        processed_this_invocation += 1

        if args.max_batch_cost and stats["cost_usd"] > args.max_batch_cost:
            print(
                f"STOP: batch cost ${stats['cost_usd']:.4f} exceeded "
                f"--max_batch_cost ${args.max_batch_cost:.4f}"
            )
            return

    # Determine first incomplete batch from completed sample IDs.
    # Because every batch maps to a contiguous dataset range, a batch is complete
    # only when every sample ID in it is already present in the output.
    first_batch = max(1, args.start_batch)

    for batch_num in range(first_batch, total_batches + 1):
        if args.max_batches and processed_this_invocation >= args.max_batches:
            print(f"Reached --max_batches={args.max_batches}; stopping.")
            break

        start = (batch_num - 1) * args.batch_size
        end = min(start + args.batch_size, total_samples)
        selected_rows = rows[start:end]

        if all(ex.get("id") in done_ids for ex in selected_rows):
            continue

        # Do not submit another batch after hitting total budget.
        if args.max_total_cost and cumulative["cost_usd"] >= args.max_total_cost:
            print(
                f"STOP: cumulative cost ${cumulative['cost_usd']:.4f} has reached "
                f"--max_total_cost ${args.max_total_cost:.4f}."
            )
            break

        print("\n" + "=" * 72)
        print(
            f"SUBMITTING BATCH {batch_num}/{total_batches} "
            f"(samples {start+1:,}-{end:,}, n={len(selected_rows):,})"
        )
        print(f"Current cumulative cost: ${cumulative['cost_usd']:.4f}")
        print("=" * 72)

        batch = submit_batch(client, args, selected_rows, start)

        state = {
            "dataset": str(dataset_path),
            "output": str(out_path),
            "model": args.model,
            "batch_size": args.batch_size,
            "max_tokens": args.max_tokens,
            "effort": args.effort,
            "last_completed_batch": batch_num - 1,
            "active_batch": {
                "batch_num": batch_num,
                "batch_id": batch.id,
                "start": start,
                "end": end,
            },
            "cumulative": cumulative,
        }
        write_json_atomic(state_path, state)

        print(f"Batch ID: {batch.id}")
        print_batch_status(batch)

        while batch.processing_status != "ended":
            time.sleep(args.poll_seconds)
            batch = client.messages.batches.retrieve(batch.id)
            print_batch_status(batch)

        mapping = {
            make_custom_id(start + i): {
                "id": ex.get("id"),
                "language": ex.get("language"),
                "cwe": ex.get("cwe"),
                "label": int(ex.get("label", 0)),
            }
            for i, ex in enumerate(selected_rows)
        }

        stats = collect_batch(client, batch.id, mapping, out_path, args)

        # Refresh done IDs after collection.
        done_ids = load_done_ids(out_path)

        for k in ("records", "valid", "invalid", "input_tokens", "output_tokens", "thinking_tokens"):
            cumulative[k] += stats[k]
        cumulative["cost_usd"] += stats["cost_usd"]

        state["active_batch"] = None
        state["last_completed_batch"] = batch_num
        state["cumulative"] = cumulative
        write_json_atomic(state_path, state)

        print_cost_summary(batch_num, total_batches, stats, cumulative)
        processed_this_invocation += 1

        if args.max_batch_cost and stats["cost_usd"] > args.max_batch_cost:
            print(
                f"STOP: batch cost ${stats['cost_usd']:.4f} exceeded "
                f"--max_batch_cost ${args.max_batch_cost:.4f}. "
                "No further batch will be submitted."
            )
            break

        # Conservative guard: if the next batch at the current mean cost would
        # likely push us past max_total_cost, stop before submitting it.
        if args.max_total_cost and cumulative["records"] > 0:
            mean_cost = cumulative["cost_usd"] / cumulative["records"]
            next_count = min(args.batch_size, total_samples - end)
            projected_next = mean_cost * next_count
            projected_total = cumulative["cost_usd"] + projected_next

            if next_count > 0 and projected_total > args.max_total_cost:
                print(
                    f"STOP BEFORE NEXT BATCH: projected cumulative cost "
                    f"${projected_total:.4f} would exceed "
                    f"--max_total_cost ${args.max_total_cost:.4f}."
                )
                break

    final = collect_existing_totals(out_path)
    print("\n" + "=" * 72)
    print("RUN SUMMARY")
    print("=" * 72)
    print(f"Collected samples:       {final['records']:,}/{total_samples:,}")
    print(f"Valid / invalid:         {final['valid']:,} / {final['invalid']:,}")
    print(f"Input tokens:            {final['input_tokens']:,}")
    print(f"Output tokens:           {final['output_tokens']:,}")
    print(f"Thinking tokens:         {final['thinking_tokens']:,}")
    print(f"Estimated batch cost:    ${final['cost_usd']:.4f}")
    if final["records"]:
        print(f"Mean cost/sample:        ${final['cost_usd']/final['records']:.6f}")
        print(
            f"Projected full-run cost: "
            f"${(final['cost_usd']/final['records'])*total_samples:.2f}"
        )
    print(f"Output:                  {out_path}")
    print(f"State:                   {state_path}")
    print("=" * 72)


if __name__ == "__main__":
    main()
