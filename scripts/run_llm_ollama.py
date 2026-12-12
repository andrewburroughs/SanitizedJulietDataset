#!/usr/bin/env python3
"""
Multi-backend LLM runner for Juliet vulnerability classification.

Adds:
  - --start_offset
  - --batch_size
  - dashboard JSON with progress/cost
  - accumulated cost from existing output JSONL
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Set, Tuple, List
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError
from tqdm import tqdm

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

YESNO_RE = re.compile(r"\b(YES|NO)\b", re.IGNORECASE)

PROMPT_TEMPLATE = """You are a security expert skilled in static analysis. Decide whether the following code contains a security vulnerability.

Answer with exactly one word: YES or NO.
<CODE>
{code}
</CODE>
"""

REPROMPT_TEMPLATE = PROMPT_TEMPLATE


def normalize_yesno(text: str) -> Optional[str]:
    m = YESNO_RE.search((text or "").strip())
    return m.group(1).upper() if m else None


def estimate_tokens(text: str) -> int:
    return max(1, int((len(text or "") + 3) / 4)) if text else 0


def count_jsonl(path: Path) -> int:
    with path.open("r", encoding="utf-8") as f:
        return sum(1 for _ in f)


def load_done_ids(pred_path: Path) -> Set[str]:
    done = set()
    if not pred_path.exists():
        return done
    with pred_path.open("r", encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
                if "id" in r:
                    done.add(r["id"])
            except Exception:
                pass
    return done


def load_existing_totals(pred_path: Path) -> Dict[str, Any]:
    totals = {
        "records": 0, "parsable_yesno": 0, "reprompts": 0,
        "input_tokens": 0, "output_tokens": 0, "total_tokens": 0,
        "estimated_cost_usd": 0.0, "cost_known": True,
    }
    if not pred_path.exists():
        return totals
    with pred_path.open("r", encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
            except Exception:
                continue
            totals["records"] += 1
            if r.get("pred") in ("YES", "NO"):
                totals["parsable_yesno"] += 1
            if r.get("reprompt_used"):
                totals["reprompts"] += 1
            u = r.get("usage") or {}
            totals["input_tokens"] += int(u.get("input_tokens", 0) or 0)
            totals["output_tokens"] += int(u.get("output_tokens", 0) or 0)
            totals["total_tokens"] += int(u.get("total_tokens", 0) or 0)
            c = r.get("estimated_cost_usd")
            if c is None:
                totals["cost_known"] = False
            else:
                totals["estimated_cost_usd"] += float(c)
    return totals


def write_json_atomic(path: Path, obj: Dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2), encoding="utf-8")
    tmp.replace(path)


def _http_post_json(url: str, payload: Dict[str, Any], headers: Dict[str, str], timeout_s: int) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        out = resp.read()
    return json.loads(out.decode("utf-8", errors="ignore"))


def load_pricing(path: str) -> Dict[str, Any]:
    if not path:
        return {}
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Pricing JSON not found: {path}")
    return json.loads(p.read_text(encoding="utf-8"))


def pricing_for(pricing: Dict[str, Any], provider: str, model: str) -> Optional[Dict[str, float]]:
    row = pricing.get(f"{provider}:{model}") or pricing.get(f"{provider}:default")
    if not row:
        return None
    return {
        "input_per_1m": float(row.get("input_per_1m", 0.0)),
        "output_per_1m": float(row.get("output_per_1m", 0.0)),
    }


def make_usage(input_tokens: int, output_tokens: int, estimated: bool, raw_usage: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {
        "input_tokens": int(input_tokens or 0),
        "output_tokens": int(output_tokens or 0),
        "total_tokens": int((input_tokens or 0) + (output_tokens or 0)),
        "estimated": bool(estimated),
        "raw": raw_usage or {},
    }


def estimate_cost_usd(usage: Dict[str, Any], price: Optional[Dict[str, float]]) -> Optional[float]:
    if not price:
        return None
    return (
        (int(usage.get("input_tokens", 0) or 0) / 1_000_000.0) * price["input_per_1m"]
        + (int(usage.get("output_tokens", 0) or 0) / 1_000_000.0) * price["output_per_1m"]
    )


def ollama_generate(args, model: str, prompt: str):
    # Default generation allowance for direct-answer models.
    # GPT-OSS continues reasoning internally even with think=False,
    # so it needs more room to reach the final response field.
    if args.ollama_num_predict > 0:
        num_predict = args.ollama_num_predict
    elif model.startswith("gpt-oss:"):
        num_predict = 512
    else:
        num_predict = 32

    j = _http_post_json(
        args.ollama_host.rstrip("/") + "/api/generate",
        {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "think": False,
            "options": {
                "temperature": 0,
                "num_predict": num_predict,
            },
        },
        {
            "Content-Type": "application/json",
            "Connection": "close",
        },
        args.timeout_s,
    )

    text = j.get("response", "") or ""

    if "prompt_eval_count" in j or "eval_count" in j:
        usage = make_usage(
            int(j.get("prompt_eval_count", 0) or 0),
            int(j.get("eval_count", 0) or 0),
            False,
            {
                "prompt_eval_count": j.get("prompt_eval_count"),
                "eval_count": j.get("eval_count"),
                "thinking": j.get("thinking"),
                "done_reason": j.get("done_reason"),
                "num_predict": num_predict,
            },
        )
    else:
        usage = make_usage(
            estimate_tokens(prompt),
            estimate_tokens(text),
            True,
            {
                "num_predict": num_predict,
            },
        )

    return text, usage


def openai_generate(args, model: str, prompt: str) -> Tuple[str, Dict[str, Any]]:
    if not args.openai_api_key:
        raise RuntimeError("OPENAI_API_KEY not set")
    j = _http_post_json(
        args.openai_base_url.rstrip("/") + "/chat/completions",
        {"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0, "max_tokens": 4},
        {"Content-Type": "application/json", "Authorization": f"Bearer {args.openai_api_key}"},
        args.timeout_s,
    )
    text = (((j.get("choices") or [{}])[0].get("message") or {}).get("content")) or ""
    raw = j.get("usage") or {}
    usage = make_usage(int(raw.get("prompt_tokens", 0) or 0), int(raw.get("completion_tokens", 0) or 0), False, raw) if raw else make_usage(estimate_tokens(prompt), estimate_tokens(text), True)
    return text, usage


def anthropic_generate(args, model: str, prompt: str) -> Tuple[str, Dict[str, Any]]:
    if not args.anthropic_api_key:
        raise RuntimeError("ANTHROPIC_API_KEY not set")

    # Opus 5.5 requires adaptive thinking and rejects temperature/top_p/top_k.
    if model == "claude-opus-5-5":
        payload = {
            "model": model,
            "max_tokens": 512,
            "thinking": {
                "type": "adaptive"
            },
            "output_config": {
                "effort": "low"
            },
            "messages": [
                {
                    "role": "user",
                    "content": prompt
                }
            ]
        }
    else:
        # Preserve original settings for Opus 4.6 and other older Claude models.
        payload = {
            "model": model,
            "max_tokens": 4,
            "temperature": 0,
            "messages": [
                {
                    "role": "user",
                    "content": prompt
                }
            ]
        }

    j = _http_post_json(
        args.anthropic_base_url.rstrip("/") + "/messages",
        payload,
        {
            "Content-Type": "application/json",
            "x-api-key": args.anthropic_api_key,
            "anthropic-version": "2023-06-01",
        },
        args.timeout_s,
    )

    # Opus 5.5 may return thinking blocks before the text block.
    # Find the actual text block instead of assuming content[0].
    content = j.get("content") or []

    text = ""
    for block in content:
        if block.get("type") == "text":
            text = block.get("text", "") or ""
            break

    raw = j.get("usage") or {}

    if raw:
        usage = make_usage(
            int(raw.get("input_tokens", 0) or 0),
            int(raw.get("output_tokens", 0) or 0),
            False,
            raw,
        )
    else:
        usage = make_usage(
            estimate_tokens(prompt),
            estimate_tokens(text),
            True,
        )

    return text, usage

def google_generate(args, model: str, prompt: str) -> Tuple[str, Dict[str, Any]]:
    if not args.google_api_key:
        raise RuntimeError("GOOGLE_API_KEY not set")
    url = f"{args.google_base_url.rstrip('/')}/models/{urllib.parse.quote(model, safe='')}:generateContent?key={urllib.parse.quote(args.google_api_key, safe='')}"
    j = _http_post_json(
        url,
        {"contents": [{"parts": [{"text": prompt}]}], "generationConfig": {"temperature": 0, "maxOutputTokens": 4, "stopSequences": ["\n"]}},
        {"Content-Type": "application/json"},
        args.timeout_s,
    )
    candidates = j.get("candidates") or []
    text = ""
    if candidates:
        parts = (((candidates[0].get("content") or {}).get("parts")) or [])
        if parts:
            text = parts[0].get("text", "") or ""
    raw = j.get("usageMetadata") or {}
    usage = make_usage(int(raw.get("promptTokenCount", 0) or 0), int(raw.get("candidatesTokenCount", 0) or 0), False, raw) if raw else make_usage(estimate_tokens(prompt), estimate_tokens(text), True)
    return text, usage


def generate_once(args, provider: str, model: str, prompt: str) -> Tuple[str, Dict[str, Any]]:
    p = provider.lower()
    if p == "ollama":
        return ollama_generate(args, model, prompt)
    if p in ("openai", "chatgpt"):
        return openai_generate(args, model, prompt)
    if p in ("anthropic", "claude"):
        return anthropic_generate(args, model, prompt)
    if p in ("google", "gemini"):
        return google_generate(args, model, prompt)
    raise RuntimeError(f"Unsupported provider: {provider}")


def generate_with_retries(args, provider: str, model: str, prompt: str) -> Tuple[str, Dict[str, Any]]:
    last = None
    for attempt in range(args.max_retries + 1):
        try:
            return generate_once(args, provider, model, prompt)
        except Exception as e:
            last = e
            if attempt == args.max_retries:
                break
            time.sleep(args.backoff_s * (2 ** attempt))
    raise RuntimeError(f"Failed after retries: {last}")


def combine_usage(a, b):
    return make_usage(
        int(a.get("input_tokens", 0) or 0) + int(b.get("input_tokens", 0) or 0),
        int(a.get("output_tokens", 0) or 0) + int(b.get("output_tokens", 0) or 0),
        bool(a.get("estimated", False) or b.get("estimated", False)),
        {"primary": a.get("raw", {}), "reprompt": b.get("raw", {})},
    )


def worker_call(args, provider: str, model: str, pricing: Dict[str, Any], ex: dict) -> Tuple[str, dict]:
    sid = ex["id"]
    prompt = PROMPT_TEMPLATE.format(code=ex.get("code_clean", ""))
    t0 = time.time()
    pred, raw_resp, reprompt_used = None, "", False
    usage = make_usage(0, 0, True)
    try:
        raw_resp, usage = generate_with_retries(args, provider, model, prompt)
        pred = normalize_yesno(raw_resp)
        if pred is None:
            reprompt_used = True
            raw2, usage2 = generate_with_retries(args, provider, model, REPROMPT_TEMPLATE.format(code=ex.get("code_clean", "")))
            raw_resp = raw_resp + "\n\n--- REPROMPT ---\n\n" + raw2
            usage = combine_usage(usage, usage2)
            pred = normalize_yesno(raw2)
    except Exception as e:
        raw_resp = f"ERROR: {e}"
    price = pricing_for(pricing, provider, model)
    
    return sid, {
        "id": sid,
        "language": ex.get("language"),
        "cwe": ex.get("cwe"),
        "label": int(ex.get("label", 0)),
        "provider": provider,
        "model": model,
        "pred": pred,
        "raw_response": raw_resp,
        "latency_s": round(time.time() - t0, 3),
        "reprompt_used": reprompt_used,
        "usage": usage,
        "pricing": price,
        "estimated_cost_usd": estimate_cost_usd(usage, price),
        "inference_config": {
            "temperature": 0,
            "think": False if provider == "ollama" else None,
            "num_predict": (
                args.ollama_num_predict
                if args.ollama_num_predict > 0
                else (256 if model.startswith("gpt-oss:") else 32)
            ) if provider == "ollama" else None,
        },
    }


def test_provider(args):
    pricing = load_pricing(args.pricing_json)
    print(f"[TEST] provider={args.provider} model={args.model}")
    text, usage = generate_with_retries(args, args.provider.lower(), args.model, "Answer with exactly one word: YES.")
    price = pricing_for(pricing, args.provider.lower(), args.model)
    cost = estimate_cost_usd(usage, price)
    print("[OK] API/model responded")
    print("Response:", repr(text.strip()))
    print("Usage:", json.dumps(usage, indent=2))
    if price:
        print("Pricing:", json.dumps(price, indent=2))
        print(f"Estimated cost: ${cost:.8f}")
    else:
        print("Pricing: not configured; cost not estimated")


def get_batch_ranges(total: int, start_offset: int, limit: int, batch_size: int) -> List[Tuple[int, int]]:
    if start_offset < 0:
        raise ValueError("--start_offset must be >= 0")
    if start_offset >= total:
        return []
    remaining = total - start_offset
    if limit > 0:
        remaining = min(remaining, limit)
    if batch_size <= 0:
        return [(start_offset, remaining)]
    ranges = []
    cur, left = start_offset, remaining
    while left > 0:
        n = min(batch_size, left)
        ranges.append((cur, n))
        cur += n
        left -= n
    return ranges


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", default="ollama")
    ap.add_argument("--model", required=True)
    ap.add_argument("--in_jsonl", default="")
    ap.add_argument("--out_jsonl", default="")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--start_offset", type=int, default=0)
    ap.add_argument("--batch_size", type=int, default=0)
    ap.add_argument("--timeout_s", type=int, default=180)
    ap.add_argument("--max_retries", type=int, default=3)
    ap.add_argument("--backoff_s", type=float, default=2.0)
    ap.add_argument("--checkpoint_every", type=int, default=100)
    ap.add_argument("--sleep_ms", type=int, default=0)
    ap.add_argument("--progress_desc", default="")
    ap.add_argument("--concurrency", type=int, default=1)
    ap.add_argument("--test_only", action="store_true")
    ap.add_argument("--pricing_json", default="")
    ap.add_argument("--ollama_host", default=os.environ.get("OLLAMA_HOST", "http://host.docker.internal:11434"))
    ap.add_argument("--openai_base_url", default=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"))
    ap.add_argument("--anthropic_base_url", default=os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com/v1"))
    ap.add_argument("--google_base_url", default=os.environ.get("GOOGLE_BASE_URL", "https://generativelanguage.googleapis.com/v1beta"))
    ap.add_argument("--openai_api_key", default=os.environ.get("OPENAI_API_KEY", ""))
    ap.add_argument("--anthropic_api_key", default=os.environ.get("ANTHROPIC_API_KEY", ""))
    ap.add_argument("--google_api_key", default=os.environ.get("GOOGLE_API_KEY", ""))
    ap.add_argument("--poll_s", type=int, default=10)
    ap.add_argument("--stuck_grace_s", type=int, default=60)
    ap.add_argument("--ollama_num_predict", type=int, default=0, help=("Override Ollama num_predict. " "0 uses model-specific defaults: 256 for GPT-OSS, 32 otherwise."),)
    args = ap.parse_args()

    if args.test_only:
        test_provider(args)
        return
    if not args.in_jsonl or not args.out_jsonl:
        raise SystemExit("--in_jsonl and --out_jsonl are required unless --test_only is used")

    provider, model = args.provider.lower(), args.model
    pricing = load_pricing(args.pricing_json)
    in_path, out_path = Path(args.in_jsonl), Path(args.out_jsonl)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    state_path = out_path.with_suffix(out_path.suffix + ".state.json")
    dashboard_path = out_path.with_suffix(out_path.suffix + ".dashboard.json")

    total_file = count_jsonl(in_path)
    ranges = get_batch_ranges(total_file, args.start_offset, args.limit, args.batch_size)
    target_total = sum(n for _, n in ranges)
    if target_total <= 0:
        print("No samples selected.")
        return

    done_ids = load_done_ids(out_path)
    existing = load_existing_totals(out_path)
    fout = out_path.open("a", encoding="utf-8")

    n_seen = n_submitted = n_written = n_skipped = n_yesno = 0
    total_input_tokens = int(existing["input_tokens"])
    total_output_tokens = int(existing["output_tokens"])
    total_cost_usd = float(existing["estimated_cost_usd"])
    total_cost_known = bool(existing["cost_known"])
    t0_all = time.time()

    desc = args.progress_desc.strip() or f"{provider}:{model}"
    pbar = tqdm(total=target_total, desc=desc, unit="sample", file=sys.stdout, dynamic_ncols=True)

    def dashboard(status, batch_i=0, total_batches=0):
        completed_this = n_written + n_skipped
        rem = max(0, target_total - completed_this)
        elapsed = time.time() - t0_all
        rate = n_written / elapsed if elapsed > 0 else 0.0
        obj = {
            "status": status,
            "provider": provider,
            "model": model,
            "input_jsonl": str(in_path),
            "output_jsonl": str(out_path),
            "total_file_samples": total_file,
            "selected": {
                "start_offset": args.start_offset,
                "limit": args.limit,
                "batch_size": args.batch_size,
                "target_total": target_total,
                "written_this_run": n_written,
                "skipped_existing_this_run": n_skipped,
                "completed_this_run": completed_this,
                "remaining_this_selection": rem,
                "percent_this_selection": 100.0 * completed_this / target_total,
            },
            "batches": {"current_batch_index": batch_i, "total_batches": total_batches},
            "all_output_file": {"completed_unique_ids": len(done_ids)},
            "tokens_and_cost": {
                "input_tokens_total": total_input_tokens,
                "output_tokens_total": total_output_tokens,
                "total_tokens": total_input_tokens + total_output_tokens,
                "estimated_cost_usd_total": total_cost_usd if total_cost_known else None,
                "cost_known": total_cost_known,
            },
            "timing": {
                "elapsed_s": round(elapsed, 1),
                "rate_new_samples_per_s": rate,
                "eta_s": rem / rate if rate > 0 else None,
            },
        }
        write_json_atomic(dashboard_path, obj)

    def checkpoint(status="running", batch_i=0, total_batches=0):
        fout.flush()
        os.fsync(fout.fileno())
        write_json_atomic(state_path, {
            "status": status,
            "provider": provider,
            "model": model,
            "pricing_json": args.pricing_json,
            "in_jsonl": str(in_path),
            "out_jsonl": str(out_path),
            "start_offset": args.start_offset,
            "limit": args.limit,
            "batch_size": args.batch_size,
            "target_total": target_total,
            "timeout_s": args.timeout_s,
            "max_retries": args.max_retries,
            "checkpoint_every": args.checkpoint_every,
            "concurrency": args.concurrency,
            "totals": {
                "input_tokens": total_input_tokens,
                "output_tokens": total_output_tokens,
                "total_tokens": total_input_tokens + total_output_tokens,
                "estimated_cost_usd": total_cost_usd if total_cost_known else None,
                "cost_known": total_cost_known,
            },
            "progress": {
                "seen": n_seen,
                "submitted": n_submitted,
                "written": n_written,
                "skipped_existing": n_skipped,
                "parsable_yesno": n_yesno,
                "elapsed_s": round(time.time() - t0_all, 1),
            },
        })
        dashboard(status, batch_i, total_batches)

    def write_rec(sid, rec, inflight, batch_i, total_batches):
        nonlocal n_written, n_yesno, total_input_tokens, total_output_tokens, total_cost_usd, total_cost_known
        fout.write(json.dumps(rec, ensure_ascii=False) + "\n")
        done_ids.add(sid)
        n_written += 1
        if rec.get("pred") in ("YES", "NO"):
            n_yesno += 1
        u = rec.get("usage") or {}
        total_input_tokens += int(u.get("input_tokens", 0) or 0)
        total_output_tokens += int(u.get("output_tokens", 0) or 0)
        cost = rec.get("estimated_cost_usd")
        if cost is None:
            total_cost_known = False
        else:
            total_cost_usd += float(cost)
        if n_written % args.checkpoint_every == 0:
            checkpoint("running", batch_i, total_batches)
        if args.sleep_ms:
            time.sleep(args.sleep_ms / 1000.0)
        pbar.update(1)
        postfix = {"batch": f"{batch_i}/{total_batches}", "written": n_written, "skipped": n_skipped, "yesno": n_yesno, "inflight": inflight, "tok": total_input_tokens + total_output_tokens}
        if total_cost_known:
            postfix["cost"] = f"${total_cost_usd:.4f}"
        pbar.set_postfix(**postfix)

    def process_batch(start, count, batch_i, total_batches):
        nonlocal n_seen, n_submitted, n_skipped
        end = start + count
        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            futures, future_start = {}, {}
            hard_stuck_s = args.timeout_s + args.stuck_grace_s

            def submit_one(ex_obj):
                nonlocal n_submitted
                fut = pool.submit(worker_call, args, provider, model, pricing, ex_obj)
                futures[fut] = ex_obj["id"]
                future_start[fut] = time.time()
                n_submitted += 1

            def poll_one():
                if not futures:
                    return False
                try:
                    for fut in as_completed(list(futures.keys()), timeout=args.poll_s):
                        futures.pop(fut, None)
                        future_start.pop(fut, None)
                        sid2, rec = fut.result()
                        write_rec(sid2, rec, len(futures), batch_i, total_batches)
                        return True
                except TimeoutError:
                    return False
                return False

            def drop_stuck():
                now = time.time()
                stuck = [f for f, t in future_start.items() if now - t > hard_stuck_s]
                for f in stuck:
                    sid = futures.get(f, "unknown")
                    try:
                        f.cancel()
                    except Exception:
                        pass
                    futures.pop(f, None)
                    future_start.pop(f, None)
                    rec = {
                        "id": sid, "language": None, "cwe": None, "label": None,
                        "provider": provider, "model": model, "pred": None,
                        "raw_response": f"ERROR: stuck future > {hard_stuck_s}s (dropped by watchdog)",
                        "latency_s": float(hard_stuck_s), "reprompt_used": False,
                        "usage": make_usage(0, 0, True), "pricing": pricing_for(pricing, provider, model),
                        "estimated_cost_usd": None,
                    }
                    write_rec(sid, rec, len(futures), batch_i, total_batches)

            with in_path.open("r", encoding="utf-8") as fin:
                for idx, line in enumerate(fin):
                    if idx < start:
                        continue
                    if idx >= end:
                        break
                    n_seen += 1
                    try:
                        ex_obj = json.loads(line)
                    except Exception:
                        pbar.update(1)
                        continue
                    sid = ex_obj.get("id")
                    if not sid:
                        pbar.update(1)
                        continue
                    if sid in done_ids:
                        n_skipped += 1
                        pbar.update(1)
                        pbar.set_postfix(batch=f"{batch_i}/{total_batches}", written=n_written, skipped=n_skipped)
                        continue
                    while len(futures) >= max(1, args.concurrency * 2):
                        if not poll_one():
                            drop_stuck()
                    submit_one(ex_obj)

                while futures:
                    if not poll_one():
                        drop_stuck()

        checkpoint("running", batch_i, total_batches)

    try:
        total_batches = len(ranges)
        dashboard("starting", 0, total_batches)
        for batch_i, (start, count) in enumerate(ranges, start=1):
            print(f"\n[BATCH {batch_i}/{total_batches}] offset={start} count={count}")
            process_batch(start, count, batch_i, total_batches)
        checkpoint("done", total_batches, total_batches)
    finally:
        pbar.close()
        fout.close()

    print(f"Wrote/updated: {out_path}")
    print(f"State: {state_path}")
    print(f"Dashboard: {dashboard_path}")
    if total_cost_known:
        print(f"Estimated total cost in output file: ${total_cost_usd:.6f}")
    else:
        print("Estimated total cost: unavailable because pricing was not configured for all requests")


if __name__ == "__main__":
    main()
