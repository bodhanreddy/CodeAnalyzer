"""Retrieval-quality benchmark: does a slice contain what a task needs, and little else?

Each case names a target, the functions a reader MUST see to do the task
(``required``) and functions that are known to be irrelevant (``irrelevant``).
Precision and recall are computed over the functions in the slice, target excluded.

    python -m benchmarks.retrieval_run            # scorecard
    python -m benchmarks.retrieval_run --update   # re-record the baseline after review

The recorded baseline (benchmarks/golden/retrieval_baseline.json) is the "configuration A"
every later change is compared against.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List

from analyzer.pipeline import analyze_codebase, slice_and_optimize_symbol

ROOT = Path(__file__).resolve().parent
BASELINE = ROOT / "golden" / "retrieval_baseline.json"

CASES: List[Dict[str, Any]] = [
    {
        "name": "debug wrong totals in process_payment",
        "project": "orders", "target": "process_payment",
        "required": ["calculate_total", "apply_discount", "validate_coupon"],
        "irrelevant": ["log_event", "send_receipt", "generate_invoice"],
    },
    {
        "name": "change discount rule in apply_discount",
        "project": "orders", "target": "apply_discount",
        "required": ["validate_coupon"],
        "irrelevant": ["log_event", "send_receipt", "generate_invoice", "process_payment"],
    },
    {
        "name": "change tax in calculate_total",
        "project": "orders", "target": "calculate_total",
        "required": ["apply_discount", "validate_coupon"],
        "irrelevant": ["log_event", "send_receipt", "generate_invoice"],
    },
]


def run_case(case: Dict[str, Any], depth: int = 2) -> Dict[str, Any]:
    summary = analyze_codebase(str(ROOT / "retrieval" / case["project"]), exclude_tests=False)
    ctx, _, _, _ = slice_and_optimize_symbol(summary, case["target"], max_depth=depth, run_verification=False)
    got = {s.split("::")[-1] for s in ctx.included_symbols} - {ctx.target_symbol}
    required, bad = set(case["required"]), set(case["irrelevant"])
    hit = got & required
    precision = len(hit) / len(got) if got else 1.0
    recall = len(hit) / len(required) if required else 1.0
    return {
        "case": case["name"], "retrieved": sorted(got),
        "missed": sorted(required - got), "noise": sorted(got & bad),
        "precision": round(precision, 3), "recall": round(recall, 3),
        "tokens": ctx.sliced_est_tokens,
    }


def run_all() -> Dict[str, Any]:
    rows = [run_case(c) for c in CASES]
    n = len(rows)
    return {
        "cases": rows,
        "mean_precision": round(sum(r["precision"] for r in rows) / n, 3),
        "mean_recall": round(sum(r["recall"] for r in rows) / n, 3),
        "mean_tokens": round(sum(r["tokens"] for r in rows) / n, 1),
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m benchmarks.retrieval_run")
    ap.add_argument("--update", action="store_true", help="re-record the baseline")
    args = ap.parse_args(argv)
    result = run_all()
    if args.update:
        BASELINE.parent.mkdir(exist_ok=True)
        BASELINE.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
        print(f"recorded {BASELINE}")
    for r in result["cases"]:
        print(f"{r['case']}\n  P={r['precision']} R={r['recall']} tokens={r['tokens']}"
              f"  missed={r['missed'] or '-'}  noise={r['noise'] or '-'}")
    print(f"mean P={result['mean_precision']} R={result['mean_recall']} tokens={result['mean_tokens']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
