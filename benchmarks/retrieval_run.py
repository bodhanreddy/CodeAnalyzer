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
from analyzer.slice_retrieval import retrieve_context

ROOT = Path(__file__).resolve().parent
BASELINE = ROOT / "golden" / "retrieval_baseline.json"  # configuration A: fixed-depth callee slice
SLICE_BASELINE = ROOT / "golden" / "retrieval_slice.json"  # configuration B: dependence-guided retrieval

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
    {
        "name": "total of a cart (a formatting helper and an audit call do not matter)",
        "project": "shop", "target": "checkout",
        "required": ["price_line", "lookup_price"],
        "irrelevant": ["format_currency", "audit_checkout", "write_log"],
    },
    {
        "name": "report rows (callees fill a list passed to them)",
        "project": "shop", "target": "build_report",
        "required": ["add_header", "add_rows"],
        "irrelevant": ["send_metrics"],
    },
    {
        # Known gap of configuration B: no alias analysis, so a mutation through an alias is missed.
        "name": "mutation through an alias (known gap)",
        "project": "shop", "target": "aliased",
        "required": ["fill_via_alias"],
        "irrelevant": ["send_metrics"],
    },
]


def run_case(case: Dict[str, Any], depth: int = 2, config: str = "A") -> Dict[str, Any]:
    summary = analyze_codebase(str(ROOT / "retrieval" / case["project"]), exclude_tests=False)
    if config == "B":
        res = retrieve_context(summary.dependency_graph, case["target"], max_depth=depth + 1)
        got = {k.split("::")[-1] for k in res.included_keys} - {res.target.split("::")[-1]}
        tokens = res.tokens
    else:
        ctx, _, _, _ = slice_and_optimize_symbol(summary, case["target"], max_depth=depth, run_verification=False)
        got = {s.split("::")[-1] for s in ctx.included_symbols} - {ctx.target_symbol}
        tokens = ctx.sliced_est_tokens
    required, bad = set(case["required"]), set(case["irrelevant"])
    hit = got & required
    precision = len(hit) / len(got) if got else 1.0
    recall = len(hit) / len(required) if required else 1.0
    return {
        "case": case["name"], "retrieved": sorted(got),
        "missed": sorted(required - got), "noise": sorted(got & bad),
        "precision": round(precision, 3), "recall": round(recall, 3),
        "tokens": tokens,
    }


def run_all(config: str = "A") -> Dict[str, Any]:
    rows = [run_case(c, config=config) for c in CASES]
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
    ap.add_argument("--config", choices=["A", "B"], default="A",
                    help="A: fixed-depth callee slice (default); B: dependence-guided retrieval")
    args = ap.parse_args(argv)
    result = run_all(args.config)
    if args.update:
        target = SLICE_BASELINE if args.config == "B" else BASELINE
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
        print(f"recorded {target}")
    for r in result["cases"]:
        print(f"{r['case']}\n  P={r['precision']} R={r['recall']} tokens={r['tokens']}"
              f"  missed={r['missed'] or '-'}  noise={r['noise'] or '-'}")
    print(f"mean P={result['mean_precision']} R={result['mean_recall']} tokens={result['mean_tokens']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
