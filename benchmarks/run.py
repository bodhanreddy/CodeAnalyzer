"""Ground-truth benchmark for the analyzer.

    python -m benchmarks.run            # print the scorecard
    python -m benchmarks.run --json     # machine-readable

Detection corpus
    benchmarks/detection/bad/*.py   lines annotated ``# expect: RULE-ID[, RULE-ID]`` (``# gap: RULE-ID`` marks a bug the
                                    analyzer is known to miss; reported, never failing) (or ``# expect-next:`` on the
                                    line above, when a trailing comment would change the result)
                                    must produce exactly those findings on that line.
    benchmarks/detection/safe/*.py  must produce no findings at all.
    (CMP-001 "complexity hints" are ignored: they are advice, not defects.)

Context corpus
    benchmarks/context/<project>/   small projects used by CONTEXT_CASES below:
                                    required code present, unrelated code absent, and
                                    the slice must still RUN and return the same results
                                    as the original function.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
import types
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from analyzer.context_reducer import SymbolError
from analyzer.pipeline import analyze_codebase, slice_and_optimize_symbol
from analyzer.verifier import verify_optimization

from .optimization_cases import CASES as OPTIMIZATION_CASES

ROOT = Path(__file__).resolve().parent
IGNORED_RULES = {"CMP-001"}
_EXPECT = re.compile(r"#\s*(?P<kind>expect|gap)(?P<next>-next)?:\s*(?P<ids>[A-Z]+-\d+(?:\s*,\s*[A-Z]+-\d+)*)")


# ------------------------------------------------------------------ detection


def _expected(path: Path, kind: str = "expect") -> Set[Tuple[int, str]]:
    found: Set[Tuple[int, str]] = set()
    for number, text in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = _EXPECT.search(text)
        if m and m.group("kind") == kind:
            target_line = number + 1 if m.group("next") else number
            for rule in m.group("ids").split(","):
                found.add((target_line, rule.strip()))
    return found


def run_detection() -> Dict[str, Any]:
    tp: Dict[str, int] = defaultdict(int)
    fp: Dict[str, int] = defaultdict(int)
    fn: Dict[str, int] = defaultdict(int)
    problems: List[str] = []
    known_gaps = 0

    for kind in ("bad", "safe"):
        for path in sorted((ROOT / "detection" / kind).glob("*.py")):
            expected = _expected(path) if kind == "bad" else set()
            gaps = _expected(path, "gap") if kind == "bad" else set()
            summary = analyze_codebase(str(path), exclude_tests=False)
            actual = {(i.line, i.rule_id) for i in summary.issues if i.rule_id not in IGNORED_RULES}
            for line, rule in sorted(expected & actual):
                tp[rule] += 1
            for line, rule in sorted(gaps & actual):
                problems.append(f"GAP NOW DETECTED {rule} at {path.name}:{line} - change '# gap:' to '# expect:'")
            known_gaps += len(gaps - actual)
            for line, rule in sorted(actual - expected - gaps):
                fp[rule] += 1
                problems.append(f"FALSE POSITIVE {rule} at {path.name}:{line}")
            for line, rule in sorted(expected - actual):
                fn[rule] += 1
                problems.append(f"MISSED        {rule} at {path.name}:{line}")

    rules = sorted(set(tp) | set(fp) | set(fn))
    table = {}
    for r in rules:
        p = tp[r] / (tp[r] + fp[r]) if tp[r] + fp[r] else 1.0
        rec = tp[r] / (tp[r] + fn[r]) if tp[r] + fn[r] else 1.0
        table[r] = {"tp": tp[r], "fp": fp[r], "fn": fn[r], "precision": round(p, 3), "recall": round(rec, 3)}
    total_tp, total_fp, total_fn = sum(tp.values()), sum(fp.values()), sum(fn.values())
    return {
        "per_rule": table,
        "precision": round(total_tp / (total_tp + total_fp), 3) if total_tp + total_fp else 1.0,
        "recall": round(total_tp / (total_tp + total_fn), 3) if total_tp + total_fn else 1.0,
        "known_gaps": known_gaps,
        "problems": problems,
    }


# -------------------------------------------------------------------- context

CONTEXT_CASES: List[Dict[str, Any]] = [
    {
        "name": "cross-file constant, helper and imports",
        "project": "shop", "symbol": "price_with_tax",
        "args": [("100, 'eu'",), ("50, 'xx'",)],
        "include": ["TAX_RATE = 0.18", "REGION_FEES", "def round_money", "import math", "price_with_tax(subtotal, region)"],
        "exclude": ["UNUSED_FLAG", "unrelated_report", "import csv", "from config import"],
    },
    {
        "name": "target that calls a helper that calls a helper",
        "project": "shop", "symbol": "checkout",
        "args": [("[{'price': 10}, {'price': 5}],",)],
        "include": ["def price_with_tax", "def round_money", "TAX_RATE = 0.18"],
        "exclude": ["UNUSED_FLAG", "unrelated_report"],
    },
    {
        "name": "same-file global",
        "project": "shop", "symbol": "discounted",
        "args": [("100, SimpleNamespace(tier='gold')",), ("100, SimpleNamespace(tier='none')",)],
        "include": ["DISCOUNTS = "],
        "exclude": ["UNUSED_FLAG"],
    },
    {
        "name": "decorator and the global it uses",
        "project": "shop", "symbol": "fib",
        "args": [("10",)],
        "include": ["@functools.lru_cache", "CACHE_SIZE = 8", "import functools"],
        "exclude": [],
    },
    {
        "name": "depth limit is honoured and reported",
        "project": "shop", "symbol": "checkout", "max_depth": 1,
        "include": ["def price_with_tax"],
        "exclude": ["def round_money"],
        "expect_depth_limited": ["round_money"],
        "run": False,  # intentionally incomplete: round_money is cut off
    },
    {
        "name": "duplicate names are reported, not guessed",
        "project": "ambiguous", "symbol": "validate",
        "error_contains": ["ambiguous", "a.py::validate", "b.py::validate"],
    },
    {
        "name": "file prefix disambiguates",
        "project": "ambiguous", "symbol": "b.py::validate",
        "include": ["return x < 0"], "exclude": ["return x > 0"],
        "args": [("-1",)], "run_symbol": "validate", "run_file": "b",
    },
    {
        "name": "aliased cross-file imports keep their meaning", "project": "inventory", "symbol": "fee_for",
        "args": [("100, 'pro'",), ("0, 'basic'",)],
        "include": ["BASE_RATE = ", "TIERS = ", "Decimal as D"],
        "exclude": ["LOG_PREFIX", "REGISTRY", "import json", "from rates import"],
    },
    {
        "name": "default value references a module constant", "project": "inventory", "symbol": "Warehouse.add",
        "include": ["LOW_WATER = 5", "class Warehouse", "capacity = 100", "def __init__"],
        "exclude": ["LOG_PREFIX", "js.dumps", "import json"],
    },
    {
        "name": "dataclass argument pulls in the module constant", "project": "inventory", "symbol": "restock_needed",
        "args": [("SimpleNamespace(qty=3)",), ("SimpleNamespace(qty=9)",)],
        "include": ["LOW_WATER = 5"],
        "exclude": ["REGISTRY", "class Warehouse"],
    },
    {
        "name": "module-level mutable state is included when the function uses it", "project": "inventory", "symbol": "register",
        "include": ["REGISTRY = {}"],
        "exclude": ["LOW_WATER", "TIERS"],
    },
    {
        "name": "closure helper stays inside its owner", "project": "inventory", "symbol": "outer",
        "args": [("[1, 2, 3],",)],
        "include": ["scale = 2", "def inner"],
        "exclude": ["REGISTRY"],
    },
    {
        "name": "async function pulls its dependency", "project": "inventory", "symbol": "fetch_fee",
        "include": ["def fee_for", "BASE_RATE = "],
        "exclude": ["LOW_WATER"],
        "run": False,
    },
    {
        "name": "typo suggests the right symbol",
        "project": "shop", "symbol": "price_with_tx",
        "error_contains": ["not found", "price_with_tax"],
    },
]


def _load_original(project_dir: Path, module: str):
    sys.path.insert(0, str(project_dir))
    try:
        spec = importlib.util.spec_from_file_location(f"_bench_{module}", project_dir / f"{module}.py")
        mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        return mod
    finally:
        sys.path.remove(str(project_dir))
        for name in ("config", "pricing", "cart", "discounts", "decorated", "a", "b", "rates", "stock"):
            sys.modules.pop(name, None)


def _module_of(summary, symbol: str, project_dir: Path) -> str:
    for info in summary.ast_infos.values():
        if any(fn.qualname == symbol for fn in info.functions.values()):
            return Path(info.file_path).stem
    raise LookupError(symbol)


def run_context() -> Dict[str, Any]:
    results = []
    for case in CONTEXT_CASES:
        project_dir = ROOT / "context" / case["project"]
        summary = analyze_codebase(str(project_dir), exclude_tests=False)
        failures: List[str] = []
        try:
            ctx, _, _, _ = slice_and_optimize_symbol(
                summary, case["symbol"], max_depth=case.get("max_depth", 2), run_verification=False
            )
        except SymbolError as exc:
            msg = str(exc)
            if "error_contains" not in case:
                failures.append(f"unexpected SymbolError: {msg}")
            for needle in case.get("error_contains", []):
                if needle not in msg:
                    failures.append(f"error message lacks {needle!r}")
            results.append({"case": case["name"], "passed": not failures, "failures": failures})
            continue
        if "error_contains" in case:
            results.append({"case": case["name"], "passed": False, "failures": ["expected a SymbolError"]})
            continue

        code = ctx.sliced_code
        failures += [f"missing: {s!r}" for s in case.get("include", []) if s not in code]
        failures += [f"should be absent: {s!r}" for s in case.get("exclude", []) if s in code]
        for name in case.get("expect_depth_limited", []):
            if name not in ctx.excluded.get("depth_limited_callees", []):
                failures.append(f"depth-limited callee {name!r} not reported")

        if case.get("run", True) and case.get("args"):
            name = case.get("run_symbol", ctx.target_symbol)
            module = case.get("run_file") or _module_of(summary, ctx.target_symbol, project_dir)
            original = getattr(_load_original(project_dir, module), name)
            ns: Dict[str, Any] = {}
            try:
                exec(compile(code, "<slice>", "exec"), ns)  # trusted benchmark fixtures only
                sliced_fn = ns[name]
                for (arg_src,) in case["args"]:
                    env = {"SimpleNamespace": types.SimpleNamespace}
                    a = eval(f"({arg_src})", env)
                    a = a if isinstance(a, tuple) else (a,)
                    if sliced_fn(*a) != original(*a):
                        failures.append(f"slice result differs from original for args {arg_src}")
            except Exception as exc:  # noqa: BLE001 - any failure to run the slice is a completeness failure
                failures.append(f"slice does not run on its own: {type(exc).__name__}: {exc}")
        results.append({"case": case["name"], "passed": not failures, "failures": failures})

    passed = sum(1 for r in results if r["passed"])
    return {"cases": results, "passed": passed, "total": len(results)}


# --------------------------------------------------------------------- golden

GOLDEN = ROOT / "golden" / "sample_project.json"
SAMPLE = ROOT.parent / "sample_project"


def _golden_snapshot() -> List[Dict[str, Any]]:
    summary = analyze_codebase(str(SAMPLE), exclude_tests=True)
    rows = [
        {"rule": i.rule_id, "file": Path(i.file_path).name, "line": i.line, "symbol": i.symbol,
         "severity": i.severity.value, "confidence": i.confidence}
        for i in summary.issues
    ]
    return sorted(rows, key=lambda r: (r["file"], r["line"], r["rule"]))


def run_golden(update: bool = False) -> Dict[str, Any]:
    """Every finding on the bundled sample project must stay exactly as recorded.

    A difference means a rule changed behavior.  If the change is intended, review it
    and re-record with ``python -m benchmarks.run --update-golden``.
    """
    current = _golden_snapshot()
    if update:
        GOLDEN.write_text(json.dumps(current, indent=1) + "\n", encoding="utf-8")
        return {"updated": True, "added": [], "removed": []}
    recorded = json.loads(GOLDEN.read_text(encoding="utf-8")) if GOLDEN.exists() else []
    as_key = lambda r: json.dumps(r, sort_keys=True)  # noqa: E731
    cur, rec = {as_key(r) for r in current}, {as_key(r) for r in recorded}
    return {"updated": False, "added": sorted(cur - rec), "removed": sorted(rec - cur)}


# --------------------------------------------------------------- optimizations


def run_optimizations() -> Dict[str, Any]:
    """Does the verifier accept good rewrites, reject bad ones, and measure speed-ups?"""
    rows = []
    for case in OPTIMIZATION_CASES:
        result = verify_optimization(
            case["symbol"], case["original"], case["candidate"],
            test_inputs=case["inputs"], iterations=20,
        )
        accepted = result.verified
        agrees = accepted == case["correct"]
        row = {
            "case": case["name"], "correct_candidate": case["correct"], "accepted": accepted,
            "known_gap": bool(case.get("known_gap")), "agrees": agrees,
            "speedup": round(result.speedup_factor, 2),
        }
        if case.get("faster") and accepted and result.speedup_factor <= 1.05:
            row["agrees"] = False
            row["problem"] = f"expected a measurable speed-up, got {result.speedup_factor:.2f}x"
        rows.append(row)
    gate = [r for r in rows if not r["known_gap"]]
    return {
        "cases": rows,
        "false_accepts": sum(1 for r in gate if r["accepted"] and not r["correct_candidate"]),
        "false_rejects": sum(1 for r in gate if not r["accepted"] and r["correct_candidate"]),
        "passed": sum(1 for r in gate if r["agrees"]),
        "total": len(gate),
        "known_gaps_missed": sum(1 for r in rows if r["known_gap"] and not r["agrees"]),
        "known_gaps": sum(1 for r in rows if r["known_gap"]),
    }


# ----------------------------------------------------------------------- main


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m benchmarks.run", description="Run the analyzer's ground-truth benchmark.")
    ap.add_argument("--json", action="store_true", help="Print results as JSON")
    ap.add_argument("--update-golden", action="store_true", help="Re-record benchmarks/golden/sample_project.json after reviewing a deliberate change")
    args = ap.parse_args(argv)
    if args.update_golden:
        run_golden(update=True)
        print(f"recorded {GOLDEN}")
        return 0
    det, ctx, opt, gold = run_detection(), run_context(), run_optimizations(), run_golden()
    if args.json:
        print(json.dumps({"detection": det, "context": ctx, "optimizations": opt, "golden": gold}, indent=2))
    else:
        print("DETECTION (known bugs vs. safe code)")
        print(f"  {'rule':<10}{'TP':>4}{'FP':>4}{'FN':>4}  precision  recall")
        for rule, m in det["per_rule"].items():
            print(f"  {rule:<10}{m['tp']:>4}{m['fp']:>4}{m['fn']:>4}  {m['precision']:>9}  {m['recall']:>6}")
        print(f"  overall precision={det['precision']}  recall={det['recall']}  (documented gaps: {det['known_gaps']})")
        for p in det["problems"]:
            print("   !", p)
        print(f"\nCONTEXT SLICES  {ctx['passed']}/{ctx['total']} passed")
        for r in ctx["cases"]:
            print(f"  [{'ok' if r['passed'] else 'FAIL'}] {r['case']}")
            for f in r["failures"]:
                print("        -", f)
        print(f"\nOPTIMIZATION VERIFICATION  {opt['passed']}/{opt['total']} verdicts correct "
              f"(false accepts={opt['false_accepts']}, false rejects={opt['false_rejects']})")
        for r in opt["cases"]:
            tag = "known gap" if r["known_gap"] else ("ok" if r["agrees"] else "FAIL")
            verdict = "accepted" if r["accepted"] else "rejected"
            speed = f", {r['speedup']}x" if r["accepted"] else ""
            print(f"  [{tag}] {r['case']}: {verdict}{speed}")
        print(f"  the verifier judged {opt['known_gaps_missed']}/{opt['known_gaps']} documented known-gap cases wrongly (expected: they show its limits)")
        print(f"\nGOLDEN (sample project findings): {'unchanged' if not gold['added'] and not gold['removed'] else 'CHANGED'}")
        for line in gold["added"]:
            print("   + new:", line)
        for line in gold["removed"]:
            print("   - gone:", line)
    ok = not gold["added"] and not gold["removed"] and opt["passed"] == opt["total"] and det["precision"] == 1.0 and det["recall"] == 1.0 and ctx["passed"] == ctx["total"]
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
