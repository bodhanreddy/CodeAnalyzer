from __future__ import annotations

import ast
import json
import re
import sys
import tokenize
from pathlib import Path
from typing import List, Optional
import argparse

from .cfg_taint import analyze_taint_in_file, build_cfg
from .patcher import generate_unified_diff
from .program_dependence_graph import build_pdg
from .slice_retrieval import retrieve_context
from .confidence import at_least
from .context_reducer import SymbolError
from .isolation import DEFAULT_TIMEOUT
from .pipeline import analyze_codebase, slice_and_optimize_symbol
from .reporter import render_html_report
from .sarif import write_sarif


def apply_confidence_filter(data: dict, minimum: str) -> dict:
    """Keep findings at or above ``minimum`` confidence; record how many were hidden."""
    kept = [i for i in data["issues"] if at_least(i.get("confidence", "medium"), minimum)]
    out = dict(data)
    out["issues"] = kept
    out["hidden_by_confidence"] = len(data["issues"]) - len(kept)
    out["min_confidence"] = minimum
    out["total_issues"] = len(kept)
    out["ai_escalation_issues"] = sum(1 for i in kept if i["requires_ai"])
    for key, field in (("by_category", "category"), ("by_severity", "severity"), ("by_confidence", "confidence")):
        counts: dict = {}
        for i in kept:
            counts[i[field]] = counts.get(i[field], 0) + 1
        out[key] = counts
    return out


def _print_analysis_summary(summary_dict: dict, top: int = 15) -> None:
    print(f"Files analyzed : {summary_dict['files_analyzed']}")
    print(f"Total LOC      : {summary_dict['total_loc']}")
    print(f"Functions      : {summary_dict['total_functions']}")
    print(f"Classes        : {summary_dict['total_classes']}")
    hidden = summary_dict.get("hidden_by_confidence", 0)
    hidden_note = (
        f" (+{hidden} hidden: confidence below '{summary_dict['min_confidence']}'; --min-confidence low shows them)"
        if hidden else ""
    )
    print(f"Total issues   : {summary_dict['total_issues']}{hidden_note}")
    print(f"By category    : {summary_dict['by_category']}")
    print(f"By severity    : {summary_dict['by_severity']}")
    print(f"By confidence  : {summary_dict['by_confidence']}")
    metrics = summary_dict.get("quality_metrics", {})
    if metrics:
        print(
            "Quality metrics: "
            f"avg cyclomatic={metrics.get('average_cyclomatic_complexity', 0)}, "
            f"max cognitive={metrics.get('maximum_cognitive_complexity', 0)} ({metrics.get('most_complex_function')}), "
            f"functions >50 LOC={metrics.get('functions_over_50_lines', 0)}, "
            f"parse errors={metrics.get('files_with_parse_errors', 0)}"
        )
    skipped = summary_dict.get("skipped_files") or {}
    if skipped:
        print("Not analyzed   : " + ", ".join(f"{n} x {ext}" for ext, n in list(skipped.items())[:6]))
    shown = _rank_issues(summary_dict["issues"])
    limit = top if top and top > 0 else len(shown)
    print(f"\nDetected Issues (ranked by severity, then complexity; showing {min(limit, len(shown))} of {len(shown)}):")
    for iss in shown[:limit]:
        ai_tag = " [AI-ESCALATE]" if iss["requires_ai"] else ""
        fname = Path(iss["file_path"]).name
        ev = iss.get("evidence") or {}
        notes = []
        if "cognitive_complexity" in ev:
            notes.append(f"(cognitive={ev['cognitive_complexity']}, cyclomatic={ev['cyclomatic_complexity']}, lines={ev['source_lines']})")
        if ev.get("also_reported_as"):
            notes.append(f"(+{ev['also_reported_as']})")
        extra = (" " + " ".join(notes)) if notes else ""
        print(
            f"  - [{iss['rule_id']}] {iss['severity'].upper()} ({iss['category']}, {iss['confidence']} confidence) "
            f"{fname}:{iss['line']} ({iss['symbol'] or 'module'}): {iss['title']}{extra}{ai_tag}"
        )
    if len(shown) > limit:
        print(f"  ... {len(shown) - limit} more not shown (use --top 0 for all, or --json)")


_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _rank_issues(issues: List[dict]) -> List[dict]:
    """Most severe first; within a severity, the most complex hotspots first."""
    def key(iss: dict) -> tuple:
        ev = iss.get("evidence") or {}
        return (_SEVERITY_ORDER.get(iss["severity"], 5), -ev.get("cognitive_complexity", 0), iss["file_path"], iss["line"])
    return sorted(issues, key=key)


def _print_slice_report(sl) -> None:
    """Human-readable account of exactly what the slice contains and omits."""
    ex = sl.excluded or {}
    print(f"Target           : {sl.target_symbol}  ({Path(sl.target_file).name})")
    print(f"Functions        : {', '.join(sl.included_symbols)}")
    print(f"Globals          : {', '.join(sl.included_globals) or '-'}")
    print(f"Classes          : {', '.join(sl.included_classes) or '-'}")
    print(f"Imports          : {len(sl.relevant_imports)}")
    print(f"Call sites       : {len(sl.call_sites)}")
    for s in sl.call_sites:
        print(f"    {Path(s['file']).name}:{s['line']}  {s['code']}")
    print(f"Findings         : {len(sl.issues)} relevant to included code")
    print("Left out:")
    print(f"  beyond --depth : {', '.join(ex.get('depth_limited_callees', [])) or '-'}")
    print(f"  library calls  : {', '.join(ex.get('external_calls', [])) or '-'}")
    print(f"  other functions in included files: {ex.get('unrelated_functions_in_included_files', 0)}")
    print(f"  other files    : {ex.get('files_not_included', 0)}")
    print(f"Size             : {sl.sliced_lines} of {sl.original_lines} lines "
          f"(~{sl.sliced_est_tokens} of ~{sl.original_est_tokens} tokens, estimated at 4 chars/token; "
          f"{sl.reduction_pct:.1f}% smaller)")


def run_demo() -> int:
    sample_dir = Path(__file__).resolve().parent.parent / "sample_project"
    if not sample_dir.exists():
        print(f"Sample project not found at {sample_dir}", file=sys.stderr)
        return 1

    print("=" * 72)
    print("RULE-DRIVEN INTELLIGENT CODE ANALYSIS & OPTIMIZATION DEMO (v2.1)")
    print("=" * 72)
    summary = analyze_codebase(str(sample_dir), exclude_tests=True)
    _print_analysis_summary(summary.to_dict())

    print("\n" + "=" * 72)
    print("CONTEXT REDUCTION, BYTECODE PROFILE & VERIFICATION: 'build_csv_report'")
    print("=" * 72)
    rows_arg = [{"id": i, "name": f"item_{i}", "score": i * 1.5} for i in range(250)]
    test_inputs = [(([rows_arg[0]],), {}), ((rows_arg,), {})]

    ctx_slice, _, proposal, verification = slice_and_optimize_symbol(
        summary, "build_csv_report", test_inputs=test_inputs, iterations=40
    )
    print(f"Included symbols : {ctx_slice.included_symbols}")
    print(f"Original codebase: {ctx_slice.original_lines} lines / ~{ctx_slice.original_est_tokens} est. tokens (4 chars/token estimate)")
    print(f"Reduced slice    : {ctx_slice.sliced_lines} lines / {ctx_slice.sliced_est_tokens} est. tokens")
    print(f"Context reduction: {ctx_slice.reduction_pct:.1f}%")

    if proposal:
        print(f"\nOptimization Strategy: {proposal.strategy}")
        print(f"Rationale            : {proposal.rationale}")
        print("\nUnified Diff:")
        print(generate_unified_diff(proposal))
    if verification:
        print(f"Verification Passed  : {verification.verified} ({verification.tests_run} tests)")
        for note in verification.notes:
            print(f"  * {note}")
    return 0


# Exit codes: 0 ok, 1 findings at/above --fail-on (or a name that was not found),
# 2 input the tool cannot use (missing/unreadable/unparsable file, unwritable report),
# 3 internal error.
EXIT_BAD_INPUT = 2
EXIT_INTERNAL = 3


class CliError(Exception):
    """A problem with the user's input that deserves a one-line message, not a traceback."""


def _parse_python_file(path: str) -> ast.Module:
    try:
        with tokenize.open(path) as fh:  # honours BOMs and "# coding:" cookies like the scanner does
            source = fh.read()
        return ast.parse(source, filename=path)
    except FileNotFoundError:
        raise CliError(f"file not found: {path!r}") from None
    except OSError as exc:
        raise CliError(f"cannot read {path!r}: {exc.strerror or exc}") from None
    except SyntaxError as exc:
        raise CliError(f"cannot parse {path!r}: line {exc.lineno}: {exc.msg}") from None
    except (UnicodeDecodeError, ValueError, LookupError) as exc:
        raise CliError(f"cannot read {path!r} as Python source: {exc}") from None
    except (RecursionError, MemoryError):
        raise CliError(f"{path!r} is nested too deeply to analyze") from None


def _write_report(writer, summary, path: str, kind: str) -> str:
    try:
        return writer(summary, path)
    except OSError as exc:
        raise CliError(f"cannot write {kind} report to {path!r}: {exc.strerror or exc}") from None


def _seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = 0.0
    if not 0 < value <= 86400:  # also rejects nan and inf
        raise argparse.ArgumentTypeError(f"expected a positive number of seconds up to 86400, got {text!r}")
    return value


def main(argv: Optional[List[str]] = None) -> int:
    fmt = argparse.RawDescriptionHelpFormatter
    parser = argparse.ArgumentParser(
        prog="code-analyzer",
        formatter_class=fmt,
        description=(
            "Static analysis for Python codebases: finds defects, security issues, complexity "
            "hotspots and performance problems, and can cut a large codebase down to the code "
            "one function needs (useful for giving an AI assistant less to read).\n\n"
            "Only .py files are analyzed; other languages are ignored (and counted in the report)."
        ),
        epilog=(
            "commands:\n"
            "  analyze  scan a file/folder and report issues      (start here)\n"
            "  slice    extract one function + its dependencies   (shrinks AI context)\n"
            "  cfg      print a function's control-flow graph     (debugging)\n"
            "  taint    trace untrusted input to dangerous calls  (security)\n"
            "  demo     run everything on the bundled sample\n\n"
            "examples:\n"
            "  python -m analyzer.cli analyze ./src\n"
            "  python -m analyzer.cli slice ./src parse_config --prompt\n\n"
            "Run 'python -m analyzer.cli <command> --help' for a command's options."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="<command>")

    p_analyze = sub.add_parser(
        "analyze",
        formatter_class=fmt,
        help="Scan a Python file or folder and list issues.",
        description=(
            "Scan a Python file or folder (recursively) and print a ranked issue list.\n"
            "Skips venv/.git/build/node_modules etc. and, by default, test files.\n"
            "Exit code: 0 ok, 1 findings at/above --fail-on, 2 nothing to analyze."
        ),
        epilog=(
            "examples:\n"
            "  analyze ./src                          ranked top-15 summary\n"
            "  analyze ./src --top 0                  every issue\n"
            "  analyze ./src --json > report.json     machine-readable (ideal to feed an AI)\n"
            "  analyze ./src --html report.html       browsable report\n"
            "  analyze ./src --sarif out.sarif        GitHub code scanning / CI\n"
            "  analyze ./src --fail-on high           exit 1 on high/critical (CI gate)\n"
            "  analyze ./src --ignore CMP-001         hide a rule everywhere\n"
            "  analyze ./src --min-confidence high    only findings that are almost certainly real\n"
            "  analyze ./src --min-confidence low     include heuristics and complexity hints\n\n"
            "silence one line in the code itself:  x = eval(s)  # noqa: SEC-001   (or bare '# noqa')"
        ),
    )
    p_analyze.add_argument("target", help="Python file or directory to scan")
    p_analyze.add_argument("--json", action="store_true", help="Print the full report as JSON instead of the text summary")
    p_analyze.add_argument("--html", metavar="FILE", help="Also write a self-contained HTML report to FILE")
    p_analyze.add_argument("--sarif", metavar="FILE", help="Also write SARIF 2.1.0 to FILE (for code-scanning/CI tools)")
    p_analyze.add_argument("--top", type=int, default=15, metavar="N", help="Show only the N highest-ranked issues in the text summary; 0 = all (default: 15)")
    p_analyze.add_argument(
        "--min-confidence", choices=["low", "medium", "high"], default="medium", metavar="LEVEL",
        help="Hide findings below this confidence: low|medium|high (default: medium). "
             "Complexity hints and heuristic findings are 'low'. HTML/SARIF files always contain everything.",
    )
    p_analyze.add_argument("--ignore", metavar="RULES", help="Comma-separated rule IDs to hide, e.g. CMP-001,DEF-008")
    p_analyze.add_argument("--include-tests", action="store_true", help="Also scan test_*.py / *_test.py files (skipped by default)")
    p_analyze.add_argument(
        "--fail-on", choices=["critical", "high", "medium", "low", "info"], metavar="LEVEL",
        help="Exit with code 1 if any issue is at least this severe: critical|high|medium|low|info",
    )

    p_slice = sub.add_parser(
        "slice",
        formatter_class=fmt,
        help="Extract one function plus only the code it depends on.",
        description=(
            "Build a minimal context slice for one function: the function, what it calls, and what\n"
            "calls it, up to --depth hops. Reports how many lines/tokens were saved, and may propose\n"
            "an optimization. Nothing is executed unless you pass --verify, which runs your code in a\n"
            "separate process to compare behavior and speed. That is not a sandbox: trusted code only."
        ),
        epilog="examples:\n  slice ./src build_report --prompt     print the compact AI prompt only\n  slice ./src build_report --verify     run the code to check the proposed optimization\n  slice ./src Cart.total --depth 3      method of a class, wider dependency search",
    )
    p_slice.add_argument("target", help="Python file or directory containing the function")
    p_slice.add_argument("symbol", help="Function name, or Class.method")
    p_slice.add_argument("--depth", type=int, default=2, metavar="N", help="How many call-graph hops to include (default: 2)")
    p_slice.add_argument("--prompt", action="store_true", help="Print only the compact AI prompt")
    p_slice.add_argument("--task", choices=["auto", "fix", "optimize", "review"], default="auto",
                         help="What the AI prompt asks for: fix real defects, optimize, or review only (default: auto)")
    p_slice.add_argument("--min-confidence", choices=["low", "medium", "high"], default="medium", metavar="LEVEL",
                         help="Lowest-confidence findings to include in the slice and prompt (default: medium)")
    p_slice.add_argument("--retrieval", choices=["callees", "slice"], default="callees",
                         help="How callee code is chosen: 'callees' = whole functions within --depth (default); "
                              "'slice' = only statements the target's return value depends on (target stays complete)")
    p_slice.add_argument("--json", action="store_true", help="Print the slice report as JSON (includes included/excluded lists)")
    p_slice.add_argument("--verify", action="store_true",
                         help="EXECUTE the target and its dependencies to verify the proposed optimization (trusted code only)")
    p_slice.add_argument("--timeout", type=_seconds, default=DEFAULT_TIMEOUT, metavar="SECONDS",
                         help=f"Stop verification after this long (default: {DEFAULT_TIMEOUT:g})")

    p_cfg = sub.add_parser("cfg", formatter_class=fmt, help="Print the control-flow graph of one function (JSON).",
                           description="Print the control-flow graph of one function as JSON, including unreachable lines.")
    p_cfg.add_argument("file", help="Path to a Python file")
    p_cfg.add_argument("function", help="Function name")

    p_taint = sub.add_parser("taint", formatter_class=fmt, help="Trace untrusted input to dangerous calls in one file.",
                             description="Run taint analysis on one file. Only function bodies are traced; each finding shows the source -> sink path.")
    p_taint.add_argument("file", help="Path to a Python file")

    p_pdg = sub.add_parser(
        "pdg", formatter_class=fmt, help="Slice one function at statement level (what influences this line?).",
        description=("Build the statement-level program dependence graph of one function and print a slice.\n"
                     "Backward (default): statements that may influence --line. Forward: statements --line may influence.\n"
                     "Approximate: no alias analysis; see analyzer/program_dependence_graph.py."),
    )
    p_pdg.add_argument("file", help="Path to a Python file")
    p_pdg.add_argument("function", help="Function name")
    p_pdg.add_argument("--line", type=int, required=True, help="File line of the statement to slice from")
    p_pdg.add_argument("--var", help="Only follow data dependences on this variable at that statement")
    p_pdg.add_argument("--forward", action="store_true", help="Slice forward instead of backward")
    p_pdg.add_argument("--json", action="store_true", help="Print the whole graph as JSON instead of a slice")

    p_ret = sub.add_parser(
        "retrieve", formatter_class=fmt, help="Dependence-guided context for a function's value, with reasons.",
        description=("Statements a reader needs to understand SYMBOL's return value (or --line), across calls,\n"
                     "with why each is included, what was left out, and what is uncertain.\n"
                     "No similarity search or learned retrieval; follows dependences only."),
    )
    p_ret.add_argument("path", help="Project directory")
    p_ret.add_argument("symbol", help="Function: name, Class.method, or file.py::name")
    p_ret.add_argument("--line", type=int, help="Slice from this file line instead of the return value")
    p_ret.add_argument("--var", help="Only follow dependences on this variable at --line")
    p_ret.add_argument("--depth", type=int, default=3, help="Maximum call depth (default 3)")
    p_ret.add_argument("--budget", type=int, help="Approximate token budget; deepest functions are dropped first")
    p_ret.add_argument("--json", action="store_true", help="Print the full result as JSON")

    sub.add_parser("demo", help="Run an end-to-end demo on the bundled sample_project.")

    args = parser.parse_args(argv)
    try:
        return _dispatch(args, parser)
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_BAD_INPUT
    except Exception as exc:  # a bug or an unforeseen input; never a raw traceback, never the --fail-on code
        print(f"error: internal error, {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_INTERNAL


def _dispatch(args, parser) -> int:
    if args.command == "demo":
        return run_demo()

    if args.command == "analyze":
        summary = analyze_codebase(
            args.target,
            exclude_tests=not args.include_tests,
            ignore_rules=args.ignore.split(",") if args.ignore else None,
        )
        if args.html:
            out = _write_report(render_html_report, summary, args.html, "HTML")
            print(f"HTML report written to: {out}")
        if args.sarif:
            out = _write_report(write_sarif, summary, args.sarif, "SARIF")
            print(f"SARIF report written to: {out}")
        data = summary.to_dict()
        data = apply_confidence_filter(data, args.min_confidence)
        if data["files_analyzed"] == 0:
            print(f"error: no Python files found to analyze in {args.target!r}", file=sys.stderr)
            if data["skipped_files"]:
                print(f"       ignored: {data['skipped_files']}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            _print_analysis_summary(data, top=args.top)
        if args.fail_on:
            order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
            threshold = order[args.fail_on]
            if any(order[issue["severity"]] >= threshold for issue in data["issues"]):
                return 1
        return 0

    if args.command == "slice":
        if args.verify and (args.prompt or args.json):
            parser.error("--verify cannot be combined with --prompt or --json, which do not report verification")
        summary = analyze_codebase(args.target, exclude_tests=True)
        try:
            ctx_slice, prompt, proposal, verification = slice_and_optimize_symbol(
                summary, args.symbol, max_depth=args.depth,
                run_verification=args.verify, verify_timeout=args.timeout,
                min_confidence=args.min_confidence, task=args.task, retrieval=args.retrieval,
            )
        except SymbolError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        if args.prompt:
            print(prompt)
        elif args.json:
            print(json.dumps(ctx_slice.to_dict(), indent=2))
        else:
            _print_slice_report(ctx_slice)
            print("\n--- Sliced Code ---\n")
            print(ctx_slice.sliced_code)
            if proposal:
                print("\n--- Optimization Proposal ---")
                print(f"Strategy : {proposal.strategy}")
                print(f"Rationale: {proposal.rationale}")
                print(generate_unified_diff(proposal))
            if verification:
                print(f"\nVerification: {'PASSED' if verification.verified else 'NOT VERIFIED'}")
                for note in verification.notes:
                    print(f"  - {note}")
            elif proposal:
                print("\nVerification: NOT RUN. Nothing was executed; pass --verify to run your code "
                      "and compare behavior (trusted code only).")
        return 0

    if args.command == "cfg":
        tree = _parse_python_file(args.file)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == args.function:
                cfg = build_cfg(node, args.function)
                print(json.dumps(cfg.to_dict(), indent=2))
                return 0
        print(f"Function '{args.function}' not found.", file=sys.stderr)
        return 1

    if args.command == "retrieve":
        try:
            summary = analyze_codebase(args.path)
            result = retrieve_context(summary.dependency_graph, args.symbol, line=args.line,
                                      variables={args.var} if args.var else None,
                                      max_depth=args.depth, token_budget=args.budget)
        except (SymbolError, ValueError, KeyError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(result.to_dict(), indent=2))
            return 0
        print(f"Context for {result.target.split('::')[-1]} ({result.criterion}), ~{result.tokens} tokens\n")
        print(result.render())
        if result.excluded:
            print("\nLeft out:")
            for e in result.excluded:
                print(f"  - {e.qualname}: {e.reason}")
        if result.uncertain:
            print("\nUncertain:")
            for n in result.uncertain:
                print(f"  - {n.reason}")
        return 0

    if args.command == "pdg":
        tree = _parse_python_file(args.file)
        fn = next((n for n in ast.walk(tree)
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == args.function), None)
        if fn is None:
            print(f"Function '{args.function}' not found.", file=sys.stderr)
            return 1
        pdg = build_pdg(fn, args.function)
        if args.json:
            print(json.dumps(pdg.to_dict(), indent=2))
            return 0
        node = pdg.node_at_line(args.line)
        if node is None:
            print(f"error: line {args.line} is not a statement of '{args.function}'", file=sys.stderr)
            return 1
        if args.forward:
            chosen = pdg.forward_slice([node.id])
        else:
            chosen = pdg.backward_slice([node.id], {args.var} if args.var else None)
        with tokenize.open(args.file) as fh:
            source = re.split(r"\r\n|\r|\n", fh.read())  # not str.splitlines(): U+2028 etc. are not Python newlines
        print(f"Slice of {args.function} {'forward from' if args.forward else 'backward from'} line {node.line} "
              f"({node.text}); {len(chosen & {n for n in pdg.nodes if n > 1})} statements")
        for line in pdg.lines_of(chosen):
            print(f"{line:5}  {source[line - 1]}")
        if not args.forward:
            params = sorted(pdg.parameters_reached(chosen))
            print(f"Parameters reached: {', '.join(params) or '-'}")
        return 0

    if args.command == "taint":
        tree = _parse_python_file(args.file)
        findings = analyze_taint_in_file(args.file, tree)
        for f in findings:
            print(f"[{f.rule_id}] {f.sink_type} in {f.function}:{f.line} -> {' -> '.join(f.trace)}")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
