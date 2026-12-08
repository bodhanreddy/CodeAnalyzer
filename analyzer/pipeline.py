from __future__ import annotations

import ast
import textwrap

from pathlib import Path
from dataclasses import dataclass, field
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .slice_retrieval import apply_retrieval
from .ai_reasoner import build_compact_ai_prompt, propose_optimization
from .ast_parser import count_skipped_files, parse_codebase
from .context_reducer import extract_context_slice
from .dependency_graph import DependencyGraph, build_dependency_graph
from .confidence import assign_confidence
from .isolation import DEFAULT_TIMEOUT
from .models import HOTSPOT_COGNITIVE, HOTSPOT_CYCLOMATIC, HOTSPOT_LINES, HOTSPOT_NESTING, Category, ContextSlice, FileASTInfo, Issue, OptimizationProposal, Severity, VerificationResult
from .rules import run_deterministic_rules
from .verifier import verify_optimization


@dataclass
class AnalysisSummary:
    files_analyzed: int
    total_loc: int
    total_functions: int
    total_classes: int
    issues: List[Issue]
    ast_infos: Dict[str, FileASTInfo]
    dependency_graph: DependencyGraph
    skipped_files: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        by_category: Dict[str, int] = {}
        by_severity: Dict[str, int] = {}
        by_confidence: Dict[str, int] = {}
        ai_escalation_count = 0
        for iss in self.issues:
            by_category[iss.category.value] = by_category.get(iss.category.value, 0) + 1
            by_severity[iss.severity.value] = by_severity.get(iss.severity.value, 0) + 1
            by_confidence[iss.confidence] = by_confidence.get(iss.confidence, 0) + 1
            if iss.requires_ai:
                ai_escalation_count += 1

        functions = [fn for info in self.ast_infos.values() for fn in info.functions.values()]
        complexities = [fn.cyclomatic_complexity for fn in functions]
        cognitive = [fn.cognitive_complexity for fn in functions]
        lengths = [max(1, fn.end_line - fn.start_line + 1) for fn in functions]
        quality_metrics = {
            "average_cyclomatic_complexity": round(sum(complexities) / len(complexities), 2) if complexities else 0.0,
            "maximum_cyclomatic_complexity": max(complexities, default=0),
            "average_cognitive_complexity": round(sum(cognitive) / len(cognitive), 2) if cognitive else 0.0,
            "maximum_cognitive_complexity": max(cognitive, default=0),
            "most_complex_function": (
                f"{Path(worst.file_path).name}:{worst.qualname}" if (worst := max(functions, key=lambda f: f.cognitive_complexity, default=None)) else None
            ),
            "functions_over_50_lines": sum(1 for length in lengths if length > 50),
            "functions_over_100_lines": sum(1 for length in lengths if length > 100),
            "functions_at_complexity_threshold": sum(
                1 for fn in functions if fn.cyclomatic_complexity >= HOTSPOT_CYCLOMATIC
                or fn.cognitive_complexity >= HOTSPOT_COGNITIVE
                or fn.max_nesting_depth >= HOTSPOT_NESTING
                or (fn.end_line - fn.start_line + 1) >= HOTSPOT_LINES
            ),
            "files_with_parse_errors": sum(1 for info in self.ast_infos.values() if info.parse_error),
        }
        return {
            "files_analyzed": self.files_analyzed,
            "total_loc": self.total_loc,
            "total_functions": self.total_functions,
            "total_classes": self.total_classes,
            "total_issues": len(self.issues),
            "ai_escalation_issues": ai_escalation_count,
            "by_category": by_category,
            "by_severity": by_severity,
            "by_confidence": by_confidence,
            "quality_metrics": quality_metrics,
            "skipped_files": dict(sorted(self.skipped_files.items(), key=lambda kv: -kv[1])),
            "issues": [i.to_dict() for i in self.issues],
        }


def analyze_codebase(
    target_path: str, exclude_tests: bool = True, ignore_rules: Optional[Iterable[str]] = None
) -> AnalysisSummary:
    ast_infos, trees = parse_codebase(target_path, exclude_tests=exclude_tests)
    issues = run_deterministic_rules(ast_infos, trees)
    # Syntax errors must be visible in the report instead of silently reducing
    # the number of analyzed functions/files.
    for info in ast_infos.values():
        if info.parse_error:
            match = re.search(r"line (\d+)", info.parse_error)
            line = int(match.group(1)) if match else 1
            issues.append(
                Issue(
                    rule_id="SYN-001",
                    title="Python syntax error" if info.parse_error.startswith("SyntaxError") else "File could not be analyzed",
                    description=info.parse_error,
                    category=Category.DEFECT,
                    severity=Severity.HIGH,
                    file_path=info.file_path,
                    line=line,
                    suggestion="Fix the problem before relying on static-analysis results for this file; it was skipped.",
                )
            )
    # Avoid duplicate reports produced by overlapping visitors/rules.
    unique: Dict[Tuple[str, str, int, Optional[str], str], Issue] = {}
    for issue in issues:
        key = (issue.rule_id, issue.file_path, issue.line, issue.symbol, issue.title)
        unique.setdefault(key, issue)
    issues = list(unique.values())
    for issue in issues:
        assign_confidence(issue)
    if ignore_rules:
        ignored = {r.strip().upper() for r in ignore_rules if r.strip()}
        issues = [i for i in issues if i.rule_id.upper() not in ignored]
    graph = build_dependency_graph(ast_infos)

    total_loc = sum(info.lines_of_code for info in ast_infos.values())
    total_functions = sum(len(info.functions) for info in ast_infos.values())
    total_classes = sum(len(info.classes) for info in ast_infos.values())

    return AnalysisSummary(
        files_analyzed=len(ast_infos),
        total_loc=total_loc,
        total_functions=total_functions,
        total_classes=total_classes,
        issues=issues,
        ast_infos=ast_infos,
        dependency_graph=graph,
        skipped_files=count_skipped_files(target_path, exclude_tests=exclude_tests),
    )


def _module_context(summary: "AnalysisSummary", functions: List[Any]) -> List[str]:
    """Statements the functions need from their modules: imports, then constants they read.

    Imports of the project's own modules are left out (their functions are loaded
    from source instead), as are relative and ``__future__`` imports.
    """
    infos = summary.ast_infos
    project = {m for info in infos.values()
               for m in (info.module_name, info.module_name.split(".")[0], info.module_name.split(".")[-1])}
    imports: List[str] = []
    constants: List[Tuple[str, int, str]] = []
    for path in dict.fromkeys(fn.file_path for fn in functions):
        info = infos[path]
        try:
            tree = ast.parse(info.source)
        except (SyntaxError, ValueError, RecursionError):
            continue
        top = [n for stmt in tree.body for n in ([stmt] + (stmt.body if isinstance(stmt, ast.Try) else []))]
        for node in top:
            if isinstance(node, ast.Import):
                if not any(a.name.split(".")[0] in project for a in node.names):
                    imports.append(ast.unparse(node))
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module != "__future__" and (node.module or "").split(".")[0] not in project:
                    imports.append(ast.unparse(node))
        wanted = set().union(*(fn.used_vars for fn in functions if fn.file_path == path))
        constants += [(path, g.line, g.source) for name, g in info.global_defs.items() if name in wanted]
    constants = sorted(set(constants))
    return imports + [source for _, _, source in constants]


def _verification_dependencies(
    summary: "AnalysisSummary", target_key: str, max_depth: int
) -> Tuple[List[str], List[str]]:
    """Sources to load before verifying, plus any dependency names defined twice.

    Functions are selected by file and qualified name through the call graph, so an
    unrelated function that merely has the same name is never executed.  They load
    deepest first: the closest definition wins.
    """
    graph = summary.dependency_graph
    callee_keys, _ = graph.get_transitive_dependencies(target_key, max_depth=max_depth)
    functions = [graph.symbols[k] for k in (target_key, *callee_keys)]
    # Indented sources (methods, nested functions) define no module-level name.
    names = [fn.name for fn in functions if not fn.source[:1].isspace()]
    shared = sorted({n for n in names if names.count(n) > 1})
    return _module_context(summary, functions) + [fn.source for fn in reversed(functions[1:])], shared


def slice_and_optimize_symbol(
    summary: AnalysisSummary,
    target_symbol: str,
    test_inputs: Optional[List[Tuple[tuple, dict]]] = None,
    iterations: int = 50,
    max_depth: int = 2,
    use_external_ai: bool = False,
    run_verification: bool = True,
    min_confidence: str = "medium",
    task: str = "auto",
    verify_timeout: float = DEFAULT_TIMEOUT,
    retrieval: str = "callees",
) -> Tuple[ContextSlice, str, Optional[OptimizationProposal], Optional[VerificationResult]]:
    ctx_slice = extract_context_slice(
        target_symbol=target_symbol,
        ast_infos=summary.ast_infos,
        graph=summary.dependency_graph,
        issues=summary.issues,
        max_depth=max_depth,
        min_confidence=min_confidence,
    )
    if retrieval == "slice":  # opt-in: narrow the callee code to what the target's value depends on
        ctx_slice = apply_retrieval(ctx_slice, summary.dependency_graph, max_depth=max_depth)
    ai_prompt = build_compact_ai_prompt(ctx_slice, task=task)

    graph = summary.dependency_graph
    target_key = f"{ctx_slice.target_file}::{ctx_slice.target_symbol}"
    target_fn = graph.symbols.get(target_key)

    proposal: Optional[OptimizationProposal] = None
    verification: Optional[VerificationResult] = None

    if target_fn is not None:
        fn_issues = [i for i in ctx_slice.issues if i.symbol == target_fn.qualname]
        proposal = propose_optimization(
            original_code=textwrap.dedent(target_fn.source),  # methods are indented in the file
            target_symbol=target_fn.qualname,
            file_path=target_fn.file_path,
            issues=fn_issues,
            context_slice=ctx_slice,
            use_external_ai=use_external_ai,
        )
        if proposal is not None and run_verification:  # verification executes project code
            sources, shared_names = _verification_dependencies(summary, target_key, max_depth)
            # When callers omit explicit tests, use deterministic edge-biased
            # generators rather than leaving the proposal unverified.
            verification = verify_optimization(
                target_symbol=target_fn.qualname,
                original_code=proposal.original_code,
                proposed_code=proposal.proposed_code,
                test_inputs=test_inputs,
                iterations=iterations,
                dependency_sources=sources,
                timeout=verify_timeout,
            )
            if shared_names:
                verification.notes.append(
                    f"Some dependencies share a name ({', '.join(shared_names)}); they were loaded into one "
                    "namespace where the definition closest to the target wins, so deeper callers may not "
                    "behave as they do in your project."
                )

    return ctx_slice, ai_prompt, proposal, verification
