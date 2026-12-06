from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .confidence import assign_confidence
from .call_rules import CALL_RULES, CallContext
from .cfg_taint import build_cfg  # noqa: F401
from .names import import_aliases, resolve_name
from .taint import analyze_taint_in_file, analyze_taint_project
from .models import (
    HOTSPOT_COGNITIVE,
    HOTSPOT_CYCLOMATIC,
    HOTSPOT_LINES,
    HOTSPOT_NESTING,
    Category,
    FileASTInfo,
    Issue,
    Severity,
)

SECRET_NAME_PATTERN = re.compile(
    r"(password|passwd|secret|api_key|apikey|token|private_key|auth_key)", re.IGNORECASE
)


def _get_call_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _always_terminates(stmt: ast.stmt) -> bool:
    """Conservatively identify statements whose every normal path terminates."""
    if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
        return True
    if isinstance(stmt, ast.If) and stmt.orelse:
        return all(_always_terminates(s) for s in stmt.body) and all(
            _always_terminates(s) for s in stmt.orelse
        )
    if isinstance(stmt, ast.Try) and stmt.finalbody:
        if all(_always_terminates(s) for s in stmt.finalbody):
            return True
    return False


def _read_source_lines(file_path: str) -> List[str]:
    try:
        return Path(file_path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []


class _RuleVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, file_info: FileASTInfo) -> None:
        self.file_path = file_path
        self.file_info = file_info
        self.issues: List[Issue] = []
        self._current_symbol: Optional[str] = None
        self._loop_depth: int = 0
        self._string_vars: Set[str] = set()
        self._source_lines: List[str] = _read_source_lines(file_path)
        self._aliases: Dict[str, str] = {}

    def _add(
        self,
        rule_id: str,
        title: str,
        description: str,
        category: Category,
        severity: Severity,
        node: ast.AST,
        suggestion: Optional[str] = None,
        requires_ai: bool = False,
        evidence: Optional[dict] = None,
    ) -> None:
        self.issues.append(
            Issue(
                rule_id=rule_id,
                title=title,
                description=description,
                category=category,
                severity=severity,
                file_path=self.file_path,
                line=getattr(node, "lineno", 1),
                end_line=getattr(node, "end_lineno", None),
                symbol=self._current_symbol,
                suggestion=suggestion,
                requires_ai=requires_ai,
                evidence=evidence or {},
            )
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        prev_symbol = self._current_symbol
        prev_str_vars = self._string_vars
        self._string_vars = set()
        self._current_symbol = (
            f"{prev_symbol}.{node.name}" if prev_symbol else node.name
        )

        # DEF-001: Mutable default arguments
        all_defaults = list(node.args.defaults) + [
            d for d in node.args.kw_defaults if d is not None
        ]
        for default in all_defaults:
            if isinstance(default, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)):
                self._add(
                    rule_id="DEF-001",
                    title="Mutable default argument",
                    description=(
                        f"Function '{node.name}' uses a mutable default argument "
                        f"({type(default).__name__}), which is shared across calls."
                    ),
                    category=Category.DEFECT,
                    severity=Severity.HIGH,
                    node=default,
                    suggestion="Use None as the default and initialize inside the function body.",
                )

        # DEF-004: Unreachable code after return/raise/break/continue
        self._check_unreachable_statements(node.body)

        # DEF-006: Dead store (local variable assigned but never read)
        fn_info = self.file_info.functions.get(self._current_symbol)
        if fn_info:
            arg_names = {a.lstrip("*") for a in fn_info.args}
            unused_locals = [
                v
                for v in sorted(fn_info.assigned_vars - fn_info.used_vars - arg_names - fn_info.loop_vars)
                if not v.startswith("_")
            ]
            if unused_locals:
                self._add(
                    rule_id="DEF-006",
                    title="Unused local variable (dead store)",
                    description=f"Local variable(s) {', '.join(unused_locals)} assigned but never read.",
                    category=Category.DEFECT,
                    severity=Severity.LOW,
                    node=node,
                    suggestion="Remove unused assignments or prefix with '_' if intentional.",
                )

        # CMP-001: High cyclomatic complexity or deep nesting -> escalate to AI
        function_lines = (fn_info.end_line - fn_info.start_line + 1) if fn_info else 0
        if fn_info and (
            fn_info.cyclomatic_complexity >= HOTSPOT_CYCLOMATIC
            or fn_info.cognitive_complexity >= HOTSPOT_COGNITIVE
            or fn_info.max_nesting_depth >= HOTSPOT_NESTING
            or function_lines >= HOTSPOT_LINES
        ):
            self._add(
                rule_id="CMP-001",
                title="High structural complexity hotspot",
                description=(
                    f"'{self._current_symbol}' has cyclomatic complexity "
                    f"{fn_info.cyclomatic_complexity} and max nesting depth "
                    f"{fn_info.max_nesting_depth}; cognitive complexity "
                    f"{fn_info.cognitive_complexity}; {function_lines} source lines."
                ),
                category=Category.COMPLEXITY,
                severity=Severity.MEDIUM,
                node=node,
                suggestion="Refactor into smaller functions or simplify control flow.",
                requires_ai=True,
                evidence={
                    "cyclomatic_complexity": fn_info.cyclomatic_complexity,
                    "max_nesting_depth": fn_info.max_nesting_depth,
                    "cognitive_complexity": fn_info.cognitive_complexity,
                    "source_lines": function_lines,
                },
            )

        self.generic_visit(node)
        self._current_symbol = prev_symbol
        self._string_vars = prev_str_vars

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        prev_symbol = self._current_symbol
        self._current_symbol = node.name
        self.generic_visit(node)
        self._current_symbol = prev_symbol

    def _check_unreachable_statements(self, stmts: List[ast.stmt]) -> None:
        terminated = False
        for stmt in stmts:
            if terminated:
                self._add(
                    rule_id="DEF-004",
                    title="Unreachable code detected",
                    description="Statement follows an unconditional return, raise, break, or continue.",
                    category=Category.DEFECT,
                    severity=Severity.MEDIUM,
                    node=stmt,
                    suggestion="Remove dead code or fix control flow.",
                )
                continue
            if _always_terminates(stmt):
                terminated = True

    def visit_Dict(self, node: ast.Dict) -> None:
        # DEF-007: Duplicate dictionary keys
        seen_keys = set()
        for k in node.keys:
            if isinstance(k, ast.Constant) and isinstance(k.value, (str, int, float, bool)):
                if k.value in seen_keys:
                    self._add(
                        rule_id="DEF-007",
                        title="Duplicate dictionary key",
                        description=f"Dictionary literal contains duplicate key {k.value!r}.",
                        category=Category.DEFECT,
                        severity=Severity.MEDIUM,
                        node=k,
                        suggestion="Remove or rename the duplicate dictionary key.",
                    )
                seen_keys.add(k.value)
        self.generic_visit(node)

    def _handler_is_documented(self, node: ast.ExceptHandler) -> bool:
        """True when the handler body carries a comment explaining the swallow."""
        lines = self._source_lines
        if not lines:
            return False
        first = node.lineno  # 'except' line itself may hold a trailing comment
        last = getattr(node, "end_lineno", None) or first
        for text in lines[first - 1:last]:
            if "#" in text:
                return True
        # Comment on the line(s) directly above the first body statement.
        body_start = node.body[0].lineno
        for text in lines[max(0, first - 1):body_start - 1]:
            if text.lstrip().startswith("#"):
                return True
        return False

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is None:
            self._add(
                rule_id="DEF-002",
                title="Bare except clause",
                description="Bare 'except:' catches SystemExit and KeyboardInterrupt.",
                category=Category.DEFECT,
                severity=Severity.MEDIUM,
                node=node,
                suggestion="Catch specific exceptions such as 'except Exception as exc:'.",
            )
        elif (
            isinstance(node.type, ast.Name)
            and node.type.id in {"Exception", "BaseException"}
            and node.body
            and all(isinstance(stmt, ast.Pass) for stmt in node.body)
            and not self._handler_is_documented(node)
        ):
            self._add(
                rule_id="DEF-008",
                title="Exception is silently discarded",
                description="A broad exception handler catches an error and does nothing, hiding failures and making debugging difficult.",
                category=Category.DEFECT,
                severity=Severity.MEDIUM if node.type.id == "BaseException" else Severity.LOW,
                node=node,
                suggestion="Handle expected exceptions explicitly, or log/re-raise the exception instead of silently passing.",
            )
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        for op, comparator in zip(node.ops, node.comparators):
            if not isinstance(op, (ast.Eq, ast.NotEq)) or not isinstance(comparator, ast.Constant):
                continue
            value = comparator.value
            # Do not use `value in (None, True, False)`: bool subclasses int, so
            # that expression incorrectly matches integer literals 0 and 1.
            is_none = value is None
            is_bool = type(value) is bool
            if is_none or is_bool:
                if is_none:
                    suggestion = "Use 'is None' or 'is not None' when checking the None singleton."
                    description = "Equality comparison with None; Python style and identity semantics require 'is'/'is not'."
                else:
                    suggestion = "Prefer a direct truth test ('if value:' / 'if not value:'); use 'is True/False' only when identity is intentional."
                    description = "Equality comparison with a boolean literal is usually clearer as a truth-value test."
                self._add(
                    rule_id="DEF-003",
                    title="Equality comparison with a singleton",
                    description=description,
                    category=Category.DEFECT,
                    severity=Severity.LOW,
                    node=node,
                    suggestion=suggestion,
                    evidence={"compared_value": repr(value), "operator": type(op).__name__},
                )
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                if isinstance(node.value, (ast.JoinedStr,)) or (
                    isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
                ):
                    self._string_vars.add(target.id)

                if SECRET_NAME_PATTERN.search(target.id):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        if len(node.value.value) >= 4:
                            self._add(
                                rule_id="SEC-003",
                                title="Hardcoded secret or credential",
                                description=f"Variable '{target.id}' is assigned a hardcoded string literal.",
                                category=Category.SECURITY,
                                severity=Severity.CRITICAL,
                                node=node,
                                suggestion="Load secrets from environment variables or a secure secret manager.",
                            )
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        self._visit_loop(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._visit_loop(node)

    def visit_While(self, node: ast.While) -> None:
        self._visit_loop(node)

    def _visit_loop(self, node: ast.AST) -> None:
        if isinstance(node, (ast.For, ast.AsyncFor)):
            if (
                isinstance(node.iter, ast.Call)
                and _get_call_name(node.iter.func) == "range"
                and len(node.iter.args) == 1
                and isinstance(node.iter.args[0], ast.Call)
                and _get_call_name(node.iter.args[0].func) == "len"
            ):
                self._add(
                    rule_id="OPT-003",
                    title="range(len(...)) iteration anti-pattern",
                    description="Iterating with range(len(seq)) is slower and less Pythonic than enumerate() or direct iteration.",
                    category=Category.OPTIMIZATION,
                    severity=Severity.LOW,
                    node=node.iter,
                    suggestion="Use 'for idx, item in enumerate(seq):' or iterate directly over the sequence.",
                )

            # OPT-008: Unnecessary .keys() in iteration
            if isinstance(node.iter, ast.Call) and isinstance(node.iter.func, ast.Attribute):
                if node.iter.func.attr == "keys" and not node.iter.args:
                    self._add(
                        rule_id="OPT-008",
                        title="Unnecessary .keys() call in iteration",
                        description="Iterating over 'd.keys()' allocates an extra view/call; iterate over 'd' directly.",
                        category=Category.OPTIMIZATION,
                        severity=Severity.LOW,
                        node=node.iter,
                        suggestion="Iterate directly over the dictionary instead of calling .keys().",
                    )

        self._loop_depth += 1
        body = getattr(node, "body", [])
        if isinstance(body, list):
            self._check_unreachable_statements(body)

        if self._loop_depth >= 2:
            for sub in ast.walk(node):
                if isinstance(sub, ast.Compare):
                    for op, comp in zip(sub.ops, sub.comparators):
                        if isinstance(op, (ast.In, ast.NotIn)) and isinstance(
                            comp, (ast.List, ast.Tuple)
                        ):
                            self._add(
                                rule_id="OPT-002",
                                title="Linear membership lookup inside nested loop",
                                description="Membership check ('in') against a list/tuple inside nested loops causes O(n*m) overhead.",
                                category=Category.OPTIMIZATION,
                                severity=Severity.HIGH,
                                node=sub,
                                suggestion="Convert the lookup collection to a set outside the loop for O(1) lookups.",
                                requires_ai=True,
                            )

        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if self._loop_depth >= 1 and isinstance(node.op, ast.Add):
            is_target_str = (
                isinstance(node.target, ast.Name) and node.target.id in self._string_vars
            )
            is_val_str = (
                isinstance(node.value, ast.JoinedStr)
                or (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str))
                or (isinstance(node.value, ast.Call) and _get_call_name(node.value.func) == "str")
            )
            if is_target_str or is_val_str:
                self._add(
                    rule_id="OPT-001",
                    title="String concatenation inside loop",
                    description="Repeated '+=' string concatenation in a loop allocates O(n^2) intermediate strings.",
                    category=Category.OPTIMIZATION,
                    severity=Severity.MEDIUM,
                    node=node,
                    suggestion="Collect parts in a list and combine once with ''.join(parts).",
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # Rules see what was imported, not what it was renamed to (``import os as o``).
        name = resolve_name(_get_call_name(node.func) or "", self._aliases)
        ctx = CallContext(node=node, name=name, loop_depth=self._loop_depth)
        for rule in CALL_RULES:  # registered in call_rules.py
            hit = rule(ctx)
            if hit is not None:
                self._add(
                    rule_id=hit.rule_id,
                    title=hit.title,
                    description=hit.description,
                    category=hit.category,
                    severity=hit.severity,
                    node=node,
                    suggestion=hit.suggestion,
                    requires_ai=hit.requires_ai,
                    evidence=hit.evidence or None,
                )
        self.generic_visit(node)


def _taint_issue(tf) -> Issue:
    """Grade a taint finding by how well its origin is established."""
    if tf.origin_kind == "parameter":
        title = f"Possible taint flow: {tf.sink_type}"
        description = (
            f"Parameter '{tf.tainted_var}' reaches a dangerous call, and nothing in the analyzed code calls "
            f"this function, so whether the value is untrusted depends on outside callers."
        )
        severity = Severity.LOW
        suggestion = "If this function receives external input, validate it or use a safe API; otherwise ignore."
    else:
        title = f"Taint flow: {tf.sink_type}"
        how = "through a call chain " if tf.origin_kind == "caller" else ""
        description = (
            f"Untrusted data from '{tf.tainted_var}' flows {how}to a dangerous call at line {tf.line}."
        )
        severity = Severity.CRITICAL
        suggestion = "Validate/sanitize untrusted input or use parameterized/safe APIs."
    return Issue(
        rule_id=tf.rule_id,
        title=title,
        description=description,
        category=Category.SECURITY,
        severity=severity,
        file_path=tf.file_path,
        line=tf.line,
        symbol=tf.function or None,
        suggestion=suggestion,
        evidence={"taint_trace": tf.trace, "origin": tf.origin_kind, "confidence": tf.confidence},
    )


def run_rules_on_file(
    file_info: FileASTInfo, tree: ast.Module, taint_findings: Optional[List] = None,
    reexported: Optional[Set[str]] = None,
) -> List[Issue]:
    visitor = _RuleVisitor(file_info.file_path, file_info)
    visitor._aliases = import_aliases(tree)
    visitor.visit(tree)

    # CFG-derived reachability catches constant-dead branches and statements
    # after infinite loops that a simple sequential scan cannot identify.
    from .cfg_taint import build_cfg
    existing_unreachable = {(issue.line, issue.symbol) for issue in visitor.issues if issue.rule_id == "DEF-004"}
    for function_node in ast.walk(tree):
        if isinstance(function_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            cfg = build_cfg(function_node, function_node.name)
            function_symbol = next(
                (fn.qualname for fn in file_info.functions.values()
                 if fn.start_line == function_node.lineno and fn.name == function_node.name),
                function_node.name,
            )
            for unreachable_line in cfg.unreachable_lines:
                key = (unreachable_line, function_symbol)
                if key in existing_unreachable:
                    continue
                visitor.issues.append(
                    Issue(
                        rule_id="DEF-004",
                        title="Unreachable code detected",
                        description="Control-flow analysis found this statement is unreachable (for example, after a terminator or in a pruned constant branch).",
                        category=Category.DEFECT,
                        severity=Severity.MEDIUM,
                        file_path=file_info.file_path,
                        line=unreachable_line,
                        symbol=function_symbol,
                        suggestion="Remove dead code or correct the condition/control-flow path.",
                        evidence={"analysis": "structured_cfg"},
                    )
                )
                existing_unreachable.add(key)

    # Taint analysis integration (project-wide findings are computed once by the caller)
    if taint_findings is None:
        taint_findings = analyze_taint_in_file(file_info.file_path, tree)
    for tf in taint_findings:
        visitor.issues.append(_taint_issue(tf))

    # DEF-005: Unused imports check
    used_names: Set[str] = set()
    for stmt in tree.body:  # names listed in __all__ are deliberate re-exports
        if (isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets)
                and isinstance(stmt.value, (ast.List, ast.Tuple))):
            used_names.update(e.value for e in stmt.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str))
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            used_names.add(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            used_names.add(node.value.id)

    # Names other project files import *from this module* are re-exports, as is
    # everything imported in a package ``__init__.py``.
    used_names.update(reexported or ())
    is_package_init = Path(file_info.file_path).name == "__init__.py"
    for imp in file_info.imports:
        if imp.module == "__future__":
            continue  # compiler directive, never referenced by name
        if is_package_init:
            continue
        used_names.update(imp.explicit_reexports)
        if imp.is_from:
            bound_names = imp.bound_names or imp.names
            for name, bound_name in zip(imp.names, bound_names):
                if name != "*" and bound_name not in used_names:
                    visitor.issues.append(
                        Issue(
                            rule_id="DEF-005",
                            title="Unused import",
                            description=f"Imported symbol '{name}' as '{bound_name}' from '{imp.module}' is never used.",
                            category=Category.DEFECT,
                            severity=Severity.LOW,
                            file_path=file_info.file_path,
                            line=imp.line,
                            suggestion=f"Remove unused import '{name}'.",
                        )
                    )
        else:
            bound_name = (imp.bound_names[0] if imp.bound_names else None) or imp.alias or imp.module.split(".")[0]
            if bound_name not in used_names:
                visitor.issues.append(
                    Issue(
                        rule_id="DEF-005",
                        title="Unused import",
                        description=f"Imported module '{bound_name}' is never used.",
                        category=Category.DEFECT,
                        severity=Severity.LOW,
                        file_path=file_info.file_path,
                        line=imp.line,
                        suggestion=f"Remove unused import '{bound_name}'.",
                    )
                )

    issues = _merge_taint_into_pattern_findings(visitor.issues)
    issues = _apply_noqa_and_snippets(issues, file_info.source.splitlines())
    for issue in issues:
        assign_confidence(issue)
    return issues


# flake8/ruff codes people already write, mapped to this tool's rule IDs.
_EXTERNAL_CODES = {
    "F401": "DEF-005", "F841": "DEF-006", "E722": "DEF-002", "B006": "DEF-001",
    "B008": "DEF-001", "E711": "DEF-003", "E712": "DEF-003", "S102": "SEC-001",
    "S307": "SEC-001", "S324": "SEC-006", "S110": "DEF-008", "S112": "DEF-008",
    "BLE001": "DEF-008", "PLW0120": "DEF-004",
}

_NOQA = re.compile(r"#\s*noqa(?::\s*(?P<ids>[A-Za-z0-9_\-]+(?:\s*,\s*[A-Za-z0-9_\-]+)*))?", re.IGNORECASE)


def _apply_noqa_and_snippets(issues: List[Issue], lines: List[str]) -> List[Issue]:
    """Drop findings silenced by a ``# noqa`` comment and attach the flagged line.

    ``# noqa`` silences every rule on that line; ``# noqa: DEF-006, SEC-001``
    silences only the listed rule IDs.  For function-level findings the comment
    goes on the ``def`` line.
    """
    kept: List[Issue] = []
    for issue in issues:
        text = lines[issue.line - 1] if 1 <= issue.line <= len(lines) else ""
        match = _NOQA.search(text)
        if match:
            ids = match.group("ids")
            listed = {_EXTERNAL_CODES.get(i.strip().upper(), i.strip().upper()) for i in ids.split(",")} if ids else None
            if listed is None or issue.rule_id.upper() in listed:
                continue
        stripped = text.strip()
        issue.snippet = stripped[:160] + ("..." if len(stripped) > 160 else "") if stripped else None
        kept.append(issue)
    return kept


def _merge_taint_into_pattern_findings(issues: List[Issue]) -> List[Issue]:
    """Fold a TAINT-* finding into a SEC-* finding reported at the same spot.

    ``exec(x)`` is reported by the pattern rule (SEC-001) and, when ``x`` is
    attacker-influenced, again by taint analysis (TAINT-003).  Two rows for one
    sink double the noise; keep the SEC row and attach the taint trace to it.
    """
    pattern_at = {
        (i.file_path, i.line, i.symbol): i for i in issues if i.rule_id.startswith("SEC-")
    }
    merged: List[Issue] = []
    for issue in issues:
        host = pattern_at.get((issue.file_path, issue.line, issue.symbol)) if issue.rule_id.startswith("TAINT-") else None
        if host is None:
            merged.append(issue)
            continue
        host.evidence.setdefault("taint_trace", issue.evidence.get("taint_trace"))
        host.evidence["also_reported_as"] = issue.rule_id
        if issue.evidence.get("origin") == "parameter":
            host.evidence["taint_note"] = "possible: parameter of an uncalled function"
        else:
            host.evidence["origin"] = issue.evidence.get("origin")
            host.description += " Taint analysis also traces untrusted input into this sink: " + issue.description
    return merged


def _strip_init(module: str) -> str:
    return module[: -len(".__init__")] if module.endswith(".__init__") else ("" if module == "__init__" else module)


def _absolute_module(importer: str, imp) -> str:
    """The dotted module a ``from ... import`` statement names, resolving relative dots."""
    if not imp.level:
        return imp.module
    package = importer.split(".")[:-1]  # ``pkg.a`` lives in package ``pkg``; so does ``pkg.__init__``
    package = package[: len(package) - (imp.level - 1)] if imp.level > 1 else package
    return ".".join(package + ([imp.module] if imp.module else []))


def _same_module(file_module: str, imported: str) -> bool:
    """Is ``imported`` this file?  Compares module paths; either may lack leading packages
    (scanning ``src/pkg`` gives ``a.utils`` while code imports ``pkg.a.utils``)."""
    return (file_module == imported or file_module.endswith("." + imported)
            or imported.endswith("." + file_module))


def run_deterministic_rules(
    ast_infos: Dict[str, FileASTInfo], trees: Dict[str, ast.Module]
) -> List[Issue]:
    all_issues: List[Issue] = []
    # Taint is analyzed across all files together so it can follow calls between them.
    taint_by_file: Dict[str, List] = {}
    module_names = {f: i.module_name for f, i in ast_infos.items()}
    try:
        taint_findings = analyze_taint_project(trees, module_names)
    except RecursionError:  # find the file responsible rather than losing every file's results
        taint_findings = []
        for fpath, tree in trees.items():
            try:
                taint_findings += analyze_taint_project({fpath: tree}, {fpath: module_names[fpath]})
            except RecursionError:
                ast_infos[fpath].parse_error = "File is nested too deeply to analyze"
    for tf in taint_findings:
        taint_by_file.setdefault(tf.file_path, []).append(tf)
    # Names imported from each module, anywhere: lets DEF-005 see cross-file re-exports.
    imported_from: Dict[str, List[Tuple[str, Set[str]]]] = {}  # last segment -> [(module, names)]
    for info in ast_infos.values():
        for imp in info.imports:
            if imp.is_from:
                module = _absolute_module(info.module_name, imp)
                if module:
                    imported_from.setdefault(module.split(".")[-1], []).append((module, set(imp.names)))
    for fpath, info in ast_infos.items():
        tree = trees.get(fpath)
        if tree is None:
            continue
        if info.parse_error:  # set above when taint analysis could not handle the file
            continue
        this_module = _strip_init(info.module_name)
        reexported: Set[str] = set()
        for module, names in imported_from.get(this_module.split(".")[-1], []):
            if _same_module(this_module, module):
                reexported |= names
        try:
            all_issues.extend(run_rules_on_file(info, tree, taint_by_file.get(fpath, []), reexported=reexported))
        except RecursionError:
            info.parse_error = "File is nested too deeply to analyze"
    all_issues.sort(key=lambda i: (i.file_path, i.line, i.rule_id))
    return all_issues
