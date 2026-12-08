from __future__ import annotations

import ast
import os
import tokenize
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .models import ClassInfo, FileASTInfo, FunctionInfo, GlobalInfo, ImportInfo


def _get_call_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _compute_complexity_and_depth(func_node: ast.AST) -> Tuple[int, int, int]:
    """Compute McCabe, a nesting-weighted cognitive score, and max nesting depth.

    McCabe counts independent decision paths. The cognitive score is an
    intentionally lightweight maintainability heuristic, not a formal proof.
    """
    complexity = 1
    cognitive = 0
    max_depth = 0

    branch_nodes = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.ExceptHandler,
        ast.IfExp,
    )

    def walk(node: ast.AST, depth: int, is_elif: bool = False) -> None:
        nonlocal complexity, cognitive, max_depth
        next_depth = depth
        if isinstance(node, branch_nodes):
            complexity += 1
            cognitive += 1 if is_elif else 1 + depth  # an elif continues a chain; it is not nested deeper
            next_depth = depth + 1
            if next_depth > max_depth:
                max_depth = next_depth
        elif isinstance(node, ast.BoolOp):
            complexity += max(0, len(node.values) - 1)
            cognitive += 1 if len(node.values) > 1 else 0
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            for gen in node.generators:
                complexity += 1 + len(gen.ifs)
                cognitive += 1 + depth + len(gen.ifs)
        elif isinstance(node, ast.match_case):
            # Each non-wildcard case introduces another decision alternative.
            if not (node.pattern is not None and isinstance(node.pattern, ast.MatchAs)
                    and node.pattern.name is None and node.pattern.pattern is None):
                complexity += 1
                cognitive += 1 + depth

        for child in ast.iter_child_nodes(node):
            # Do not count nested function definitions into outer function complexity
            if child is not func_node and isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                continue
            # ``elif`` is an ``if`` alone in the parent's ``else``; it starts at the parent's
            # column, whereas ``else:`` + indented ``if`` (real nesting) starts further right.
            elif_branch = (
                isinstance(node, ast.If) and isinstance(child, ast.If) and node.orelse == [child]
                and child.col_offset == node.col_offset
            )
            if elif_branch:
                walk(child, depth, True)
            else:
                walk(child, next_depth)

    for child in ast.iter_child_nodes(func_node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        walk(child, 0)

    return complexity, cognitive, max_depth


class _FunctionBodyVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.calls: Set[str] = set()
        self.assigned_vars: Set[str] = set()
        self.used_vars: Set[str] = set()
        self.loop_vars: Set[str] = set()

    def _mark_loop_target(self, target: ast.AST) -> None:
        self.loop_vars.update(n.id for n in ast.walk(target) if isinstance(n, ast.Name))

    def visit_For(self, node: ast.For) -> None:
        self._mark_loop_target(node.target)
        self.generic_visit(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._mark_loop_target(node.target)
        self.generic_visit(node)

    def visit_comprehension(self, node: ast.comprehension) -> None:
        self._mark_loop_target(node.target)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _get_call_name(node.func)
        if name:
            self.calls.add(name)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Store):
            self.assigned_vars.add(node.id)
        elif isinstance(node.ctx, (ast.Load, ast.Del)):
            self.used_vars.add(node.id)
        self.generic_visit(node)

    def _visit_nested_scope(self, node: ast.AST, name: Optional[str]) -> None:
        """Summarize a nested def/class/lambda without descending into its body as locals.

        The nested name counts as a binding of the outer scope.  Names read
        anywhere inside the nested scope (closures, decorators, defaults) count
        as uses of the outer scope, and names rebound through ``nonlocal`` /
        ``global`` are treated as shared state rather than dead stores.
        """
        if name:
            self.assigned_vars.add(name)
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Load, ast.Del)):
                self.used_vars.add(child.id)
            elif isinstance(child, (ast.Nonlocal, ast.Global)):
                self.used_vars.update(child.names)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_nested_scope(node, node.name)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_nested_scope(node, node.name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._visit_nested_scope(node, node.name)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        # Writes to these names are visible to the enclosing scope.
        self.used_vars.update(node.names)

    def visit_Global(self, node: ast.Global) -> None:
        self.used_vars.update(node.names)


def _extract_source_segment(lines: List[str], start_line: int, end_line: int) -> str:
    start_idx = max(0, start_line - 1)
    end_idx = min(len(lines), end_line)
    return "\n".join(lines[start_idx:end_idx])


# Everything downstream (rules, taint, CFG, complexity) walks the tree recursively.
# A tree nested deeper than this (e.g. a 6,000-term ``1 + 1 + ...``) is reported instead.
MAX_AST_DEPTH = 1000


def _tree_depth(tree: ast.AST) -> int:
    """Nesting depth of ``tree``, computed without recursion."""
    deepest = 0
    stack = [(tree, 1)]
    while stack:
        node, depth = stack.pop()
        deepest = max(deepest, depth)
        stack.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
    return deepest


def parse_file(file_path: str, root_dir: Optional[str] = None) -> Tuple[FileASTInfo, Optional[ast.Module]]:
    """Parse one file.  A file that cannot be read or analyzed comes back with
    ``parse_error`` set instead of raising, so one bad file never aborts a scan."""
    try:
        return _parse_file(file_path, root_dir)
    except (OSError, RecursionError, MemoryError, ValueError) as exc:
        reason = "is nested too deeply to analyze" if isinstance(exc, (RecursionError, MemoryError)) else f"could not be read: {exc}"
        info = FileASTInfo(file_path=str(Path(file_path)), module_name=Path(file_path).stem, source="", lines_of_code=0)
        info.parse_error = f"File {reason}"
        return info, None


def _parse_file(file_path: str, root_dir: Optional[str] = None) -> Tuple[FileASTInfo, Optional[ast.Module]]:
    path = Path(file_path)
    try:
        # tokenize.open honours a UTF-8 BOM and PEP 263 "# coding:" cookies.
        with tokenize.open(path) as fh:
            source = fh.read()
    except (SyntaxError, UnicodeDecodeError, LookupError) as exc:
        # One undecodable file must not abort a whole-codebase scan: report it.
        info = FileASTInfo(file_path=str(path), module_name=path.stem, source="", lines_of_code=0)
        info.parse_error = f"File could not be decoded as Python source: {exc}"
        return info, None
    # Split on "\n" only (tokenize.open already normalised \r\n): str.splitlines() also splits at
    # U+2028, form feed and similar, which Python itself does not treat as line ends, and every
    # line number from the ast would then point at the wrong text.
    lines = source.split("\n")
    if lines and lines[-1] == "":
        lines.pop()

    if root_dir:
        try:
            rel = path.relative_to(Path(root_dir))
            module_name = ".".join(rel.with_suffix("").parts)
        except ValueError:
            module_name = path.stem
    else:
        module_name = path.stem

    info = FileASTInfo(
        file_path=str(path),
        module_name=module_name,
        source=source,
        lines_of_code=len(lines),
    )

    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        info.parse_error = f"SyntaxError at line {exc.lineno}: {exc.msg}"
        return info, None
    depth = _tree_depth(tree)
    if depth > MAX_AST_DEPTH:
        info.parse_error = f"File is nested too deeply to analyze (depth {depth}, limit {MAX_AST_DEPTH})"
        return info, None

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                info.imports.append(
                    ImportInfo(
                        module=alias.name,
                        names=[],
                        alias=alias.asname,
                        bound_names=[alias.asname or alias.name.split(".")[0]],
                        line=node.lineno,
                        is_from=False,
                        explicit_reexports=[a for a in [alias.asname] if a and a == alias.name],
                    )
                )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            info.imports.append(
                ImportInfo(
                    module=mod,
                    names=[a.name for a in node.names],
                    bound_names=[a.asname or a.name for a in node.names],
                    line=node.lineno,
                    is_from=True,
                    level=node.level,
                    explicit_reexports=[a.name for a in node.names if a.asname and a.asname == a.name],
                )
            )
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names = [n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)]
            info.global_vars.update(names)
            end = getattr(node, "end_lineno", node.lineno) or node.lineno
            refs = {
                n.id
                for n in ast.walk(node.value if node.value is not None else node)
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
            }
            for name in names:
                info.global_defs[name] = GlobalInfo(
                    name=name,
                    file_path=str(path),
                    line=node.lineno,
                    end_line=end,
                    source="\n".join(lines[node.lineno - 1:end]),
                    refs=refs,
                )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _collect_function_tree(node, str(path), lines, "", info.functions, info.classes)
        elif isinstance(node, ast.ClassDef):
            _collect_class_tree(node, str(path), lines, "", info.functions, info.classes)

    return info, tree


def _collect_function_tree(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    file_path: str,
    lines: List[str],
    prefix: str,
    functions: Dict[str, FunctionInfo],
    classes: Dict[str, ClassInfo],
) -> None:
    fn_info = _build_function_info(node, file_path, lines, prefix=prefix)
    functions[fn_info.qualname] = fn_info
    for child in node.body:
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _collect_function_tree(child, file_path, lines, f"{fn_info.qualname}.", functions, classes)
        elif isinstance(child, ast.ClassDef):
            _collect_class_tree(child, file_path, lines, f"{fn_info.qualname}.", functions, classes)


def _collect_class_tree(
    node: ast.ClassDef,
    file_path: str,
    lines: List[str],
    prefix: str,
    functions: Dict[str, FunctionInfo],
    classes: Dict[str, ClassInfo],
) -> None:
    qualname = f"{prefix}{node.name}"
    methods: List[str] = []
    for child in node.body:
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            method_prefix = f"{qualname}."
            fn_info = _build_function_info(child, file_path, lines, prefix=method_prefix)
            functions[fn_info.qualname] = fn_info
            methods.append(fn_info.qualname)
            for nested in child.body:
                if isinstance(nested, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _collect_function_tree(nested, file_path, lines, f"{fn_info.qualname}.", functions, classes)
                elif isinstance(nested, ast.ClassDef):
                    _collect_class_tree(nested, file_path, lines, f"{fn_info.qualname}.", functions, classes)
        elif isinstance(child, ast.ClassDef):
            _collect_class_tree(child, file_path, lines, f"{qualname}.", functions, classes)

    end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
    first_line = min([node.lineno] + [d.lineno for d in node.decorator_list])
    bases = [_get_call_name(base) or "" for base in node.bases]
    classes[qualname] = ClassInfo(
        name=node.name,
        file_path=file_path,
        start_line=node.lineno,
        end_line=end_line,
        bases=[base for base in bases if base],
        methods=methods,
        source="\n".join(lines[first_line - 1:end_line]),
    )


def _build_function_info(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    file_path: str,
    lines: List[str],
    prefix: str,
) -> FunctionInfo:
    end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
    args = [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs]
    if node.args.vararg:
        args.append(f"*{node.args.vararg.arg}")
    if node.args.kwarg:
        args.append(f"**{node.args.kwarg.arg}")

    visitor = _FunctionBodyVisitor()
    for stmt in node.body:
        visitor.visit(stmt)
    # Names used in the signature are evaluated in the enclosing scope: decorators,
    # default values and annotations (e.g. ``@lru_cache(maxsize=CACHE_SIZE)``).
    signature_exprs: List[ast.AST] = list(node.decorator_list)
    signature_exprs += list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
    all_args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
    all_args += [a for a in (node.args.vararg, node.args.kwarg) if a is not None]
    signature_exprs += [a.annotation for a in all_args if a.annotation is not None]
    if node.returns is not None:
        signature_exprs.append(node.returns)
    for expr in signature_exprs:
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                visitor.used_vars.add(sub.id)

    complexity, cognitive, max_depth = _compute_complexity_and_depth(node)
    decorators = [_get_call_name(d) or "" for d in node.decorator_list]
    qualname = f"{prefix}{node.name}"
    first_line = min([node.lineno] + [d.lineno for d in node.decorator_list])

    return FunctionInfo(
        name=node.name,
        qualname=qualname,
        file_path=file_path,
        start_line=node.lineno,
        end_line=end_line,
        args=args,
        calls=visitor.calls,
        assigned_vars=visitor.assigned_vars,
        used_vars=visitor.used_vars,
        loop_vars=visitor.loop_vars,
        cyclomatic_complexity=complexity,
        cognitive_complexity=cognitive,
        max_nesting_depth=max_depth,
        is_async=isinstance(node, ast.AsyncFunctionDef),
        decorators=[d for d in decorators if d],
        source=_extract_source_segment(lines, node.lineno, end_line),
        full_source=_extract_source_segment(lines, first_line, end_line),
        source_start_line=first_line,
    )


SKIP_DIRS = {
    "__pycache__", ".git", ".hg", ".svn", ".venv", "venv", "env", ".env", "node_modules",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox", ".eggs",
    "build", "dist", "site-packages",
}


def count_skipped_files(target_path: str, exclude_tests: bool = False) -> Dict[str, int]:
    """Count files the scan did NOT analyze, keyed by reason/extension.

    Lets the report say "3 .js files were ignored" instead of silently
    pretending the scan covered the whole directory.
    """
    path = Path(target_path).resolve()
    skipped: Dict[str, int] = {}
    if path.is_file():
        if path.suffix != ".py":
            skipped[path.suffix or "(no extension)"] = 1
        return skipped
    for _, dirs, filenames in os.walk(path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.endswith(".egg-info")]
        for fname in filenames:
            if not fname.endswith(".py"):
                key = Path(fname).suffix or "(no extension)"
            elif exclude_tests and (fname.startswith("test_") or fname.endswith("_test.py")):
                key = "test files (use --include-tests)"
            else:
                continue
            skipped[key] = skipped.get(key, 0) + 1
    return skipped


def parse_codebase(
    target_path: str, exclude_tests: bool = False
) -> Tuple[Dict[str, FileASTInfo], Dict[str, ast.Module]]:
    """Parse a Python file or directory tree into FileASTInfo and AST Module maps."""
    path = Path(target_path).resolve()
    files: List[Path] = []
    if path.is_file():
        if path.suffix == ".py":
            files.append(path)
        root_dir = str(path.parent)
    else:
        root_dir = str(path)
        for root, dirs, filenames in os.walk(path):
            dirs[:] = [
                d
                for d in sorted(dirs)
                if d not in SKIP_DIRS and not d.endswith(".egg-info")
            ]
            for fname in sorted(filenames):
                if not fname.endswith(".py"):
                    continue
                if exclude_tests and (fname.startswith("test_") or fname.endswith("_test.py")):
                    continue
                files.append(Path(root) / fname)

    ast_infos: Dict[str, FileASTInfo] = {}
    trees: Dict[str, ast.Module] = {}
    for f in files:
        info, tree = parse_file(str(f), root_dir=root_dir)
        ast_infos[str(f)] = info
        if tree is not None:
            trees[str(f)] = tree

    return ast_infos, trees
