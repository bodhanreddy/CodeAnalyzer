"""Dependency-closed context slices.

Given one target function, build the smallest piece of source an AI (or a
human) needs to understand and safely change it:

* the target and the functions it calls (up to ``max_depth`` hops),
* the module-level constants/config and classes those functions read,
* only the imports those pieces use,
* how the target is called today (real call sites, with their arguments),
* an explicit list of what was left out and why.
"""
from __future__ import annotations

import ast
import difflib
import os
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .confidence import at_least
from .contract import build_contract
from .dependency_graph import DependencyGraph
from .models import ClassInfo, ContextSlice, FileASTInfo, FunctionInfo, GlobalInfo, Issue

MAX_FULL_CLASS_LINES = 80
MAX_CALLERS = 5
MAX_SITES_PER_CALLER = 2


class SymbolError(ValueError):
    """The requested symbol is missing or ambiguous; the message says how to fix it."""


def _estimate_tokens(text: str) -> int:
    # ~4 characters per token is a rough rule of thumb for source code. It is an
    # ESTIMATE; real counts depend on the model's tokenizer.
    return max(1, (len(text) + 3) // 4) if text else 0


def _short(path: str) -> str:
    try:
        return os.path.relpath(path)
    except ValueError:  # different drive on Windows
        return path


def _norm(path: str) -> str:
    return path.replace("\\", "/")


# --------------------------------------------------------------- symbol lookup


def resolve_symbol(graph: DependencyGraph, symbol: str) -> str:
    """Return the graph key for ``symbol`` or raise :class:`SymbolError`.

    Accepted forms: ``name``, ``Class.method``, ``path/to/file.py::name`` (any
    trailing part of the path is enough) and the full internal key.
    """
    if symbol in graph.symbols:
        return symbol

    file_part, name = None, symbol
    if "::" in symbol:
        file_part, name = symbol.split("::", 1)

    if file_part is not None:
        wanted = _norm(file_part)
        keys = [
            k for k, fn in graph.symbols.items()
            if _norm(fn.file_path).endswith(wanted) and (fn.qualname == name or fn.name == name)
        ]
    else:
        keys = list(dict.fromkeys(graph.name_index.get(name, [])))

    if len(keys) == 1:
        return keys[0]
    if len(keys) > 1:
        options = "\n".join(
            f"  {_short(graph.symbols[k].file_path)}::{graph.symbols[k].qualname}" for k in sorted(keys)
        )
        raise SymbolError(
            f"'{symbol}' is ambiguous ({len(keys)} matches). Pick one by prefixing the file:\n{options}"
        )

    universe = sorted({fn.qualname for fn in graph.symbols.values()} | {fn.name for fn in graph.symbols.values()})
    close = difflib.get_close_matches(name, universe, n=5, cutoff=0.5)
    hint = ("\nDid you mean: " + ", ".join(close)) if close else ""
    raise SymbolError(f"Symbol '{symbol}' not found in the parsed codebase.{hint}")


# ------------------------------------------------------------------- helpers


def _module_index(ast_infos: Dict[str, FileASTInfo]) -> Dict[str, str]:
    index: Dict[str, str] = {}
    for fpath, info in ast_infos.items():
        index[info.module_name] = fpath
        index.setdefault(info.module_name.split(".")[-1], fpath)
    return index


def _names_in(source: str) -> Set[str]:
    try:
        tree = ast.parse(textwrap.dedent(source))
    except SyntaxError:
        return set()
    return {
        n.id for n in ast.walk(tree)
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Load, ast.Del))
    }


def _class_skeleton(cls: ClassInfo, omit_methods: Set[str], qualname: Optional[str] = None) -> str:
    """Class header, class-level attributes and ``__init__``; other methods as stubs."""
    try:
        tree = ast.parse(textwrap.dedent(cls.source))
    except SyntaxError:
        return cls.source
    node = tree.body[0]
    if not isinstance(node, ast.ClassDef) or not node.body:
        return cls.source
    lines = textwrap.dedent(cls.source).splitlines()
    out = lines[: node.body[0].lineno - 1]
    for child in node.body:
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if child.name == "__init__" and f"{qualname or cls.name}.__init__" not in omit_methods:
                out.extend(lines[child.lineno - 1 : (child.end_lineno or child.lineno)])
            else:
                out.append(f"    def {child.name}({ast.unparse(child.args)}): ...  # body omitted")
        elif isinstance(child, (ast.Assign, ast.AnnAssign)):
            out.extend(lines[child.lineno - 1 : (child.end_lineno or child.lineno)])
    return "\n".join(out)


def _is_method_of_class(ast_infos: Dict[str, FileASTInfo], fn: FunctionInfo) -> bool:
    info = ast_infos.get(fn.file_path)
    return bool(info and "." in fn.qualname and fn.qualname.rsplit(".", 1)[0] in info.classes)


def _format_from_import(module: str, pairs: List[Tuple[str, str]]) -> str:
    parts = [orig if orig == bound else f"{orig} as {bound}" for orig, bound in pairs]
    return f"from {module} import {', '.join(parts)}"


def _call_sites(graph: DependencyGraph, target_key: str) -> List[Dict[str, Any]]:
    """Real call expressions of the target found in its direct callers."""
    target = graph.symbols[target_key]
    sites: List[Dict[str, Any]] = []
    for caller_key in sorted(graph.callers.get(target_key, set()))[:MAX_CALLERS]:
        caller = graph.symbols[caller_key]
        text = textwrap.dedent(caller.source)
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        src_lines = text.splitlines()
        found = 0
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            callee = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", None)
            if callee != target.name:
                continue
            code = " ".join(s.strip() for s in src_lines[node.lineno - 1 : (node.end_lineno or node.lineno)])
            sites.append({
                "caller": caller.qualname,
                "file": caller.file_path,
                "line": caller.start_line + node.lineno - 1,
                "code": code[:200],
                "arguments": [ast.unparse(a) for a in node.args]
                + [f"{k.arg}={ast.unparse(k.value)}" for k in node.keywords],
            })
            found += 1
            if found >= MAX_SITES_PER_CALLER:
                break
    return sites


# ---------------------------------------------------------------------- main


def extract_context_slice(
    target_symbol: str,
    ast_infos: Dict[str, FileASTInfo],
    graph: DependencyGraph,
    issues: List[Issue],
    max_depth: int = 2,
    min_confidence: str = "medium",
) -> ContextSlice:
    """Extract a minimal, dependency-closed slice for ``target_symbol``."""
    target_key = resolve_symbol(graph, target_symbol)
    target_fn = graph.symbols[target_key]
    callee_keys, caller_keys = graph.get_transitive_dependencies(target_key, max_depth=max_depth)

    # A function defined inside an included function is already part of its source.
    owners_in_slice = [graph.symbols[target_key].qualname]
    callee_keys = [
        k for k in callee_keys
        if not any(
            graph.symbols[k].file_path == graph.symbols[target_key].file_path
            and graph.symbols[k].qualname.startswith(o + ".") and graph.symbols[k].qualname.count(".") > o.count(".")
            and not _is_method_of_class(ast_infos, graph.symbols[k])
            for o in owners_in_slice
        )
    ]
    ordered_keys = [target_key] + callee_keys
    fns: List[FunctionInfo] = [graph.symbols[k] for k in ordered_keys]
    included_files: List[str] = list(dict.fromkeys(fn.file_path for fn in fns))
    module_index = _module_index(ast_infos)

    # ---- which module-level names / classes do the included functions read?
    wanted_globals: Dict[Tuple[str, str], GlobalInfo] = {}
    wanted_classes: Dict[Tuple[str, str], ClassInfo] = {}
    inlined_from_import: Dict[str, Set[str]] = {}  # file -> imported names we inline instead
    alias_lines: Dict[Tuple[str, str], str] = {}  # (file, local alias) -> "alias = original"

    def want_name(file_path: str, name: str) -> None:
        info = ast_infos.get(file_path)
        if info is None:
            return
        if name in info.global_defs:
            if (file_path, name) not in wanted_globals:
                gi = info.global_defs[name]
                wanted_globals[(file_path, name)] = gi
                for ref in gi.refs:
                    want_name(file_path, ref)
            return
        if name in info.classes and "." not in name:
            if (file_path, name) not in wanted_classes:
                wanted_classes[(file_path, name)] = info.classes[name]
                for ref in _names_in(info.classes[name].source):
                    want_name(file_path, ref)
            return
        for imp in info.imports:  # a name imported from another project module
            bound = imp.bound_names or imp.names
            if not imp.is_from or name not in bound:
                continue
            orig = imp.names[bound.index(name)]
            target_file = module_index.get(imp.module) or module_index.get(imp.module.split(".")[-1])
            if target_file and target_file != file_path:
                tinfo = ast_infos[target_file]
                if orig in tinfo.global_defs or (orig in tinfo.classes and "." not in orig):
                    want_name(target_file, orig)
                    inlined_from_import.setdefault(file_path, set()).add(name)
                    if orig != name:  # ``from m import X as Y``: keep the local name working
                        alias_lines[(file_path, name)] = f"{name} = {orig}"
            return

    for fn in fns:
        local = {a.lstrip("*") for a in fn.args}
        for name in fn.used_vars - local:
            want_name(fn.file_path, name)
        for call in fn.calls:
            want_name(fn.file_path, call.split(".")[0])

    # Owner classes of included methods: give the reader the class attributes and __init__.
    included_qualnames = {fn.qualname for fn in fns}
    owners: Dict[Tuple[str, str], ClassInfo] = {}
    for fn in fns:
        if "." in fn.qualname:
            owner = fn.qualname.rsplit(".", 1)[0]
            info = ast_infos.get(fn.file_path)
            if info and owner in info.classes and (fn.file_path, owner) not in wanted_classes:
                owners[(fn.file_path, owner)] = info.classes[owner]
                for ref in _names_in(_class_skeleton(info.classes[owner], included_qualnames, owner)):
                    want_name(fn.file_path, ref)

    # ---- imports: only names used by something we included
    referenced: Set[str] = set()
    for fn in fns:
        referenced |= fn.used_vars
        referenced |= {c.split(".")[0] for c in fn.calls}
    for gi in wanted_globals.values():
        referenced |= gi.refs
    for ci in wanted_classes.values():
        referenced |= _names_in(ci.source)
    for ci in owners.values():
        referenced |= _names_in(_class_skeleton(ci, included_qualnames))

    origin_files = list(dict.fromkeys(
        included_files + [f for f, _ in wanted_globals] + [f for f, _ in wanted_classes]
    ))
    inlined_names = {fn.name for fn in fns} | {n for _, n in wanted_globals} | {n for _, n in wanted_classes}

    relevant_imports: List[str] = []
    seen_imports: Set[str] = set()
    for fpath in origin_files:
        finfo = ast_infos.get(fpath)
        if not finfo:
            continue
        for imp in finfo.imports:
            if imp.is_from:
                bound = imp.bound_names or imp.names
                internal = bool(module_index.get(imp.module) or module_index.get(imp.module.split(".")[-1]))
                pairs = [
                    (o, b) for o, b in zip(imp.names, bound)
                    if (b in referenced or o == "*")
                    and not (internal and (b in inlined_names or b in inlined_from_import.get(fpath, set())))
                ]
                if not pairs:
                    continue
                stmt = _format_from_import(imp.module, pairs)
            else:
                b = imp.bound_names[0] if imp.bound_names else (imp.alias or imp.module.split(".")[0])
                if b not in referenced:
                    continue
                stmt = f"import {imp.module}" + (f" as {imp.alias}" if imp.alias else "")
            if stmt not in seen_imports:
                seen_imports.add(stmt)
                relevant_imports.append(stmt)

    # ---- call sites: how the target is used today
    call_sites = _call_sites(graph, target_key)

    # ---- assemble sections (order: imports, globals, classes, dependencies, target, callers)
    def origin(path: str, line: int) -> str:
        return f"{Path(path).name}:{line}"

    sections: Dict[str, str] = {}
    if relevant_imports:
        sections["imports"] = "\n".join(relevant_imports)
    if wanted_globals:
        seen_src: Set[Tuple[str, int]] = set()
        chunks = []
        for (fpath, _), gi in sorted(wanted_globals.items(), key=lambda kv: (kv[0][0], kv[1].line)):
            if (fpath, gi.line) in seen_src:
                continue
            seen_src.add((fpath, gi.line))
            chunks.append(f"# from {origin(fpath, gi.line)}\n{gi.source}")
        chunks += [f"# alias used by {Path(f).name}\n{line}" for (f, _), line in sorted(alias_lines.items())]
        sections["globals"] = "\n".join(chunks)

    class_chunks: List[str] = []
    included_classes: List[str] = []
    for (fpath, cname), ci in sorted(wanted_classes.items()):
        n_lines = ci.end_line - ci.start_line + 1
        if n_lines <= MAX_FULL_CLASS_LINES:
            body = ci.source
        else:
            body = _class_skeleton(ci, set()) + f"\n# (class is {n_lines} lines; method bodies omitted)"
        class_chunks.append(f"# class {cname} from {origin(fpath, ci.start_line)}\n{body}")
        included_classes.append(cname)
    for (fpath, cname), ci in sorted(owners.items()):
        class_chunks.append(
            f"# class {cname} (context for the methods below) from {origin(fpath, ci.start_line)}\n"
            + _class_skeleton(ci, included_qualnames, cname)
        )
        included_classes.append(cname)
    if class_chunks:
        sections["classes"] = "\n\n".join(class_chunks)

    def fn_block(k: str, role: str) -> str:
        fn = graph.symbols[k]
        return (
            f"# [{role}] {fn.qualname}  {_short(fn.file_path)}:{fn.source_start_line or fn.start_line}-{fn.end_line} "
            f"(complexity={fn.cyclomatic_complexity}, depth={fn.max_nesting_depth})\n"
            + textwrap.dedent(fn.full_source or fn.source)
        )

    if callee_keys:
        sections["dependencies"] = "\n\n".join(fn_block(k, "DEPENDENCY") for k in callee_keys)
    sections["target"] = fn_block(target_key, "TARGET")
    if call_sites:
        sections["callers"] = "\n".join(
            f"# {s['caller']} ({origin(s['file'], s['line'])}): {s['code']}" for s in call_sites
        )
    elif caller_keys:
        sections["callers"] = "\n".join(
            f"# {graph.symbols[ck].qualname}({', '.join(graph.symbols[ck].args)}) "
            f"at {origin(graph.symbols[ck].file_path, graph.symbols[ck].start_line)}"
            for ck in caller_keys[:MAX_CALLERS]
        )

    headings = {
        "imports": "# Relevant Imports",
        "globals": "# Module-level definitions used by the code below",
        "classes": "# Classes used by the code below",
        "dependencies": "# Dependencies (functions called by the target)",
        "target": "# Target",
        "callers": "# Call sites (how the target is called today)",
    }
    order = ["imports", "globals", "classes", "dependencies", "target", "callers"]
    sliced_code = "\n\n".join(f"{headings[n]}\n{sections[n]}" for n in order if n in sections)

    # ---- what was NOT included
    included_set = set(ordered_keys)
    depth_limited = sorted({
        graph.symbols[c].qualname
        for k in ordered_keys for c in graph.callees.get(k, set()) if c not in included_set
    })
    external: Set[str] = set()
    for fn in fns:
        finfo = ast_infos.get(fn.file_path)
        if not finfo:
            continue
        bound_external: Set[str] = set()
        for imp in finfo.imports:
            internal = bool(module_index.get(imp.module) or module_index.get(imp.module.split(".")[-1]))
            if not internal:
                bound_external |= set(imp.bound_names or ([imp.alias] if imp.alias else [imp.module.split(".")[0]]))
        external |= {c for c in fn.calls if c.split(".")[0] in bound_external}
    in_files_total = sum(len(ast_infos[f].functions) for f in included_files if f in ast_infos)
    excluded = {
        "depth_limited_callees": depth_limited,
        "external_calls": sorted(external)[:20],
        "callers_not_shown": max(0, len(caller_keys) - MAX_CALLERS),
        "unrelated_functions_in_included_files": max(0, in_files_total - len(fns)),
        "files_not_included": len(ast_infos) - len(included_files),
    }

    # ---- findings relevant to the included code only
    included_pairs = {(fn.file_path, fn.qualname) for fn in fns}
    global_ranges = [(gi.file_path, gi.line, gi.end_line) for gi in wanted_globals.values()]
    relevant_issues: List[Issue] = []
    omitted = {"low_confidence": 0, "dependency_suggestions": 0}
    for i in issues:
        in_fn = (i.file_path, i.symbol) in included_pairs
        in_global = i.symbol is None and any(f == i.file_path and lo <= i.line <= hi for f, lo, hi in global_ranges)
        if not (in_fn or in_global):
            continue
        if not at_least(i.confidence, min_confidence):
            omitted["low_confidence"] += 1
        elif in_fn and i.symbol != target_fn.qualname and i.category.value in {"optimization", "complexity"}:
            omitted["dependency_suggestions"] += 1  # advice about code the reader is not changing
        else:
            relevant_issues.append(i)
    excluded["findings_omitted"] = omitted

    contract = build_contract(
        target_fn.full_source or target_fn.source,
        call_sites,
        sorted({n for _, n in wanted_globals if n in target_fn.used_vars}),
    )

    original_chars = sum(len(info.source) for info in ast_infos.values())
    original_lines = sum(info.lines_of_code for info in ast_infos.values())
    sliced_chars = len(sliced_code)
    reduction_pct = ((original_chars - sliced_chars) / original_chars) * 100.0 if original_chars > 0 else 0.0

    return ContextSlice(
        target_symbol=target_fn.qualname,
        target_file=target_fn.file_path,
        included_symbols=[fn.qualname for fn in fns],
        included_files=included_files,
        relevant_imports=relevant_imports,
        issues=relevant_issues,
        sliced_code=sliced_code,
        original_chars=original_chars,
        sliced_chars=sliced_chars,
        original_lines=original_lines,
        sliced_lines=len(sliced_code.splitlines()),
        original_est_tokens=_estimate_tokens("".join(info.source for info in ast_infos.values())),
        sliced_est_tokens=_estimate_tokens(sliced_code),
        reduction_pct=max(0.0, reduction_pct),
        included_globals=sorted({f"{Path(f).name}:{n}" for f, n in wanted_globals}),
        included_classes=included_classes,
        call_sites=call_sites,
        excluded=excluded,
        sections=sections,
        contract=contract,
    )
