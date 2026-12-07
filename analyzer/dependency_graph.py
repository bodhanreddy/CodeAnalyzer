from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

from .call_sites import CallSite, collect_call_sites
from .models import FileASTInfo, FunctionInfo


@dataclass
class DependencyGraph:
    # Maps "file_path::qualname" -> FunctionInfo
    symbols: Dict[str, FunctionInfo] = field(default_factory=dict)
    # Maps "file_path::qualname" -> Set of callee symbol keys
    callees: Dict[str, Set[str]] = field(default_factory=dict)
    # Maps "file_path::qualname" -> Set of caller symbol keys
    callers: Dict[str, Set[str]] = field(default_factory=dict)
    # Maps simple name or qualname -> list of symbol keys
    name_index: Dict[str, List[str]] = field(default_factory=dict)
    # Maps file_path -> set of imported internal file_paths
    file_imports: Dict[str, Set[str]] = field(default_factory=dict)
    # Maps caller key -> its individual call expressions (see call_sites.py)
    call_sites: Dict[str, List[CallSite]] = field(default_factory=dict)

    def call_sites_from(self, caller_key: str) -> List[CallSite]:
        """Every call expression inside ``caller_key``, in source order."""
        return list(self.call_sites.get(caller_key, []))

    def call_sites_to(self, callee_key: str) -> List[CallSite]:
        """Every call expression, anywhere, that may invoke ``callee_key``."""
        return [s for sites in self.call_sites.values() for s in sites if s.callee == callee_key]

    def get_transitive_dependencies(
        self, start_key: str, max_depth: int = 2
    ) -> Tuple[List[str], List[str]]:
        """Return (callee_keys, caller_keys) reachable within max_depth hops."""
        visited_callees: List[str] = []
        seen: Set[str] = {start_key}
        queue: deque[Tuple[str, int]] = deque([(start_key, 0)])

        while queue:
            curr, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for nxt in sorted(self.callees.get(curr, set())):
                if nxt not in seen:
                    seen.add(nxt)
                    visited_callees.append(nxt)
                    queue.append((nxt, depth + 1))

        direct_callers = sorted(self.callers.get(start_key, set()))
        return visited_callees, direct_callers


# Methods of built-in containers, strings and files.  ``d.get(k)`` is almost always one of
# these, so it is not linked to a project method that happens to share the name.
COMMON_METHODS = frozenset({
    "get", "items", "keys", "values", "update", "pop", "popitem", "setdefault", "append", "extend",
    "insert", "remove", "clear", "copy", "add", "discard", "sort", "reverse", "index", "count",
    "join", "split", "rsplit", "strip", "lstrip", "rstrip", "replace", "format", "startswith",
    "endswith", "lower", "upper", "encode", "decode", "read", "write", "readline", "readlines",
    "close", "open", "flush", "seek", "find", "union", "intersection", "difference",
})


def _owner_class(qualname: str, classes) -> str:
    """The class a function is a method of ('' when it is not one)."""
    owner = qualname.rsplit(".", 1)[0] if "." in qualname else ""
    return owner if owner in classes else ""


def build_dependency_graph(ast_infos: Dict[str, FileASTInfo]) -> DependencyGraph:
    graph = DependencyGraph()
    module_to_file: Dict[str, str] = {}
    is_method: Dict[str, bool] = {}

    for fpath, info in ast_infos.items():
        module_to_file[info.module_name] = fpath
        module_to_file[info.module_name.split(".")[-1]] = fpath
        graph.file_imports[fpath] = set()

        for qualname, fn_info in info.functions.items():
            key = f"{fpath}::{qualname}"
            graph.symbols[key] = fn_info
            graph.callees[key] = set()
            graph.callers[key] = set()
            is_method[key] = bool(_owner_class(qualname, info.classes))
            # For a top-level function the qualified and simple names are the same: list it once.
            for name in dict.fromkeys((qualname, fn_info.name)):
                graph.name_index.setdefault(name, []).append(key)

    # Resolve inter-file imports, and remember what each local name stands for.
    module_names: Dict[str, Dict[str, str]] = {}  # file -> local name -> file of the module it names
    imported_funcs: Dict[str, Dict[str, Tuple[str, str]]] = {}  # file -> local name -> (file, original name)
    for fpath, info in ast_infos.items():
        modules = module_names.setdefault(fpath, {})
        funcs = imported_funcs.setdefault(fpath, {})
        for imp in info.imports:
            target = module_to_file.get(imp.module) or module_to_file.get(
                imp.module.split(".")[-1]
            )
            if target and target != fpath:
                graph.file_imports[fpath].add(target)
            if not imp.is_from:
                if target:
                    modules[(imp.bound_names or [imp.module])[0]] = target
                continue
            for name, bound in zip(imp.names, imp.bound_names or imp.names):
                # ``from pkg import mod`` / ``from . import mod`` bind a module...
                sub = module_to_file.get(f"{imp.module}.{name}" if imp.module else name) or module_to_file.get(name)
                if sub and sub != fpath and name not in (ast_infos[target].functions if target else {}):
                    modules[bound] = sub
                    graph.file_imports[fpath].add(sub)
                elif target:  # ...``from mod import func as f`` binds a function
                    funcs[bound] = (target, name)

    # Resolve call edges (same file first, then imported files, then a project-wide unique match).
    for key, fn_info in graph.symbols.items():
        src_file = fn_info.file_path
        imported_files = graph.file_imports.get(src_file, set())
        src_classes = ast_infos[src_file].classes
        caller_class = _owner_class(fn_info.qualname, src_classes)
        resolutions: Dict[str, List[str]] = {}  # call name as written -> callee keys

        for call_name in fn_info.calls:
            parts = call_name.split(".")
            short_name = parts[-1]
            candidates: List[str] = []
            if len(parts) == 1:
                # A bare call reaches a function, never a method.
                if call_name in imported_funcs.get(src_file, {}):
                    target_file, original = imported_funcs[src_file][call_name]
                    candidates = [c for c in graph.name_index.get(original, []) if c.startswith(f"{target_file}::")]
                else:
                    named = graph.name_index.get(call_name, [])
                    candidates = [c for c in named if not is_method[c]]
                    if not candidates and call_name not in COMMON_METHODS:
                        # The parser records ``make().total()`` as the bare name ``total``.
                        candidates = [c for c in named if is_method[c]]
            elif parts[0] in module_names.get(src_file, {}):
                # ``lib.func()`` / ``lib.Class.method()`` where ``lib`` is an imported project module.
                module_file = module_names[src_file][parts[0]]
                candidates = [f"{module_file}::{'.'.join(parts[1:])}"]
                candidates = [c for c in candidates if c in graph.symbols]
            elif call_name in graph.name_index:
                candidates = graph.name_index[call_name]  # ``Class.method(...)``
            elif len(parts) == 2 and parts[0] in ("self", "cls"):
                own = f"{src_file}::{caller_class}.{short_name}" if caller_class else ""
                candidates = [own] if own in graph.symbols else [
                    c for c in graph.name_index.get(short_name, []) if is_method[c]]
            elif short_name not in COMMON_METHODS:
                # ``obj.method()``: the receiver's type is unknown, so only methods qualify.
                candidates = [c for c in graph.name_index.get(short_name, []) if is_method[c]]
            candidates = list(dict.fromkeys(candidates))
            if not candidates:
                resolutions[call_name] = []
                continue

            resolved: List[str] = [
                c for c in candidates if c.startswith(f"{src_file}::")
            ]
            if not resolved:
                resolved = [
                    c for c in candidates if c.split("::", 1)[0] in imported_files
                ]
            if not resolved and len(candidates) == 1:
                resolved = candidates

            resolutions[call_name] = list(resolved)  # recursion is kept: it is a real call site
            for target_key in resolved:
                if target_key != key:
                    graph.callees[key].add(target_key)
                    graph.callers[target_key].add(key)
        graph.call_sites[key] = collect_call_sites(key, fn_info, resolutions, graph.symbols, graph.name_index)

    return graph
