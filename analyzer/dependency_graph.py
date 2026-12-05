from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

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


def build_dependency_graph(ast_infos: Dict[str, FileASTInfo]) -> DependencyGraph:
    graph = DependencyGraph()
    module_to_file: Dict[str, str] = {}

    for fpath, info in ast_infos.items():
        module_to_file[info.module_name] = fpath
        module_to_file[info.module_name.split(".")[-1]] = fpath
        graph.file_imports[fpath] = set()

        for qualname, fn_info in info.functions.items():
            key = f"{fpath}::{qualname}"
            graph.symbols[key] = fn_info
            graph.callees[key] = set()
            graph.callers[key] = set()
            graph.name_index.setdefault(qualname, []).append(key)
            graph.name_index.setdefault(fn_info.name, []).append(key)

    # Resolve inter-file imports
    for fpath, info in ast_infos.items():
        for imp in info.imports:
            target = module_to_file.get(imp.module) or module_to_file.get(
                imp.module.split(".")[-1]
            )
            if target and target != fpath:
                graph.file_imports[fpath].add(target)

    # Resolve function call edges (intra-file first, then imported files, then global unique)
    for key, fn_info in graph.symbols.items():
        src_file = fn_info.file_path
        imported_files = graph.file_imports.get(src_file, set())

        for call_name in fn_info.calls:
            short_name = call_name.split(".")[-1]
            candidates = (
                graph.name_index.get(call_name)
                or graph.name_index.get(short_name)
                or []
            )
            if not candidates:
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

            for target_key in resolved:
                if target_key != key:
                    graph.callees[key].add(target_key)
                    graph.callers[target_key].add(key)

    return graph
