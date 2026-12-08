"""Backward slicing across calls, using call sites and procedure summaries.

Starting from a statement (or the return value) of a *target* function, the slicer:

1. slices the target's program dependence graph (``program_dependence_graph.py``);
2. looks at every call site inside that slice (``call_sites.py``);
3. for each resolved call, asks the callee only for what this call needs: its return value
   when the caller uses the result, its side effects (argument mutation, global writes) when
   the call is a bare statement;
4. drops, in the caller, arguments that bind to parameters the callee does not need
   (call-site-specific binding), so ``f(a, b)`` does not drag in ``b``'s history when ``f``
   ignores ``b``;
5. repeats in the callee, up to ``max_depth`` calls away.

What the slice leaves out because of depth, budget or "callee has nothing this call needs" is
reported in ``skipped``; unresolved or ambiguous calls are reported in ``uncertain``.  NOT
reported: calls to functions without a dependence graph, builtin and container methods (the
PDG models the mutating ones), reads of globals and of object attributes set elsewhere, and
calls made through nested functions or closures.

Limits (also in the PR description): this is a summary-based approximation, not the HRB system
dependence graph with its linkage grammar.  No aliasing; calls are matched by name and
signature; unresolved calls keep all their arguments.  A callee's side effects (argument
mutation, global writes) are followed even when its result is used.
"""
from __future__ import annotations

import ast
import builtins
import os
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .contract import MUTATING_METHODS
from .call_sites import POSSIBLE, RESOLVED, CallSite
from .dependency_graph import COMMON_METHODS, DependencyGraph
from .procedure_summaries import SummaryTable, compute_summaries

_BLOCK_FIELDS = {"body", "orelse", "finalbody", "handlers", "cases"}


@dataclass
class FunctionSlice:
    key: str
    nodes: Set[int] = field(default_factory=set)
    lines: List[int] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    depth: int = 0  # calls away from the target


@dataclass
class Note:
    """Something left out or undecided, with the reason."""
    site_id: str
    callee: Optional[str]
    reason: str


@dataclass
class InterproceduralSlice:
    target: str
    functions: Dict[str, FunctionSlice] = field(default_factory=dict)
    followed: List[CallSite] = field(default_factory=list)
    dropped_args: List[Note] = field(default_factory=list)
    skipped: List[Note] = field(default_factory=list)
    uncertain: List[Note] = field(default_factory=list)

    @property
    def statement_count(self) -> int:
        return sum(len(f.lines) for f in self.functions.values())

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "functions": {k: {"lines": f.lines, "reasons": f.reasons, "depth": f.depth}
                          for k, f in self.functions.items()},
            "followed": [s.site_id for s in self.followed],
            "dropped_args": [n.__dict__ for n in self.dropped_args],
            "skipped": [n.__dict__ for n in self.skipped],
            "uncertain": [n.__dict__ for n in self.uncertain],
        }


# ------------------------------------------------------------ statement helpers
def _statement_at(fn_node: ast.AST, line: int, offset: int) -> Optional[ast.stmt]:
    best: Optional[ast.stmt] = None
    for n in ast.walk(fn_node):
        if isinstance(n, ast.stmt) and n is not fn_node and n.lineno + offset == line:
            best = n  # innermost statement starting on this line wins (walk is outer -> inner)
    return best


def _header_nodes(stmt: ast.stmt) -> List[ast.AST]:
    """The expressions a statement itself evaluates (not its nested blocks)."""
    out: List[ast.AST] = []
    for name, value in ast.iter_fields(stmt):
        if name in _BLOCK_FIELDS:
            continue
        for v in value if isinstance(value, list) else [value]:
            if isinstance(v, ast.AST):
                out.append(v)
    return out


def _is_pure(expr: ast.AST) -> bool:
    """True when evaluating ``expr`` cannot change anything: no call, walrus, await or yield.

    Only such arguments may be dropped; ``h(v := compute(), g(x))`` must keep what the argument
    expressions do, whether or not ``h`` uses the values.
    """
    return not any(isinstance(n, (ast.Call, ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom))
                   for n in ast.walk(expr))


def _loads(nodes: List[ast.AST], skip: Set[int]) -> Set[str]:
    found: Set[str] = set()

    def visit(n: ast.AST) -> None:
        if id(n) in skip:
            return
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
            found.add(n.id)
        for c in ast.iter_child_nodes(n):
            visit(c)

    for n in nodes:
        visit(n)
    return found


# ---------------------------------------------------------------- the analyzer
class InterproceduralAnalyzer:
    def __init__(self, graph: DependencyGraph, table: Optional[SummaryTable] = None) -> None:
        self.graph = graph
        self.table = table or compute_summaries(graph)
        self._sites: Dict[str, Dict[str, List[CallSite]]] = {}

    # -- per-function call-site grouping
    def _by_site(self, key: str) -> Dict[str, List[CallSite]]:
        if key not in self._sites:
            grouped: Dict[str, List[CallSite]] = defaultdict(list)
            for s in self.graph.call_sites_from(key):
                grouped[s.site_id].append(s)
            self._sites[key] = grouped
        return self._sites[key]

    def _needed_params(self, group: List[CallSite]) -> Optional[List[Set[str]]]:
        """Per candidate callee, the parameters this call needs; None if any is unknown."""
        used = group[0].context != "statement"
        needed: List[Set[str]] = []
        for site in group:
            cs = self.table.get(site.callee)
            if cs is None or site.status not in (RESOLVED, POSSIBLE):
                return None
            # A call may mutate an argument or write a global even when its result is used.
            needed.append((set(cs.return_params) if used else set()) | set(cs.effect_params))
        return needed

    def _node_restrictions(self, key: str) -> Tuple[Dict[int, Set[str]], List[Note]]:
        """For statements whose calls ignore some arguments: the variables still worth following."""
        pdg = self.table.pdgs[key]
        fn = self.graph.symbols[key]
        fn_node = self.table.ast_nodes[key]
        offset = fn.start_line - 1 - self.table.shifts.get(key, 0)
        restrictions: Dict[int, Set[str]] = {}
        notes: List[Note] = []
        for node in pdg.nodes.values():
            if node.id <= 1 or not node.reachable:
                continue
            stmt = _statement_at(fn_node, node.line, offset)
            if stmt is None:
                continue
            headers = _header_nodes(stmt)
            skip: Set[int] = set()
            for h in headers:
                for call in (c for c in ast.walk(h) if isinstance(c, ast.Call)):
                    group = self._by_site(key).get(f"{key}@{call.lineno + offset}:{call.col_offset}")
                    if not group:
                        continue
                    needed = self._needed_params(group)
                    if needed is None:
                        continue
                    exprs = list(call.args) + [k.value for k in call.keywords]
                    for index, expr in enumerate(exprs):
                        if index >= len(group[0].args):
                            continue
                        if _is_pure(expr) and all(index < len(site.args) and site.args[index].param is not None
                               and not site.args[index].param.startswith("*")
                               and site.args[index].param not in need
                               for site, need in zip(group, needed)):
                            skip.add(id(expr))
                            notes.append(Note(group[0].site_id, group[0].callee,
                                              f"argument `{ast.unparse(expr)}` binds to "
                                              f"`{group[0].args[index].param}`, which the callee does not "
                                              "need here"))
            if skip:
                kept = _loads(headers, skip)
                everything = _loads(headers, set())
                restrictions[node.id] = set(node.uses) - (everything - kept)
        return restrictions, notes

    def _callee_criteria(self, callee: str, group_site: CallSite) -> Set[int]:
        pdg = self.table.pdgs[callee]
        cs = self.table[callee]
        nodes: Set[int] = set()
        if group_site.context != "statement":
            nodes |= set(pdg.return_nodes())
        for n in pdg.nodes.values():  # side effects are followed whether or not the result is used
            if n.id > 1 and n.reachable and (
                    (n.weak_defs & set(cs.mutated_params)) or (n.defs & cs.global_writes)):
                nodes.add(n.id)
        for sid in cs.effect_sites:
            for site in self._by_site(callee).get(sid, []):
                hit = pdg.node_at_line(site.line)
                if hit:
                    nodes.add(hit.id)
        return nodes

    # -- the slice
    def slice(self, target_key: str, line: Optional[int] = None, variables: Optional[Set[str]] = None,
              max_depth: int = 2, max_statements: Optional[int] = None) -> InterproceduralSlice:
        """Backward slice from ``line`` of ``target_key`` (its return value when ``line`` is None)."""
        if target_key not in self.table.pdgs:
            raise KeyError(f"no program dependence graph for {target_key}")
        result = InterproceduralSlice(target_key)
        pdg = self.table.pdgs[target_key]
        if line is None:
            criteria = set(pdg.return_nodes())
            why = "target: return value"
            if not criteria:
                fn = self.graph.symbols[target_key]
                result.functions[target_key] = FunctionSlice(target_key, set(), [fn.start_line],
                                                             [why + " (function never returns a value)"], 0)
                result.uncertain.append(Note(target_key, None,
                                             "the function has no return statement; nothing to slice from "
                                             "(pass a line to slice from a statement)"))
                return result
        else:
            node = pdg.node_at_line(line)
            if node is None:
                raise ValueError(f"line {line} is not a statement of {target_key}")
            criteria, why = {node.id}, f"target: line {line}"

        seen: Set[Tuple[str, frozenset]] = set()
        work: List[Tuple[str, Set[int], Optional[Set[str]], int, str]] = [(target_key, criteria, variables, 0, why)]
        restr_cache: Dict[str, Tuple[Dict[int, Set[str]], List[Note]]] = {}
        while work:
            key, crit, variables_, depth, reason = work.pop(0)
            marker = (key, frozenset(crit))
            if marker in seen or not crit:
                continue
            seen.add(marker)
            pdg = self.table.pdgs[key]
            if key not in restr_cache:
                restr_cache[key] = self._node_restrictions(key)
            restrictions, notes = restr_cache[key]
            nodes = pdg.backward_slice(crit, variables_, node_variables=restrictions, include_jumps=True)
            fs = result.functions.setdefault(key, FunctionSlice(key, depth=depth))
            fs.depth = min(fs.depth, depth)
            fs.nodes |= nodes
            fs.reasons.append(reason)
            fs.lines = pdg.lines_of(fs.nodes)
            for n in notes:
                site_node = pdg.node_at_line(int(n.site_id.rsplit("@", 1)[1].split(":")[0]))
                if site_node is not None and site_node.id in nodes and n not in result.dropped_args:
                    result.dropped_args.append(n)

            groups = self._by_site(key)
            for nid in sorted(nodes):
                node = pdg.nodes[nid]
                if nid <= 1:
                    continue
                for site_id, group in groups.items():
                    first = group[0]
                    owner = pdg.node_at_line(first.line)
                    if owner is None or owner.id != nid:
                        continue
                    self._follow(result, key, first, group, depth, max_depth, max_statements, work)
        return result

    def _follow(self, result: InterproceduralSlice, key: str, first: CallSite, group: List[CallSite],
                depth: int, max_depth: int, max_statements: Optional[int], work: list) -> None:
        if first.status == "unresolved":
            last = first.call_name.rsplit(".", 1)[-1]
            if last in MUTATING_METHODS or last in COMMON_METHODS or (
                    "." not in first.call_name and hasattr(builtins, first.call_name)):
                return  # builtin / container method: modelled by the PDG or not worth listing
            result.uncertain.append(Note(first.site_id, None,
                                         f"`{first.call_name}` is not a project function; effects unknown, "
                                         "all its arguments are kept"))
            return
        if first.status == POSSIBLE:
            result.uncertain.append(Note(first.site_id, None,
                                         f"`{first.call_name}` may be any of {len(group)} project functions; "
                                         "all candidates are followed"))
        for site in group:
            callee = site.callee
            if callee is None or callee not in self.table.pdgs:
                continue
            if depth >= max_depth:
                result.skipped.append(Note(site.site_id, callee, f"call depth limit ({max_depth}) reached"))
                continue
            if max_statements is not None and result.statement_count >= max_statements:
                result.skipped.append(Note(site.site_id, callee, f"statement budget ({max_statements}) reached"))
                continue
            crit = self._callee_criteria(callee, site)
            if not crit:
                result.skipped.append(Note(site.site_id, callee, "callee has nothing this call needs"))
                continue
            result.followed.append(site)
            kind = "return value and side effects" if site.context != "statement" else "side effects of the call"
            where = f"{os.path.basename(site.file_path)}:{site.line}"
            work.append((callee, crit, None, depth + 1, f"{kind} at {where}"))
