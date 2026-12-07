"""Per-function summaries used to follow dependences across calls.

A :class:`ProcedureSummary` says, without looking at the body again, how a function
affects its callers:

* ``return_params``    parameters whose incoming value may influence the return value
* ``mutated_params``   parameter -> parameters that may influence how it is mutated
                       (``items.append(x)``, ``self.total = ...``, or passing it to a function
                       that mutates it)
* ``global_writes``    names declared ``global`` that the function (or a callee) assigns
* ``free_names``       names read with no local definition (globals, imports, builtins excluded)
* ``opaque_calls``     calls that did not resolve to a project function; their effects are unknown
* ``effect_sites``     call sites in this function that carry a callee's mutation or global write

This is a summary-based approximation of the interprocedural dependence idea of Horwitz,
Reps and Binkley, **not** their system dependence graph or linkage grammar.  Calls are matched
by name and signature (see ``call_sites.py``); there is no alias or heap analysis.  Mutation is
propagated through calls by fixed point.  The parameter-to-mutation flows used during that
propagation come from the first, call-blind pass.
"""
from __future__ import annotations

import ast
import builtins
import textwrap
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .call_sites import POSSIBLE, RESOLVED, CallSite, Signature, read_signature
from .dependency_graph import DependencyGraph
from .models import FunctionInfo
from .program_dependence_graph import ProgramDependenceGraph, build_pdg

_BUILTINS = set(dir(builtins))


@dataclass
class ProcedureSummary:
    key: str
    params: List[str] = field(default_factory=list)
    return_params: Set[str] = field(default_factory=set)
    mutated_params: Dict[str, Set[str]] = field(default_factory=dict)
    global_writes: Set[str] = field(default_factory=set)
    free_names: Set[str] = field(default_factory=set)
    opaque_calls: List[str] = field(default_factory=list)
    effect_sites: Set[str] = field(default_factory=set)

    @property
    def effect_params(self) -> Set[str]:
        """Parameters that influence any side effect (mutation of an argument, global write)."""
        out: Set[str] = set()
        for sources in self.mutated_params.values():
            out |= sources
        return out

    def to_dict(self) -> dict:
        return {
            "key": self.key, "params": self.params, "return_params": sorted(self.return_params),
            "mutated_params": {k: sorted(v) for k, v in sorted(self.mutated_params.items())},
            "global_writes": sorted(self.global_writes), "free_names": sorted(self.free_names),
            "opaque_calls": self.opaque_calls, "effect_sites": sorted(self.effect_sites),
        }


@dataclass
class SummaryTable:
    summaries: Dict[str, ProcedureSummary]
    pdgs: Dict[str, ProgramDependenceGraph]
    # key -> parsed function node, kept so the slicer can look at the statements again
    ast_nodes: Dict[str, ast.AST]

    def __getitem__(self, key: str) -> ProcedureSummary:
        return self.summaries[key]

    def get(self, key: Optional[str]) -> Optional[ProcedureSummary]:
        return self.summaries.get(key) if key else None


def parse_function(fn: FunctionInfo) -> Optional[ast.AST]:
    try:
        tree = ast.parse(textwrap.dedent(fn.source))
    except SyntaxError:
        return None
    return next((n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))), None)


def _params(node: ast.AST) -> List[str]:
    a = node.args  # type: ignore[attr-defined]
    return [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs] + [x.arg for x in (a.vararg, a.kwarg) if x]


def _global_decls(node: ast.AST) -> Set[str]:
    names: Set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Global):
            names.update(n.names)
    return names


def base_name(expr: str) -> Optional[str]:
    """``a.b[0].c`` -> ``a``; anything that is not a plain access path -> None."""
    try:
        node = ast.parse(expr, mode="eval").body
    except SyntaxError:
        return None
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _names(expr: str) -> Set[str]:
    try:
        return {n.id for n in ast.walk(ast.parse(expr, mode="eval")) if isinstance(n, ast.Name)}
    except SyntaxError:
        return set()


def _receiver(site: CallSite, callee: ProcedureSummary) -> Optional[str]:
    """Name of the object ``obj.method(...)`` is called on, when the callee takes ``self``."""
    if "." not in site.call_name or not callee.params or callee.params[0] not in ("self", "cls"):
        return None
    if any(a.param == callee.params[0] for a in site.args):
        return None  # ``Class.method(obj, ...)`` passes it explicitly
    return site.call_name.split(".")[0]


def _bound_names(site: CallSite, callee: ProcedureSummary, param: str) -> Set[str]:
    """Names (access-path bases) passed for ``param`` at ``site``."""
    out: Set[str] = set()
    for a in site.args:
        if a.param == param:
            b = base_name(a.expr)
            if b:
                out.add(b)
    if callee.params and param == callee.params[0]:
        r = _receiver(site, callee)
        if r:
            out.add(r)
    return out


def _intra_summary(key: str, fn: FunctionInfo, node: ast.AST, pdg: ProgramDependenceGraph) -> ProcedureSummary:
    s = ProcedureSummary(key, _params(node))
    s.return_params = pdg.parameters_reached(pdg.backward_slice(pdg.return_nodes()))
    for p in s.params:
        nodes = [n.id for n in pdg.nodes.values() if n.reachable and p in n.weak_defs]
        if nodes:
            s.mutated_params[p] = {p} | (pdg.parameters_reached(pdg.backward_slice(nodes)) & set(s.params))
    s.global_writes = {g for g in _global_decls(node)
                       if any(g in n.defs for n in pdg.nodes.values() if n.id > 1)}
    local = set(s.params)
    for n in pdg.nodes.values():
        local |= n.defs
    free: Set[str] = set()
    for names in pdg.free_uses.values():
        free |= names
    s.free_names = {n for n in free if n not in _BUILTINS and n not in s.params}
    return s


def _propagate(graph: DependencyGraph, summaries: Dict[str, ProcedureSummary]
               ) -> Dict[str, Dict[int, Set[str]]]:
    """Carry callee mutations and global writes up to callers (fixed point).

    Returns, per caller, line -> names a call on that line may mutate.
    """
    weak: Dict[str, Dict[int, Set[str]]] = {k: {} for k in summaries}
    for _ in range(len(summaries) + 2):
        changed = False
        for key, sites in graph.call_sites.items():
            s = summaries.get(key)
            if s is None:
                continue
            for site in sites:
                cs = summaries.get(site.callee or "")
                if cs is None or site.status not in (RESOLVED, POSSIBLE):
                    continue
                if not cs.global_writes <= s.global_writes:
                    s.global_writes |= cs.global_writes
                    changed = True
                if cs.global_writes and site.site_id not in s.effect_sites:
                    s.effect_sites.add(site.site_id)
                    changed = True
                for mp, sources in cs.mutated_params.items():
                    targets = _bound_names(site, cs, mp)
                    if not targets:
                        continue
                    if site.site_id not in s.effect_sites:
                        s.effect_sites.add(site.site_id)
                        changed = True
                    lines = weak[key].setdefault(site.line, set())
                    if not targets <= lines:
                        lines |= targets
                        changed = True
                    feeding: Set[str] = set()
                    for src in sources:
                        for a in site.args:
                            if a.param == src:
                                feeding |= _names(a.expr)
                        if cs.params and src == cs.params[0]:
                            r = _receiver(site, cs)
                            if r:
                                feeding.add(r)
                    for t in targets & set(s.params):
                        new = {t} | (feeding & set(s.params))
                        if not new <= s.mutated_params.get(t, set()):
                            s.mutated_params.setdefault(t, set()).update(new)
                            changed = True
        if not changed:
            break
    return weak


def compute_summaries(graph: DependencyGraph) -> SummaryTable:
    """Summaries for every function of ``graph``."""
    nodes: Dict[str, ast.AST] = {}
    for key, fn in graph.symbols.items():
        node = parse_function(fn)
        if node is not None:
            nodes[key] = node

    def build(key: str, extra: Optional[Dict[int, Set[str]]] = None) -> ProgramDependenceGraph:
        return build_pdg(nodes[key], key, graph.symbols[key].start_line - 1, extra)  # type: ignore[arg-type]

    pdgs = {k: build(k) for k in nodes}
    summaries = {k: _intra_summary(k, graph.symbols[k], nodes[k], pdgs[k]) for k in nodes}
    weak = _propagate(graph, summaries)

    # Second pass: a call that mutates an argument is a definition of that argument.
    for key, extra in weak.items():
        if extra:
            pdgs[key] = build(key, extra)
            old = summaries[key]
            fresh = _intra_summary(key, graph.symbols[key], nodes[key], pdgs[key])
            fresh.global_writes |= old.global_writes
            fresh.effect_sites = old.effect_sites
            for p, srcs in old.mutated_params.items():
                fresh.mutated_params.setdefault(p, set()).update(srcs)
            summaries[key] = fresh
    for key, summary in summaries.items():  # a project function used by name is not a "global"
        summary.free_names = {n for n in summary.free_names if n not in graph.name_index}
    for key, sites in graph.call_sites.items():
        if key in summaries:
            summaries[key].opaque_calls = sorted({s.call_name for s in sites if s.status == "unresolved"})
    return SummaryTable(summaries, pdgs, nodes)
