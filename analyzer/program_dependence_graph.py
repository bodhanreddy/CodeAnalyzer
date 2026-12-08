"""Statement-level program dependence graph for ONE function.

Question answered: *which statements of this function influence that statement, and which
does it influence?*  The answer is a **slice**.

Pipeline (each step is a separate, testable function):

1. a statement-level control-flow graph (one node per simple statement, one header node
   per ``if`` / ``while`` / ``for`` / ``with`` / ``try`` / ``except`` / ``match`` case);
2. defs and uses per node;
3. reaching definitions (iterative) -> **data-dependence** edges, labelled with the variable;
4. postdominators on the CFG -> **control-dependence** edges (Ferrante-Ottenstein-Warren);
5. bounded backward / forward slicing over both edge kinds.

Scope and approximations (stated so a slice is never read as a proof):

* Variables are local names.  Attribute and subscript stores (``d[k] = v``, ``o.a = v``) and
  calls to known mutating methods (``xs.append(...)``) are *weak* definitions of the base name:
  they add a definition without killing earlier ones.  There is no alias or heap analysis, so
  two names for one object are not connected.
* Names that no definition reaches (globals, builtins, imports at module level) are reported
  in ``free_uses`` instead of being dropped; they are what Phase 3 uses for global reads.
* Exceptions: every statement in a ``try`` body may transfer to each handler.  A ``return`` or
  ``raise`` goes straight to the function exit, even inside ``try``/``finally``.
* Nested functions and classes are one node that uses every name they read (closure capture).
* Literal ``if True`` / ``while True`` conditions prune the impossible edge; nothing else is
  evaluated.  Unreachable statements are kept and flagged, never sliced in.
"""
from __future__ import annotations

import ast
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .contract import MUTATING_METHODS

ENTRY, EXIT = 0, 1  # node ids


@dataclass
class StmtNode:
    id: int
    kind: str  # entry | exit | assign | expr | return | raise | if | while | for | with | try | except | case | def | ...
    line: int  # first line (line_offset applied)
    end_line: int  # last line of this node's own text (the header, for compound statements)
    text: str = ""
    defs: Set[str] = field(default_factory=set)  # strong definitions: kill earlier ones
    weak_defs: Set[str] = field(default_factory=set)  # may-definitions: do not kill
    uses: Set[str] = field(default_factory=set)
    reachable: bool = True


@dataclass(frozen=True)
class DataEdge:
    src: int
    dst: int
    var: str


@dataclass
class ProgramDependenceGraph:
    function: str
    nodes: Dict[int, StmtNode]
    succ: Dict[int, List[int]]
    data_edges: List[DataEdge]
    control_edges: List[Tuple[int, int]]  # (branch node, node that depends on it)
    free_uses: Dict[int, Set[str]]  # node -> names no definition in this function reaches

    # ---- lookup
    def node_at_line(self, line: int) -> Optional[StmtNode]:
        """The innermost node whose own text covers ``line``."""
        hits = [n for n in self.nodes.values() if n.id > EXIT and n.line <= line <= n.end_line]
        return min(hits, key=lambda n: (n.end_line - n.line, -n.line)) if hits else None

    def return_nodes(self) -> List[int]:
        return [n.id for n in self.nodes.values() if n.kind in ("return", "yield")]

    # ---- slicing
    def backward_slice(self, criteria: Iterable[int], variables: Optional[Set[str]] = None,
                       max_nodes: Optional[int] = None,
                       node_variables: Optional[Dict[int, Set[str]]] = None,
                       include_jumps: bool = False) -> Set[int]:
        """Nodes that may influence ``criteria``.

        With ``variables`` the criterion statements themselves contribute only the data
        dependences on those variables (plus their control dependences), which is the usual
        "slice on variable v at statement s".  ``max_nodes`` bounds the result.
        ``node_variables`` restricts, for the listed nodes (reached anywhere in the walk), which
        variables' data dependences are followed; control dependences are always followed.
        ``include_jumps`` adds the ``break`` / ``continue`` / ``return`` / ``raise`` statements that sit
        under a branch the slice contains, and the ``except`` / ``case`` header of a kept body.  Nothing *depends* on a jump, so a plain slice would show
        ``if cond:`` with its ``break`` missing, which misleads a reader and is not executable.
        """
        data_in: Dict[int, List[DataEdge]] = defaultdict(list)
        for e in self.data_edges:
            data_in[e.dst].append(e)
        control_in: Dict[int, List[int]] = defaultdict(list)
        for a, b in self.control_edges:
            if a != b:
                control_in[b].append(a)
        start = {c for c in criteria if c in self.nodes}
        seen: Set[int] = set()
        work = sorted(start)
        jumps = [n.id for n in self.nodes.values() if n.kind in ("break", "continue", "return", "raise")]
        while True:
            while work:
                n = work.pop(0)
                if n in seen:
                    continue
                if max_nodes is not None and len(seen) >= max_nodes:
                    work = []
                    break
                seen.add(n)
                restrict = variables if (n in start and variables is not None) else None
                if restrict is None and node_variables and n in node_variables:
                    restrict = node_variables[n]
                for e in data_in.get(n, []):
                    if restrict is None or e.var in restrict:
                        work.append(e.src)
                work.extend(control_in.get(n, []))
            if not include_jumps:
                break
            more = [j for j in jumps if j not in seen
                    and any(c in seen and c != ENTRY for c in control_in.get(j, []))]  # ENTRY is always in a slice
            # ``except X:`` / ``case P:`` lines: nothing depends on them, but a kept body needs its header
            more += [n.id for n in self.nodes.values()
                     if n.kind in ("except", "case") and n.id not in seen and n.reachable
                     and any(t in seen for t in self.succ.get(n.id, []))]
            if not more or (max_nodes is not None and len(seen) >= max_nodes):
                break
            work = more
        return {n for n in seen if self.nodes[n].reachable}

    def forward_slice(self, criteria: Iterable[int], max_nodes: Optional[int] = None) -> Set[int]:
        """Nodes that may be influenced by ``criteria``."""
        data_out: Dict[int, List[int]] = defaultdict(list)
        for e in self.data_edges:
            data_out[e.src].append(e.dst)
        control_out: Dict[int, List[int]] = defaultdict(list)
        for a, b in self.control_edges:
            if a != b:
                control_out[a].append(b)
        seen: Set[int] = set()
        work = sorted({c for c in criteria if c in self.nodes})
        while work:
            n = work.pop(0)
            if n in seen:
                continue
            if max_nodes is not None and len(seen) >= max_nodes:
                break
            seen.add(n)
            work.extend(data_out.get(n, []))
            work.extend(control_out.get(n, []))
        return {n for n in seen if self.nodes[n].reachable}

    def parameters_reached(self, slice_nodes: Set[int]) -> Set[str]:
        """Parameters whose incoming value some node of the slice reads."""
        return {e.var for e in self.data_edges if e.src == ENTRY and e.dst in slice_nodes}

    def lines_of(self, slice_nodes: Iterable[int]) -> List[int]:
        out: Set[int] = set()
        for n in slice_nodes:
            node = self.nodes[n]
            if n > EXIT:
                out.update(range(node.line, node.end_line + 1))
        return sorted(out)

    def to_dict(self) -> dict:
        return {
            "function": self.function,
            "nodes": [{"id": n.id, "kind": n.kind, "line": n.line, "text": n.text, "defs": sorted(n.defs),
                       "weak_defs": sorted(n.weak_defs), "uses": sorted(n.uses), "reachable": n.reachable}
                      for n in self.nodes.values()],
            "data": [{"from": e.src, "to": e.dst, "var": e.var} for e in self.data_edges],
            "control": [{"from": a, "to": b} for a, b in self.control_edges if a != b],
            "free_uses": {str(k): sorted(v) for k, v in self.free_uses.items()},
        }


# --------------------------------------------------------------- defs and uses


def _target_names(target: ast.AST) -> Set[str]:
    return {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}


def _loads(node: Optional[ast.AST]) -> Set[str]:
    """Names read by an expression.  Lambda parameters and comprehension variables hide the
    outer name only inside their own scope (``x + (lambda x: x)(1)`` still reads ``x``)."""
    found: Set[str] = set()

    def visit(n: ast.AST, bound: frozenset) -> None:
        if isinstance(n, ast.Name):
            if isinstance(n.ctx, ast.Load) and n.id not in bound:
                found.add(n.id)
            return
        if isinstance(n, ast.Lambda):
            a = n.args
            params = {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}
            params |= {x.arg for x in (a.vararg, a.kwarg) if x is not None}
            for d in list(a.defaults) + [d for d in a.kw_defaults if d is not None]:
                visit(d, bound)  # defaults are evaluated outside the lambda
            visit(n.body, bound | params)
            return
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = bound
            for index, gen in enumerate(n.generators):
                visit(gen.iter, bound if index == 0 else inner)  # first iterable is evaluated outside
                inner = inner | _target_names(gen.target)
                for cond in gen.ifs:
                    visit(cond, inner)
            for part in ([n.key, n.value] if isinstance(n, ast.DictComp) else [n.elt]):
                visit(part, inner)
            return
        for child in ast.iter_child_nodes(n):
            visit(child, bound)

    if node is not None:
        visit(node, frozenset())
    return found


def _is_walrus_target(root: ast.AST, name: ast.Name) -> bool:
    return any(isinstance(n, ast.NamedExpr) and n.target is name for n in ast.walk(root))


def _walrus_defs(node: Optional[ast.AST]) -> Set[str]:
    if node is None:
        return set()
    return {n.target.id for n in ast.walk(node) if isinstance(n, ast.NamedExpr) and isinstance(n.target, ast.Name)}


def _base_name(node: ast.AST) -> Optional[str]:
    while isinstance(node, (ast.Attribute, ast.Subscript, ast.Starred)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _mutated_by_calls(node: Optional[ast.AST]) -> Set[str]:
    if node is None:
        return set()
    out: Set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in MUTATING_METHODS:
            base = _base_name(n.func.value)
            if base:
                out.add(base)
    return out


def _split_target(target: ast.AST) -> Tuple[Set[str], Set[str], Set[str]]:
    """(strong defs, weak defs, names read while evaluating the target)."""
    if isinstance(target, ast.Name):
        return {target.id}, set(), set()
    if isinstance(target, (ast.Tuple, ast.List)):
        strong: Set[str] = set()
        weak: Set[str] = set()
        reads: Set[str] = set()
        for elt in target.elts:
            s, w, r = _split_target(elt)
            strong |= s
            weak |= w
            reads |= r
        return strong, weak, reads
    if isinstance(target, ast.Starred):
        return _split_target(target.value)
    base = _base_name(target)  # d[k] = v, o.a = v: update of the base object
    return set(), ({base} if base else set()), _loads(target)


class _Builder:
    def __init__(self, line_offset: int) -> None:
        self.offset = line_offset
        self.nodes: Dict[int, StmtNode] = {}
        self.succ: Dict[int, List[int]] = defaultdict(list)
        self.loops: List[Tuple[int, List[int]]] = []  # (header, break nodes)
        self.next_id = 0
        self.entry = self._new("entry", 0, 0, "<entry>")
        self.exit = self._new("exit", 0, 0, "<exit>")

    # ---- primitives
    def _new(self, kind: str, line: int, end_line: int, text: str, *, defs=(), weak=(), uses=()) -> int:
        node = StmtNode(self.next_id, kind, line, end_line, text, set(defs), set(weak), set(uses))
        self.nodes[node.id] = node
        self.next_id += 1
        return node.id

    def _stmt_node(self, stmt: ast.stmt, kind: str, header: Optional[ast.AST] = None, **kw) -> int:
        line = stmt.lineno + self.offset
        last = (getattr(header, "end_lineno", None) or stmt.lineno) if header is not None else (stmt.end_lineno or stmt.lineno)
        text = ast.unparse(stmt).splitlines()[0] if kind not in ("try",) else "try:"
        return self._new(kind, line, last + self.offset, text[:120], **kw)

    def edge(self, a: int, b: int) -> None:
        if b not in self.succ[a]:
            self.succ[a].append(b)

    def _connect(self, preds: List[int], node: int) -> None:
        for p in preds:
            self.edge(p, node)

    # ---- statements
    def seq(self, stmts: List[ast.stmt], preds: List[int]) -> List[int]:
        for s in stmts:
            preds = self.stmt(s, preds)
        return preds

    def stmt(self, s: ast.stmt, preds: List[int]) -> List[int]:
        handler = getattr(self, f"_s_{type(s).__name__}", None)
        if handler is not None:
            return handler(s, preds)
        return self._simple(s, "stmt", preds, uses=self._all_loads(s))

    @staticmethod
    def _all_loads(s: ast.AST) -> Set[str]:
        return _loads(s)

    def _simple(self, s: ast.stmt, kind: str, preds: List[int], *, defs=(), weak=(), uses=()) -> List[int]:
        mutated = _mutated_by_calls(s)
        n = self._stmt_node(s, kind, defs=set(defs) | _walrus_defs(s), weak=set(weak) | mutated,
                            uses=set(uses) | mutated)
        self._connect(preds, n)
        return [n]

    def _s_Assign(self, s: ast.Assign, preds):
        strong: Set[str] = set()
        weak: Set[str] = set()
        reads = _loads(s.value)
        for t in s.targets:
            a, b, c = _split_target(t)
            strong |= a
            weak |= b
            reads |= c
        return self._simple(s, "assign", preds, defs=strong, weak=weak, uses=reads | weak)

    def _s_AnnAssign(self, s: ast.AnnAssign, preds):
        if s.value is None:
            return self._simple(s, "assign", preds)
        strong, weak, reads = _split_target(s.target)
        return self._simple(s, "assign", preds, defs=strong, weak=weak, uses=_loads(s.value) | reads | weak)

    def _s_AugAssign(self, s: ast.AugAssign, preds):
        strong, weak, reads = _split_target(s.target)
        return self._simple(s, "assign", preds, defs=strong, weak=weak,
                            uses=_loads(s.value) | reads | strong | weak)

    def _s_Expr(self, s: ast.Expr, preds):
        kind = "yield" if isinstance(s.value, (ast.Yield, ast.YieldFrom)) else "expr"
        return self._simple(s, kind, preds, uses=_loads(s.value))

    def _s_Delete(self, s: ast.Delete, preds):
        strong: Set[str] = set()
        weak: Set[str] = set()
        reads: Set[str] = set()
        for t in s.targets:
            a, w, c = _split_target(t)
            strong |= a
            weak |= w  # ``del d[k]`` changes ``d`` without rebinding it
            reads |= c
        return self._simple(s, "delete", preds, defs=strong, weak=weak, uses=reads | weak)

    def _s_Import(self, s: ast.Import, preds):
        names = {(a.asname or a.name.split(".")[0]) for a in s.names}
        return self._simple(s, "import", preds, defs=names)

    def _s_ImportFrom(self, s: ast.ImportFrom, preds):
        return self._simple(s, "import", preds, defs={a.asname or a.name for a in s.names if a.name != "*"})

    def _s_Pass(self, s, preds):
        return self._simple(s, "pass", preds)

    def _s_Global(self, s, preds):
        return self._simple(s, "global", preds)

    _s_Nonlocal = _s_Global

    def _s_Assert(self, s: ast.Assert, preds):
        return self._simple(s, "assert", preds, uses=_loads(s.test) | _loads(s.msg))

    def _s_FunctionDef(self, s, preds):
        uses = _loads(ast.Module(body=[s], type_ignores=[])) - {s.name}
        return self._simple(s, "def", preds, defs={s.name}, uses=uses)

    _s_AsyncFunctionDef = _s_FunctionDef

    def _s_ClassDef(self, s: ast.ClassDef, preds):
        uses = _loads(ast.Module(body=[s], type_ignores=[])) - {s.name}
        return self._simple(s, "def", preds, defs={s.name}, uses=uses)

    def _s_Return(self, s: ast.Return, preds):
        n = self._stmt_node(s, "return", uses=_loads(s.value), weak=_mutated_by_calls(s))
        self._connect(preds, n)
        self.edge(n, self.exit)
        return []

    def _s_Raise(self, s: ast.Raise, preds):
        n = self._stmt_node(s, "raise", uses=_loads(s.exc) | _loads(s.cause))
        self._connect(preds, n)
        self.edge(n, self.exit)
        return []

    def _s_Break(self, s, preds):
        n = self._stmt_node(s, "break")
        self._connect(preds, n)
        if self.loops:
            self.loops[-1][1].append(n)
        return []

    def _s_Continue(self, s, preds):
        n = self._stmt_node(s, "continue")
        self._connect(preds, n)
        if self.loops:
            self.edge(n, self.loops[-1][0])
        return []

    @staticmethod
    def _truth(test: ast.expr) -> Optional[bool]:
        return bool(test.value) if isinstance(test, ast.Constant) else None

    def _s_If(self, s: ast.If, preds):
        h = self._stmt_node(s, "if", header=s.test, uses=_loads(s.test), defs=_walrus_defs(s.test))
        self._connect(preds, h)
        truth = self._truth(s.test)
        body_exits = self.seq(s.body, [] if truth is False else [h])
        if s.orelse:
            else_exits = self.seq(s.orelse, [] if truth is True else [h])
        else:
            else_exits = [] if truth is True else [h]
        return body_exits + else_exits

    def _s_While(self, s: ast.While, preds):
        h = self._stmt_node(s, "while", header=s.test, uses=_loads(s.test), defs=_walrus_defs(s.test))
        self._connect(preds, h)
        truth = self._truth(s.test)
        breaks: List[int] = []
        self.loops.append((h, breaks))
        body_exits = self.seq(s.body, [] if truth is False else [h])
        self.loops.pop()
        self._connect(body_exits, h)
        natural = [] if truth is True else [h]
        else_exits = self.seq(s.orelse, natural) if s.orelse else natural
        return else_exits + breaks

    def _s_For(self, s: ast.For, preds):
        strong, weak, reads = _split_target(s.target)
        h = self._stmt_node(s, "for", header=s.iter, defs=strong, weak=weak,
                            uses=_loads(s.iter) | reads | weak)
        self._connect(preds, h)
        breaks: List[int] = []
        self.loops.append((h, breaks))
        body_exits = self.seq(s.body, [h])
        self.loops.pop()
        self._connect(body_exits, h)
        else_exits = self.seq(s.orelse, [h]) if s.orelse else [h]
        return else_exits + breaks

    _s_AsyncFor = _s_For

    def _s_With(self, s: ast.With, preds):
        defs: Set[str] = set()
        weak: Set[str] = set()
        uses: Set[str] = set()
        for item in s.items:
            uses |= _loads(item.context_expr)
            if item.optional_vars is not None:
                a, b, c = _split_target(item.optional_vars)
                defs |= a
                weak |= b
                uses |= c
        last = max(getattr(i.context_expr, "end_lineno", s.lineno) or s.lineno for i in s.items)
        h = self._new("with", s.lineno + self.offset, last + self.offset, ast.unparse(s).splitlines()[0][:120],
                      defs=defs, weak=weak, uses=uses | weak)
        self._connect(preds, h)
        return self.seq(s.body, [h])

    _s_AsyncWith = _s_With

    def _s_Try(self, s: ast.Try, preds):
        t = self._new("try", s.lineno + self.offset, s.lineno + self.offset, "try:")  # header line only
        self._connect(preds, t)
        first = self.next_id
        body_exits = self.seq(s.body, [t])
        body_nodes = list(range(first, self.next_id))
        exits: List[int] = self.seq(s.orelse, body_exits) if s.orelse else body_exits
        for handler in s.handlers:
            hn = self._new("except", handler.lineno + self.offset,
                           (handler.type.end_lineno if handler.type is not None else handler.lineno) + self.offset,
                           f"except {ast.unparse(handler.type) if handler.type is not None else ''}:".replace(" :", ":"),
                           defs={handler.name} if handler.name else set(), uses=_loads(handler.type))
            self.edge(t, hn)
            for b in body_nodes:
                self.edge(b, hn)
            exits = exits + self.seq(handler.body, [hn])
        if s.finalbody:
            exits = self.seq(s.finalbody, exits)
        return exits

    _s_TryStar = _s_Try

    def _s_Match(self, s: ast.Match, preds):
        h = self._stmt_node(s, "match", header=s.subject, uses=_loads(s.subject))
        self._connect(preds, h)
        exits: List[int] = []
        exhaustive = False
        for case in s.cases:
            captured = {n.name for n in ast.walk(case.pattern) if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name}
            captured |= {n.rest for n in ast.walk(case.pattern) if isinstance(n, ast.MatchMapping) and n.rest}
            cn = self._new("case", case.pattern.lineno + self.offset, case.pattern.end_lineno + self.offset,
                           f"case {ast.unparse(case.pattern)}:", defs=captured, uses=_loads(case.guard))
            self.edge(h, cn)
            exits += self.seq(case.body, [cn])
            if isinstance(case.pattern, ast.MatchAs) and case.pattern.name is None and case.pattern.pattern is None and case.guard is None:
                exhaustive = True
        return exits if exhaustive else exits + [h]


# ------------------------------------------------------------- graph analyses


def _reachable_from(start: int, succ: Dict[int, List[int]]) -> Set[int]:
    seen: Set[int] = set()
    stack = [start]
    while stack:
        n = stack.pop()
        if n in seen:
            continue
        seen.add(n)
        stack.extend(succ.get(n, []))
    return seen


def _reaching_definitions(nodes: Dict[int, StmtNode], succ: Dict[int, List[int]], reachable: Set[int]
                          ) -> Tuple[List[DataEdge], Dict[int, Set[str]]]:
    in_state: Dict[int, Dict[str, Set[int]]] = {n: {} for n in reachable}
    out_state: Dict[int, Dict[str, Set[int]]] = {n: {} for n in reachable}
    preds: Dict[int, List[int]] = defaultdict(list)
    for a in reachable:
        for b in succ.get(a, []):
            if b in reachable:
                preds[b].append(a)

    def transfer(n: int) -> Dict[str, Set[int]]:
        state = {v: set(d) for v, d in in_state[n].items()}
        node = nodes[n]
        for v in node.weak_defs:
            state.setdefault(v, set()).add(n)
        for v in node.defs:
            state[v] = {n}
        return state

    work = sorted(reachable)
    while work:
        n = work.pop(0)
        merged: Dict[str, Set[int]] = {}
        for p in preds.get(n, []):
            for v, defs in out_state[p].items():
                merged.setdefault(v, set()).update(defs)
        in_state[n] = merged
        new_out = transfer(n)
        if new_out != out_state[n]:
            out_state[n] = new_out
            work.extend(s for s in succ.get(n, []) if s in reachable and s not in work)

    edges: List[DataEdge] = []
    free: Dict[int, Set[str]] = {}
    for n in sorted(reachable):
        for v in sorted(nodes[n].uses):
            sources = in_state[n].get(v, set())
            # a node that only weakly defines v does not "reach itself"
            for d in sorted(sources):
                edges.append(DataEdge(d, n, v))
            if not sources:
                free.setdefault(n, set()).add(v)
    return edges, free


def _postdominators(succ: Dict[int, List[int]], reachable: Set[int], exit_id: int) -> Dict[int, Set[int]]:
    pdom: Dict[int, Set[int]] = {n: set(reachable) for n in reachable}
    pdom[exit_id] = {exit_id}
    changed = True
    while changed:
        changed = False
        for n in sorted(reachable, reverse=True):
            if n == exit_id:
                continue
            successors = [s for s in succ.get(n, []) if s in reachable]
            new = {n} | (set.intersection(*(pdom[s] for s in successors)) if successors else set())
            if new != pdom[n]:
                pdom[n] = new
                changed = True
    return pdom


def _control_dependence(nodes: Dict[int, StmtNode], succ: Dict[int, List[int]], reachable: Set[int]
                        ) -> List[Tuple[int, int]]:
    aug: Dict[int, List[int]] = {n: [s for s in succ.get(n, []) if s in reachable] for n in reachable}
    aug[ENTRY].append(EXIT)  # makes top-level statements control-dependent on entry
    # Nodes that cannot reach the exit (infinite loops) get a virtual edge, loop headers first.
    to_exit = {n for n in reachable if EXIT in _reachable_from(n, aug)}
    for n in sorted(reachable - to_exit):
        if nodes[n].kind in ("while", "for"):
            aug[n].append(EXIT)
    to_exit = {n for n in reachable if EXIT in _reachable_from(n, aug)}
    for n in sorted(reachable - to_exit):
        aug[n].append(EXIT)
    pdom = _postdominators(aug, reachable, EXIT)

    def ipdom(n: int) -> Optional[int]:
        strict = pdom[n] - {n}
        return max(strict, key=lambda p: len(pdom[p])) if strict else None

    edges: Set[Tuple[int, int]] = set()
    for a in sorted(reachable):
        if len(aug[a]) < 2 and a != ENTRY:
            continue  # only branch points create control dependence
        stop = ipdom(a)
        for b in aug[a]:
            if b in pdom[a] - {a}:
                continue
            runner: Optional[int] = b
            while runner is not None and runner != stop:
                edges.add((a, runner))
                runner = ipdom(runner)
    return sorted(edges)


# ------------------------------------------------------------------ public API


def build_pdg(func: ast.FunctionDef | ast.AsyncFunctionDef, qualname: str = "", line_offset: int = 0,
              extra_weak_defs: Optional[Dict[int, Set[str]]] = None) -> ProgramDependenceGraph:
    """Build the program dependence graph of ``func``.

    ``line_offset`` is added to every line number (pass ``fn.start_line - 1`` when ``func`` was
    parsed from ``FunctionInfo.source`` so lines point into the real file).

    ``extra_weak_defs`` maps a (offset-applied) line to names that the statement covering that
    line may mutate without saying so, e.g. an argument a called function modifies.
    """
    b = _Builder(line_offset)
    a = func.args
    params = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs] + [x.arg for x in (a.vararg, a.kwarg) if x]
    entry = b.nodes[ENTRY]
    entry.defs = set(params)
    entry.line = entry.end_line = func.lineno + line_offset
    entry.text = f"def {func.name}(...)"
    # Defaults and decorators are evaluated at definition time, outside this function's flow.
    exits = b.seq(func.body, [ENTRY])
    for n in exits:
        b.edge(n, EXIT)

    for line, names in (extra_weak_defs or {}).items():
        hits = [n for n in b.nodes.values() if n.id > EXIT and n.line <= line <= n.end_line]
        if hits:
            node = min(hits, key=lambda n: (n.end_line - n.line, -n.line))
            node.weak_defs |= set(names)
            node.uses |= set(names)

    reachable = _reachable_from(ENTRY, b.succ)
    for n, node in b.nodes.items():
        node.reachable = n in reachable
    data, free = _reaching_definitions(b.nodes, b.succ, reachable)
    control = _control_dependence(b.nodes, b.succ, reachable)
    return ProgramDependenceGraph(qualname or func.name, b.nodes, dict(b.succ), data, control, free)
