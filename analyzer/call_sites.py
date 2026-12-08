"""Individual call sites, with arguments mapped onto the callee's parameters.

The function-level graph in ``dependency_graph.py`` says *that* ``a`` calls ``b``.
It cannot say which of several calls in ``a`` passes what, or where the result goes.
A :class:`CallSite` records one call expression and, for each resolved callee, how its
arguments bind to that callee's parameters and what the caller does with the result.

Edge semantics (documented because direction matters):

* ``caller`` -> ``callee``: the call expression at ``file_path:line`` in ``caller``.
* ``args``: each actual argument expression and the *formal parameter it binds to*
  in the callee (``param`` is ``None`` when it cannot be bound statically).
* ``assigned_to`` / ``context``: where the return value goes in the caller.

Resolution status:

* ``resolved``   exactly one project function matches.
* ``possible``   several project functions match (``obj.method()`` with an unknown receiver);
                 one record per candidate, all marked ``possible``.
* ``unresolved`` no project function matches (library call, dynamic call, builtin).

Binding is by name and signature only.  ``*args`` / ``**kwargs`` at the call site are
recorded as unbound (``kind`` ``star`` / ``double_star``) rather than guessed.
"""
from __future__ import annotations

import ast
import textwrap
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .models import FunctionInfo

RESOLVED, POSSIBLE, UNRESOLVED = "resolved", "possible", "unresolved"


@dataclass
class ArgBinding:
    expr: str  # the actual argument as written (unparsed)
    param: Optional[str]  # the callee's formal parameter it binds to; None if it cannot be bound
    kind: str  # "positional" | "keyword" | "star" | "double_star"


@dataclass
class CallSite:
    site_id: str  # "<caller key>@<line>:<col>" - stable and unique per call expression
    caller: str  # graph key of the calling function
    callee: Optional[str]  # graph key of the callee; None when unresolved
    call_name: str  # callee as written, e.g. "self.tax" or "helper"
    file_path: str
    line: int  # line in the file
    col: int
    status: str  # resolved | possible | unresolved
    args: List[ArgBinding] = field(default_factory=list)
    unbound: List[str] = field(default_factory=list)  # actual arguments with no formal parameter
    assigned_to: List[str] = field(default_factory=list)  # names the result is stored in
    context: str = "nested"  # assign | return | statement | nested

    def to_dict(self) -> Dict[str, Any]:
        return {
            "site_id": self.site_id, "caller": self.caller, "callee": self.callee,
            "call_name": self.call_name, "file_path": self.file_path, "line": self.line,
            "status": self.status,
            "args": [{"expr": a.expr, "param": a.param, "kind": a.kind} for a in self.args],
            "unbound": self.unbound, "assigned_to": self.assigned_to, "context": self.context,
        }


@dataclass(frozen=True)
class Signature:
    positional: Tuple[str, ...]  # positional-only and ordinary parameters, in order
    keyword_only: Tuple[str, ...]
    vararg: Optional[str]
    kwarg: Optional[str]


def parse_def(source: str) -> Tuple[Optional[ast.AST], int]:
    """Parse the ``def`` in ``source`` (a method is indented; its strings may not be).

    Returns ``(function node, shift)``; subtract ``shift`` from the node's line numbers to get
    lines relative to ``source``.  ``(None, 0)`` when it cannot be parsed.
    """
    candidates = ((textwrap.dedent(source), 0), ("if 1:\n" + source, 1))  # 2nd: flush-left docstrings/strings
    for text, shift in candidates:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        body = tree.body[0].body if shift and tree.body and isinstance(tree.body[0], ast.If) else tree.body
        node = next((n for n in body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))), None)
        if node is not None:
            return node, shift
    return None, 0


def read_signature(fn: FunctionInfo) -> Optional[Signature]:
    """Parameters of ``fn`` taken from its source (``FunctionInfo.args`` loses the kinds)."""
    node, _ = parse_def(fn.source)
    if node is None:
        return None
    a = node.args
    return Signature(
        tuple(x.arg for x in a.posonlyargs + a.args), tuple(x.arg for x in a.kwonlyargs),
        a.vararg.arg if a.vararg else None, a.kwarg.arg if a.kwarg else None,
    )


def bind_arguments(call: ast.Call, sig: Signature, drop_first: bool) -> Tuple[List[ArgBinding], List[str]]:
    """Map the actual arguments of ``call`` onto ``sig``.  Returns (bindings, unbound expressions)."""
    params = list(sig.positional)
    if drop_first and params:
        params = params[1:]  # ``self`` / ``cls`` is supplied by the receiver, not by an argument
    bindings: List[ArgBinding] = []
    unbound: List[str] = []
    position = 0
    after_star = False  # ``f(*xs, y)``: how many values ``*xs`` supplies is unknown, so ``y`` cannot be placed
    for arg in call.args:
        text = ast.unparse(arg)
        if isinstance(arg, ast.Starred):
            bindings.append(ArgBinding(text, None, "star"))
            unbound.append(text)
            after_star = True
            continue
        if after_star:
            bindings.append(ArgBinding(text, None, "positional"))
            unbound.append(text)
            position += 1
            continue
        if position < len(params):
            bindings.append(ArgBinding(text, params[position], "positional"))
        elif sig.vararg:
            bindings.append(ArgBinding(text, f"*{sig.vararg}", "positional"))
        else:
            bindings.append(ArgBinding(text, None, "positional"))
            unbound.append(text)
        position += 1
    names = set(params) | set(sig.keyword_only)
    for kw in call.keywords:
        text = ast.unparse(kw.value)
        if kw.arg is None:
            bindings.append(ArgBinding(f"**{text}", None, "double_star"))
            unbound.append(f"**{text}")
        elif kw.arg in names:
            bindings.append(ArgBinding(text, kw.arg, "keyword"))
        elif sig.kwarg:
            bindings.append(ArgBinding(text, f"**{sig.kwarg}", "keyword"))
        else:
            bindings.append(ArgBinding(text, None, "keyword"))
            unbound.append(f"{kw.arg}={text}")
    return bindings, unbound


def _call_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _assigned_names(targets: List[ast.expr]) -> List[str]:
    names: List[str] = []
    for t in targets:
        for n in ast.walk(t):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                names.append(n.id)
    return names


def _calls_in_function(fn_node: ast.AST) -> List[Tuple[ast.Call, str, List[str]]]:
    """Every call in the function's own scope (nested defs and classes are their own symbols)
    with the context of its result.  Lambdas count as part of the enclosing function."""
    found: List[Tuple[ast.Call, str, List[str]]] = []

    def visit(node: ast.AST, context: str, names: List[str]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node is not fn_node:
            return
        if isinstance(node, ast.Call):
            found.append((node, context, names))
            for child in ast.iter_child_nodes(node):
                visit(child, "nested", [])
            return
        for child in ast.iter_child_nodes(node):
            if isinstance(node, ast.Assign) and child is node.value:
                visit(child, "assign", _assigned_names(node.targets))
            elif isinstance(node, ast.AnnAssign) and child is node.value:
                visit(child, "assign", _assigned_names([node.target]))
            elif isinstance(node, ast.Return) and child is node.value:
                visit(child, "return", [])
            elif isinstance(node, ast.Expr) and child is node.value:
                visit(child, "statement", [])
            else:
                visit(child, "nested", [])

    for stmt in getattr(fn_node, "body", []):
        visit(stmt, "nested", [])
    return found


def collect_call_sites(
    key: str,
    fn: FunctionInfo,
    resolutions: Dict[str, List[str]],
    symbols: Dict[str, FunctionInfo],
    name_index: Dict[str, List[str]],
) -> List[CallSite]:
    """Build the call-site records of one function.

    ``resolutions`` maps a call name as written to the callee keys the graph resolved it to.
    """
    fn_node, shift = parse_def(fn.source)
    if fn_node is None:
        return []

    sites: List[CallSite] = []
    for call, context, names in _calls_in_function(fn_node):
        name = _call_name(call.func)
        if not name:
            continue  # ``f()()`` / ``x[0]()``: nothing static to say
        line = fn.start_line + call.lineno - 1 - shift
        site_id = f"{key}@{line}:{call.col_offset}"
        targets = [t for t in resolutions.get(name, []) if t in symbols]
        if not targets:
            sites.append(CallSite(site_id, key, None, name, fn.file_path, line, call.col_offset, UNRESOLVED,
                                  [ArgBinding(ast.unparse(a), None, "star" if isinstance(a, ast.Starred)
                                              else "positional") for a in call.args]
                                  + [ArgBinding(ast.unparse(k.value) if k.arg else f"**{ast.unparse(k.value)}",
                                                None, "keyword" if k.arg else "double_star")
                                     for k in call.keywords],
                                  [], names, context))
            continue
        status = RESOLVED if len(targets) == 1 else POSSIBLE
        for target in targets:
            callee = symbols[target]
            sig = read_signature(callee)
            # ``obj.method(x)`` supplies ``self``; ``Class.method(obj, x)`` does not.
            takes_receiver = (
                isinstance(call.func, ast.Attribute) and name not in name_index
                and sig is not None and bool(sig.positional) and sig.positional[0] in ("self", "cls")
            )
            if sig is None:
                bindings, unbound = [], [ast.unparse(a) for a in call.args]
            else:
                bindings, unbound = bind_arguments(call, sig, takes_receiver)
            sites.append(CallSite(site_id, key, target, name, fn.file_path, line, call.col_offset, status,
                                  bindings, unbound, names, context))
    return sites
