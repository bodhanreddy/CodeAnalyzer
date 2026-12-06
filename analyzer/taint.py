"""Taint analysis: does untrusted input reach a dangerous call?

What is tracked
---------------
* **Real sources** - ``input()``, ``request.*``, ``sys.argv``, environment variables.
  A flow that starts here and reaches a sink is reported as a traced flow.
* **Parameters** - an ordinary function parameter is *not* untrusted by itself.  It
  only becomes interesting if some caller passes untrusted data into it.  So:

  - a parameter reaching a sink is recorded in a per-function *summary*;
  - when a caller passes a real source (directly or through further calls) into
    that parameter, the flow is reported with the full call chain;
  - when every caller passes safe values, nothing is reported;
  - when the function has no callers in the analyzed code (entry point / public
    API) the flow is reported only as a *possible* flow, low severity, and only for
    code-execution, command and SQL sinks.

* **Sanitizers** such as ``int()``, ``shlex.quote()`` and ``os.path.basename()``
  clear the taint for the sink kinds they actually protect.
* **Return values** of project functions carry taint from their arguments only when
  the function really returns data derived from them.

It is statement-ordered, path-insensitive within a function, and
summary-based across functions (bounded fixpoint).  It does not model heap
aliasing, containers beyond a variable, dynamic dispatch or framework sanitizers.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field, replace
from typing import Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

from .names import import_aliases, name_variants

# ------------------------------------------------------------------- knowledge

TAINT_SOURCES = {
    "input", "os.environ.get", "os.getenv",
    "request.args.get", "request.form.get", "request.get_json", "request.values.get",
    "request.cookies.get", "request.headers.get", "request.GET.get", "request.POST.get",
}
SOURCE_ATTRIBUTES = {
    "sys.argv", "request.args", "request.form", "request.json", "request.values",
    "request.cookies", "request.headers", "request.GET", "request.POST",
}
SOURCE_SUBSCRIPTS = {"sys.argv", "os.environ", "request.args", "request.form"}

TAINT_SINKS = {
    "eval": ("TAINT-003", "Code Injection (eval)"),
    "exec": ("TAINT-003", "Code Injection (exec)"),
    "os.system": ("TAINT-002", "OS Command Injection (os.system)"),
    "subprocess.run": ("TAINT-002", "OS Command Injection (subprocess)"),
    "subprocess.Popen": ("TAINT-002", "OS Command Injection (subprocess)"),
    "subprocess.call": ("TAINT-002", "OS Command Injection (subprocess)"),
    "subprocess.check_call": ("TAINT-002", "OS Command Injection (subprocess)"),
    "subprocess.check_output": ("TAINT-002", "OS Command Injection (subprocess)"),
    "os.popen": ("TAINT-002", "OS Command Injection (os.popen)"),
    "open": ("TAINT-004", "Path Traversal (open)"),
    "io.open": ("TAINT-004", "Path Traversal (io.open)"),
    "pathlib.Path.open": ("TAINT-004", "Path Traversal (Path.open)"),
}
SQL_SINK = ("TAINT-001", "SQL Injection (.execute)")

_ALL_RULES = frozenset({"TAINT-001", "TAINT-002", "TAINT-003", "TAINT-004"})
SANITIZERS: Dict[str, FrozenSet[str]] = {
    "int": _ALL_RULES, "float": _ALL_RULES, "bool": _ALL_RULES, "len": _ALL_RULES,
    "shlex.quote": frozenset({"TAINT-002"}),
    "os.path.basename": frozenset({"TAINT-004"}),
    "secure_filename": frozenset({"TAINT-004"}),
    "werkzeug.utils.secure_filename": frozenset({"TAINT-004"}),
    "ast.literal_eval": frozenset({"TAINT-003"}),
}

# A parameter of a function nobody calls is only a *possible* source; report that
# for these sink kinds only (file helpers taking a path are far too common).
POTENTIAL_RULES = frozenset({"TAINT-001", "TAINT-002", "TAINT-003"})
MIN_ROUNDS = 8  # a call chain needs one round per link; the real limit is the function count
MAX_TRACE = 12

# ------------------------------------------------------------------ data model


@dataclass(frozen=True)
class Flow:
    kind: str  # "source" | "param"
    origin: str  # source name, or the parameter name
    trace: Tuple[str, ...]
    safe_for: FrozenSet[str] = frozenset()  # sink rules this flow has been sanitized for

    def step(self, text: str) -> "Flow":
        return replace(self, trace=(self.trace + (text,))[-MAX_TRACE:])

    def sanitized(self, rules: FrozenSet[str]) -> "Flow":
        return replace(self, safe_for=self.safe_for | rules)


Taint = Dict[Tuple[str, str], Flow]  # (kind, origin) -> flow
State = Dict[str, Taint]


def _join(a: Taint, b: Taint) -> Taint:
    if not b:
        return a
    out = dict(a)
    for key, flow in b.items():
        mine = out.get(key)
        out[key] = flow if mine is None else replace(mine, safe_for=mine.safe_for & flow.safe_for)
    return out


def _join_states(*states: State) -> State:
    merged: State = {}
    for state in states:
        for name, taint in state.items():
            merged[name] = _join(merged.get(name, {}), taint)
    return merged


@dataclass(frozen=True)
class SinkRef:
    rule_id: str
    sink_type: str
    file_path: str
    line: int
    function: str
    trace: Tuple[str, ...]  # from the parameter to the sink


@dataclass
class Summary:
    sink_params: Dict[str, List[SinkRef]] = field(default_factory=dict)
    ret_params: Dict[str, Tuple[Tuple[str, ...], FrozenSet[str]]] = field(default_factory=dict)
    ret_sources: Dict[Tuple[str, str], Flow] = field(default_factory=dict)

    def signature(self) -> tuple:
        return (
            tuple(sorted((p, tuple(sorted(refs, key=lambda r: (r.file_path, r.line, r.rule_id))))
                         for p, refs in self.sink_params.items())),
            tuple(sorted((p, v) for p, v in self.ret_params.items())),
            tuple(sorted((k, f.trace, f.safe_for) for k, f in self.ret_sources.items())),
        )


@dataclass
class TaintFinding:
    rule_id: str
    sink_type: str
    file_path: str
    line: int
    function: str  # qualified name; "" for module-level code
    tainted_var: str
    source_origin: str
    trace: List[str]
    origin_kind: str = "source"  # "source" | "caller" | "parameter"
    confidence: str = "high"  # "high" | "low"


# ----------------------------------------------------------------- AST helpers


def _call_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _target_names(target: ast.AST) -> Set[str]:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        return {n for elt in target.elts for n in _target_names(elt)}
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    return set()


def _container_base(target: ast.AST) -> Optional[str]:
    """``d[k] = v`` / ``o.a = v`` weakly update the base variable."""
    while isinstance(target, (ast.Attribute, ast.Subscript)):
        target = target.value
    return target.id if isinstance(target, ast.Name) and target is not None else None


def _has_shell_true(call: ast.Call) -> bool:
    return any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
               for k in call.keywords)


def _functions(tree: ast.Module) -> Iterable[Tuple[str, ast.AST]]:
    """Yield (qualname, node) with the same naming scheme as ast_parser."""
    def walk(body: List[ast.stmt], prefix: str):
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                q = f"{prefix}{node.name}"
                yield q, node
                yield from walk(node.body, f"{q}.")
            elif isinstance(node, ast.ClassDef):
                yield from walk(node.body, f"{prefix}{node.name}.")
            else:  # functions defined inside if/try/with/loops at any level
                for field_name in ("body", "orelse", "finalbody", "handlers"):
                    inner = getattr(node, field_name, None)
                    if isinstance(inner, list):
                        stmts = [s.body if isinstance(s, ast.ExceptHandler) else [s] for s in inner]
                        flat = [x for part in stmts for x in (part if isinstance(part, list) else [part])]
                        yield from walk([x for x in flat if isinstance(x, ast.stmt)], prefix)
    yield from walk(tree.body, "")


def _param_names(node: ast.AST) -> List[str]:
    a = node.args  # type: ignore[attr-defined]
    return [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs]


# ------------------------------------------------------------------- project


@dataclass
class _Func:
    key: str
    file_path: str
    qualname: str
    node: ast.AST
    params: List[str]
    vararg: Optional[str]
    kwarg: Optional[str]


class _Project:
    def __init__(self, trees: Dict[str, ast.Module], module_names: Optional[Dict[str, str]] = None) -> None:
        self.trees = trees
        self.funcs: Dict[str, _Func] = {}
        self.by_name: Dict[str, List[str]] = {}
        names = module_names or {}
        module_to_file: Dict[str, str] = {}
        for fpath in trees:
            mod = names.get(fpath) or fpath.replace("\\", "/").rsplit("/", 1)[-1].removesuffix(".py")
            module_to_file[mod] = fpath
            module_to_file.setdefault(mod.split(".")[-1], fpath)
        self.imports: Dict[str, Set[str]] = {f: set() for f in trees}
        self.aliases: Dict[str, Dict[str, str]] = {f: import_aliases(t) for f, t in trees.items()}
        for fpath, tree in trees.items():
            for stmt in tree.body:
                mods = [a.name for a in stmt.names] if isinstance(stmt, ast.Import) else (
                    [stmt.module or ""] if isinstance(stmt, ast.ImportFrom) else [])
                for m in mods:
                    target = module_to_file.get(m) or module_to_file.get(m.split(".")[-1])
                    if target and target != fpath:
                        self.imports[fpath].add(target)
            for qual, node in _functions(tree):
                key = f"{fpath}::{qual}"
                self.funcs[key] = _Func(
                    key, fpath, qual, node, _param_names(node),
                    node.args.vararg.arg if node.args.vararg else None,  # type: ignore[attr-defined]
                    node.args.kwarg.arg if node.args.kwarg else None,  # type: ignore[attr-defined]
                )
                self.by_name.setdefault(qual, []).append(key)
                self.by_name.setdefault(qual.rsplit(".", 1)[-1], []).append(key)

    def resolve(self, call: ast.Call, file_path: str, caller_qual: str) -> Optional[_Func]:
        name = _call_name(call.func)
        if not name:
            return None
        short = name.rsplit(".", 1)[-1]
        if name.startswith("self.") and "." in caller_qual:
            same_class = f"{file_path}::{caller_qual.rsplit('.', 1)[0]}.{short}"
            if same_class in self.funcs:
                return self.funcs[same_class]
        candidates = list(dict.fromkeys(self.by_name.get(name) or self.by_name.get(short) or []))
        local = [c for c in candidates if c.startswith(f"{file_path}::")]
        if len(local) == 1:
            return self.funcs[local[0]]
        pool = local or [c for c in candidates if c.split("::", 1)[0] in self.imports.get(file_path, set())]
        if len(pool) == 1:
            return self.funcs[pool[0]]
        if not pool and len(candidates) == 1:
            return self.funcs[candidates[0]]
        return None


# ------------------------------------------------------------ function analysis


class _Analyzer:
    def __init__(self, project: _Project, summaries: Dict[str, Summary], file_path: str, qualname: str) -> None:
        self.project = project
        self.summaries = summaries
        self.file_path = file_path
        self.qualname = qualname
        self.summary = Summary()
        self.findings: List[TaintFinding] = []
        self.callees: Set[str] = set()
        self._ret: Taint = {}
        self._seen: Set[Tuple[str, int, str]] = set()
        self.aliases = project.aliases.get(file_path, {})

    def _known(self, table, name: str):
        """Look ``name`` up in a table of known names, as written and as imported."""
        return next((n for n in name_variants(name, self.aliases) if n in table), None)

    # ---- expressions
    def expr(self, node: Optional[ast.AST], state: State) -> Taint:
        if node is None:
            return {}
        if isinstance(node, ast.Name):
            if node.id not in state and self._known(SOURCE_ATTRIBUTES, node.id):  # ``from sys import argv``
                return self._source(ast.Attribute(value=node, attr="", ctx=ast.Load()), node.id) or {}
            return dict(state.get(node.id, {}))
        if isinstance(node, ast.Constant):
            return {}
        if isinstance(node, ast.Call):
            return self.call(node, state)
        source = self._source(node)
        if source:
            return source
        out: Taint = {}
        for child in ast.iter_child_nodes(node):
            out = _join(out, self.expr(child, state))
        return out

    def _source(self, node: ast.AST, forced_name: Optional[str] = None) -> Optional[Taint]:
        name = None
        if forced_name is not None:
            name, ok = forced_name, True
        elif isinstance(node, ast.Attribute):
            name = _call_name(node)
            ok = bool(name) and self._known(SOURCE_ATTRIBUTES, name) is not None
        elif isinstance(node, ast.Subscript):
            name = _call_name(node.value)
            ok = bool(name) and self._known(SOURCE_SUBSCRIPTS, name) is not None
        else:
            return None
        if not ok:
            return None
        label = f"{name}[]" if isinstance(node, ast.Subscript) else name
        flow = Flow("source", f"{label}@{getattr(node, 'lineno', 0)}",
                    (f"source:{label}@line {getattr(node, 'lineno', '?')}",))
        return {(flow.kind, flow.origin): flow}

    def call(self, node: ast.Call, state: State) -> Taint:
        name = _call_name(node.func) or ""
        arg_exprs = list(node.args) + [k.value for k in node.keywords]
        receiver = self.expr(node.func.value, state) if isinstance(node.func, ast.Attribute) else {}
        arg_taints = [self.expr(a, state) for a in arg_exprs]
        everything: Taint = receiver
        for t in arg_taints:
            everything = _join(everything, t)

        self._check_sink(node, name, arg_taints)

        if self._known(TAINT_SOURCES, name):
            flow = Flow("source", f"{name}@{node.lineno}", (f"source:{name}@line {node.lineno}",))
            return {(flow.kind, flow.origin): flow}
        sanitizer = self._known(SANITIZERS, name)
        if sanitizer:
            rules = SANITIZERS[sanitizer]
            return {k: f.sanitized(rules) for k, f in everything.items()}

        callee = self.project.resolve(node, self.file_path, self.qualname)
        if callee is not None and callee.key in self.summaries and callee.key != self._own_key():
            return self._compose_call(node, callee, arg_taints)
        return everything

    def _own_key(self) -> str:
        return f"{self.file_path}::{self.qualname}"

    @staticmethod
    def _bind(callee: _Func, node: ast.Call, arg_taints: List[Taint]) -> Dict[str, Taint]:
        """Map each parameter of ``callee`` to the taint of the argument passed for it."""
        params = list(callee.params)
        if params and params[0] in ("self", "cls") and isinstance(node.func, ast.Attribute):
            params = params[1:]
        bound: Dict[str, Taint] = {}
        for i, arg in enumerate(node.args):
            if isinstance(arg, ast.Starred):
                continue
            target = params[i] if i < len(params) else callee.vararg
            if target:
                bound[target] = _join(bound.get(target, {}), arg_taints[i])
        for j, kw in enumerate(node.keywords):
            target = kw.arg if kw.arg in callee.params else callee.kwarg
            if target:
                bound[target] = _join(bound.get(target, {}), arg_taints[len(node.args) + j])
        return bound

    def _compose_call(self, node: ast.Call, callee: _Func, arg_taints: List[Taint]) -> Taint:
        self.callees.add(callee.key)
        summary = self.summaries[callee.key]
        bound = self._bind(callee, node, arg_taints)
        call_step = f"call:{callee.qualname}@line {node.lineno}"
        for param, refs in summary.sink_params.items():
            for flow in bound.get(param, {}).values():
                for ref in refs:
                    if ref.rule_id in flow.safe_for:
                        continue
                    trace = flow.trace + (call_step,) + ref.trace
                    self._report(flow, ref.rule_id, ref.sink_type, ref.file_path, ref.line, ref.function,
                                 trace, via_call=True)
        result: Taint = {}
        for param, (ret_trace, safe) in summary.ret_params.items():
            for flow in bound.get(param, {}).values():
                new = flow.step(call_step).sanitized(safe)
                result = _join(result, {(new.kind, new.origin): new})
        for key, flow in summary.ret_sources.items():
            result = _join(result, {key: flow.step(call_step)})
        return result

    # ---- sinks
    def _check_sink(self, node: ast.Call, name: str, arg_taints: List[Taint]) -> None:
        known = self._known(TAINT_SINKS, name)
        sink = TAINT_SINKS[known] if known else None
        name = known or name_variants(name, self.aliases)[-1]  # the imported name, for the shell and SQL checks
        if name.endswith((".execute", ".executemany")) and node.args:
            sink = SQL_SINK
            candidates = [arg_taints[0]]  # parameterized queries keep data out of the SQL text
        elif sink:
            if name.startswith("subprocess.") and not _has_shell_true(node):
                return
            candidates = arg_taints
        else:
            return
        rule_id, sink_type = sink
        for taint in candidates:
            live = [f for f in taint.values() if rule_id not in f.safe_for]
            if not live:
                continue
            flow = live[0]
            trace = flow.trace + (f"sink:{name}@line {node.lineno}",)
            self._report(flow, rule_id, sink_type, self.file_path, node.lineno, self.qualname, trace, via_call=False)
            break

    def _report(self, flow: Flow, rule_id: str, sink_type: str, file_path: str, line: int,
                function: str, trace: Tuple[str, ...], via_call: bool) -> None:
        if flow.kind == "param":
            ref = SinkRef(rule_id, sink_type, file_path, line, function, trace)
            refs = self.summary.sink_params.setdefault(flow.origin, [])
            if ref not in refs and len(refs) < 20:
                refs.append(ref)
            return
        key = (rule_id, line, function + file_path)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(TaintFinding(
            rule_id=rule_id, sink_type=sink_type, file_path=file_path, line=line, function=function,
            tainted_var=flow.origin.split("@")[0], source_origin=flow.trace[0], trace=list(trace),
            origin_kind="caller" if via_call else "source",
        ))

    # ---- statements
    def block(self, stmts: Iterable[ast.stmt], state: State) -> State:
        current = dict(state)
        for stmt in stmts:
            current = self.stmt(stmt, current)
        return current

    def stmt(self, stmt: ast.stmt, state: State) -> State:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return state
        handler = getattr(self, f"_s_{type(stmt).__name__}", None)
        if handler is not None:
            return handler(stmt, state)
        for child in ast.iter_child_nodes(stmt):  # Expr, Assert, Raise, Delete, ...
            if isinstance(child, ast.expr):
                self.expr(child, state)
        return state

    def _assign_to(self, target: ast.AST, taint: Taint, state: State, lineno: int, verb: str = "assign") -> None:
        for name in _target_names(target):
            state.pop(name, None)
            if taint:
                state[name] = {k: f.step(f"{verb}:{name}@line {lineno}") for k, f in taint.items()}
        base = _container_base(target) if not _target_names(target) else None
        if base and taint:
            state[base] = _join(state.get(base, {}), {k: f.step(f"{verb}:{base}@line {lineno}") for k, f in taint.items()})

    def _s_Assign(self, s: ast.Assign, state: State) -> State:
        taint = self.expr(s.value, state)
        out = dict(state)
        for t in s.targets:
            self._assign_to(t, taint, out, s.lineno)
        return out

    def _s_AnnAssign(self, s: ast.AnnAssign, state: State) -> State:
        if s.value is None:
            return state
        out = dict(state)
        self._assign_to(s.target, self.expr(s.value, state), out, s.lineno)
        return out

    def _s_AugAssign(self, s: ast.AugAssign, state: State) -> State:
        out = dict(state)
        if isinstance(s.target, ast.Name):
            combined = _join(state.get(s.target.id, {}), self.expr(s.value, state))
            out.pop(s.target.id, None)
            if combined:
                out[s.target.id] = {k: f.step(f"update:{s.target.id}@line {s.lineno}") for k, f in combined.items()}
        else:
            self.expr(s.value, state)
        return out

    def _s_Return(self, s: ast.Return, state: State) -> State:
        self._ret = _join(self._ret, self.expr(s.value, state))
        return state

    def _s_If(self, s: ast.If, state: State) -> State:
        self.expr(s.test, state)
        return _join_states(self.block(s.body, state), self.block(s.orelse, state))

    def _s_While(self, s: ast.While, state: State) -> State:
        return self._loop(s, state, None)

    def _s_For(self, s: ast.For, state: State) -> State:
        return self._loop(s, state, s.iter)

    _s_AsyncFor = _s_For

    def _loop(self, s, state: State, iterable: Optional[ast.expr]) -> State:
        before = dict(state)
        loop_state = dict(state)
        if iterable is None:
            self.expr(s.test, state)
        else:
            iter_taint = self.expr(iterable, state)
            for name in _target_names(s.target):
                loop_state.pop(name, None)
                if iter_taint:
                    loop_state[name] = {k: f.step(f"iterate:{name}@line {s.lineno}") for k, f in iter_taint.items()}
        for _ in range(4):
            joined = _join_states(before, self.block(s.body, loop_state))
            if joined == loop_state:
                break
            loop_state = joined
        if s.orelse:
            loop_state = self.block(s.orelse, loop_state)
        return _join_states(before, loop_state)

    def _s_With(self, s: ast.With, state: State) -> State:
        for item in s.items:
            self.expr(item.context_expr, state)
        return self.block(s.body, state)

    _s_AsyncWith = _s_With

    def _s_Try(self, s: ast.Try, state: State) -> State:
        paths = [self.block(s.body, state)]
        paths += [self.block(h.body, state) for h in s.handlers]
        if s.orelse:
            paths.append(self.block(s.orelse, paths[0]))
        merged = _join_states(*paths)
        return self.block(s.finalbody, merged) if s.finalbody else merged

    _s_TryStar = _s_Try

    def _s_Match(self, s: ast.Match, state: State) -> State:
        self.expr(s.subject, state)
        paths = [self.block(c.body, state) for c in s.cases] + [dict(state)]
        return _join_states(*paths)

    # ---- driver
    def run(self, func: Optional[_Func], module_body: Optional[List[ast.stmt]] = None) -> None:
        state: State = {}
        if func is not None:
            names = [p for p in func.params if p not in ("self", "cls")]
            names += [n for n in (func.vararg, func.kwarg) if n]
            line = getattr(func.node, "lineno", 0)
            for p in names:
                flow = Flow("param", p, (f"param:{p}@line {line}",))
                state[p] = {(flow.kind, flow.origin): flow}
            self.block(func.node.body, state)  # type: ignore[attr-defined]
        else:
            self.block(module_body or [], state)
        for key, flow in self._ret.items():
            if flow.kind == "param":
                self.summary.ret_params[flow.origin] = (flow.trace, flow.safe_for)
            else:
                self.summary.ret_sources[key] = flow


# ----------------------------------------------------------------- public API


def analyze_taint_project(
    trees: Dict[str, ast.Module], module_names: Optional[Dict[str, str]] = None
) -> List[TaintFinding]:
    """Analyze several files together so taint can flow through calls between them."""
    project = _Project(trees, module_names)
    summaries: Dict[str, Summary] = {key: Summary() for key in project.funcs}
    findings: Dict[Tuple[str, int, str, str], TaintFinding] = {}
    callers: Dict[str, Set[str]] = {}

    # Each round moves facts one call further, in whatever order functions are listed,
    # so allow as many rounds as there are functions (stops early once nothing changes).
    for _ in range(max(MIN_ROUNDS, len(project.funcs) + 2)):
        changed = False
        findings, callers = {}, {}
        for key, func in project.funcs.items():
            a = _Analyzer(project, summaries, func.file_path, func.qualname)
            a.run(func)
            for callee in a.callees:
                callers.setdefault(callee, set()).add(key)
            for f in a.findings:
                findings.setdefault((f.rule_id, f.file_path, f.line, f.function), f)
            if a.summary.signature() != summaries[key].signature():
                summaries[key] = a.summary
                changed = True
        for fpath, tree in trees.items():  # module-level scripts
            a = _Analyzer(project, summaries, fpath, "")
            a.run(None, tree.body)
            for callee in a.callees:
                callers.setdefault(callee, set()).add(f"{fpath}::<module>")
            for f in a.findings:
                findings.setdefault((f.rule_id, f.file_path, f.line, f.function), f)
        if not changed:
            break

    # Parameters of functions that nobody calls: possible (not traced) flows.
    for key, summary in summaries.items():
        if callers.get(key, set()) - {key}:
            continue
        for param, refs in summary.sink_params.items():
            for ref in refs:
                if ref.rule_id not in POTENTIAL_RULES:
                    continue
                fkey = (ref.rule_id, ref.file_path, ref.line, ref.function)
                if fkey in findings:
                    continue
                findings[fkey] = TaintFinding(
                    rule_id=ref.rule_id, sink_type=ref.sink_type, file_path=ref.file_path, line=ref.line,
                    function=ref.function, tainted_var=param, source_origin=ref.trace[0] if ref.trace else f"param:{param}",
                    trace=list(ref.trace), origin_kind="parameter", confidence="low",
                )
    return sorted(findings.values(), key=lambda f: (f.file_path, f.line, f.rule_id))


def analyze_taint_in_file(file_path: str, tree: ast.Module) -> List[TaintFinding]:
    """Single-file convenience wrapper around :func:`analyze_taint_project`."""
    return analyze_taint_project({file_path: tree})
