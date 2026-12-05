"""What the target function does today, so a change can be checked against it.

Everything here is read from the function's syntax tree, not guessed: signature,
exceptions it raises, arguments it mutates, module state it writes, I/O and
non-deterministic calls it makes.  An AI asked to "improve" the function gets this
as the list of behavior it must keep.
"""
from __future__ import annotations

import ast
import textwrap
from typing import Any, Dict, List, Optional, Set

MUTATING_METHODS = {
    "append", "extend", "insert", "remove", "pop", "clear", "update", "add", "discard",
    "setdefault", "sort", "reverse", "popitem", "write", "writelines",
}
SIDE_EFFECT_PREFIXES = {
    "io": ("open", "print", "input", "os.", "shutil.", "subprocess.", "requests.", "httpx.", "urllib.", "socket.",
           "sqlite3.", "logging.", "logger.", "pathlib."),
    "randomness": ("random.", "secrets.", "uuid."),
    "time": ("time.", "datetime.", "date."),
}


def _call_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _base_name(node: ast.AST) -> Optional[str]:
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _short(node: ast.AST, limit: int = 60) -> str:
    text = ast.unparse(node)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def build_contract(source: str, call_sites: List[Dict[str, Any]], global_reads: List[str]) -> Dict[str, Any]:
    """Return a JSON-friendly description of the observable behavior of ``source``."""
    try:
        tree = ast.parse(textwrap.dedent(source))
    except SyntaxError:
        return {}
    fn = next((n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))), None)
    if fn is None:
        return {}

    args = fn.args
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    params: List[Dict[str, Any]] = []
    for a, d in zip(positional, defaults):
        params.append({"name": a.arg, "annotation": _short(a.annotation) if a.annotation else None,
                       "default": _short(d) if d is not None else None})
    for a, d in zip(args.kwonlyargs, args.kw_defaults):
        params.append({"name": a.arg, "annotation": _short(a.annotation) if a.annotation else None,
                       "default": _short(d) if d is not None else None, "keyword_only": True})
    for kind, a in (("*", args.vararg), ("**", args.kwarg)):
        if a is not None:
            params.append({"name": f"{kind}{a.arg}", "annotation": None, "default": None})

    # Observed arguments at real call sites, mapped to parameter names.
    names = [p["name"] for p in params if not p["name"].startswith("*")]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    observed: Dict[str, List[str]] = {}
    for site in call_sites:
        for i, expr in enumerate(site.get("arguments", [])):
            if "=" in expr and expr.split("=", 1)[0].isidentifier():
                key, value = expr.split("=", 1)
            elif i < len(names):
                key, value = names[i], expr
            else:
                continue
            seen = observed.setdefault(key, [])
            if value not in seen and len(seen) < 3:
                seen.append(value)

    own_scope = [n for n in ast.walk(fn) if n is not fn]
    raises: Set[str] = set()
    reraises = False
    returns: List[str] = []
    mutated: Dict[str, Set[str]] = {}
    global_writes: Set[str] = set()
    effects: Dict[str, Set[str]] = {}
    is_generator = False
    param_names = {p["name"] for p in params}

    for node in own_scope:
        if isinstance(node, ast.Raise):
            if node.exc is None:
                reraises = True
            else:
                raises.add(_call_name(node.exc.func) if isinstance(node.exc, ast.Call) else (_call_name(node.exc) or "exception"))
        elif isinstance(node, ast.Return) and node.value is not None:
            text = _short(node.value, 40)
            if text not in returns and len(returns) < 4:
                returns.append(text)
        elif isinstance(node, (ast.Yield, ast.YieldFrom)):
            is_generator = True
        elif isinstance(node, ast.Global):
            global_writes.update(node.names)
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Delete)):
            targets = node.targets if isinstance(node, (ast.Assign, ast.Delete)) else [node.target]
            for t in targets:
                if isinstance(t, (ast.Attribute, ast.Subscript)):
                    base = _base_name(t)
                    if base in param_names:
                        mutated.setdefault(base, set()).add("assignment")
        elif isinstance(node, ast.Call):
            name = _call_name(node.func) or ""
            if isinstance(node.func, ast.Attribute) and node.func.attr in MUTATING_METHODS:
                base = _base_name(node.func.value)
                if base in param_names:
                    mutated.setdefault(base, set()).add(f".{node.func.attr}()")
            for label, prefixes in SIDE_EFFECT_PREFIXES.items():
                if any(name == p or name.startswith(p) for p in prefixes):
                    effects.setdefault(label, set()).add(name)

    contract: Dict[str, Any] = {
        "signature": f"{'async ' if isinstance(fn, ast.AsyncFunctionDef) else ''}def {fn.name}({ast.unparse(fn.args)})"
                     + (f" -> {_short(fn.returns)}" if fn.returns else ""),
        "docstring": (ast.get_docstring(fn) or "").strip().splitlines()[0] if ast.get_docstring(fn) else None,
        "parameters": params,
        "observed_arguments": observed,
        "returns": returns,
        "is_generator": is_generator,
        "raises": sorted(r for r in raises if r),
        "reraises": reraises,
        "mutates_arguments": {k: sorted(v) for k, v in mutated.items()},
        "writes_module_globals": sorted(global_writes),
        "reads_module_globals": sorted(global_reads),
        "side_effects": {k: sorted(v) for k, v in effects.items()},
        "decorators": [_short(d) for d in fn.decorator_list],
    }
    return contract


def contract_lines(contract: Dict[str, Any]) -> List[str]:
    """Human/AI-readable bullet lines; only facts that exist are listed."""
    if not contract:
        return []
    lines = [f"Signature: `{contract['signature']}`"]
    if contract.get("docstring"):
        lines.append(f"Documented purpose: {contract['docstring']}")
    if contract.get("decorators"):
        lines.append("Decorators (they wrap the behavior): " + ", ".join(f"`@{d}`" for d in contract["decorators"]))
    if contract.get("is_generator"):
        lines.append("It is a generator: callers consume it lazily; keep it a generator.")
    if contract.get("returns"):
        lines.append("Returns: " + "; ".join(f"`{r}`" for r in contract["returns"]))
    if contract.get("raises"):
        lines.append("Raises: " + ", ".join(contract["raises"]) + " - keep raising the same types in the same situations.")
    if contract.get("reraises"):
        lines.append("Re-raises caught exceptions with a bare `raise`.")
    for param, how in (contract.get("mutates_arguments") or {}).items():
        lines.append(f"Mutates its argument `{param}` ({', '.join(how)}) - callers may rely on that.")
    if contract.get("writes_module_globals"):
        lines.append("Writes module-level state: " + ", ".join(contract["writes_module_globals"]))
    if contract.get("reads_module_globals"):
        lines.append("Reads module-level state: " + ", ".join(contract["reads_module_globals"]))
    labels = {"io": "I/O or external calls", "randomness": "randomness", "time": "time-dependent calls"}
    for key, calls in (contract.get("side_effects") or {}).items():
        lines.append(f"Side effects ({labels.get(key, key)}): " + ", ".join(f"`{c}`" for c in calls)
                     + " - order and number of these calls are observable.")
    return lines
