"""Random program generator and slice executor used by the differential tests.

The oracle: for a random function, take the program dependence graph's backward slice of the
final ``return``, turn every statement that is NOT in the slice into ``pass``, run both
versions on the same inputs, and require the same result.  Programs only use integer
arithmetic, a list and a dict, bounded loops and ``try/except`` around explicit ``raise``, so
every run terminates and no statement can fail for a reason the analysis is allowed to ignore.
Cases where the ORIGINAL raises are skipped (slicing does not promise to preserve exceptions).
"""
from __future__ import annotations

import ast
import random
import sys
from typing import List, Optional, Set

INT_VARS = ["v0", "v1", "v2", "v3"]
ARGS = ["a", "b"]


class Gen:
    def __init__(self, seed: int, size: int = 14) -> None:
        self.r = random.Random(seed)
        self.budget = size
        self.loop_id = 0

    # expressions ---------------------------------------------------------------
    def atom(self, loop_vars: List[str]) -> str:
        pool = INT_VARS + ARGS + loop_vars
        c = self.r.random()
        if c < 0.7:
            return self.r.choice(pool)
        if c < 0.8:
            return str(self.r.randint(-3, 5))
        if c < 0.9:
            return "len(L)"
        return "D.get(%d, 0)" % self.r.randint(0, 2)

    def expr(self, loop_vars: List[str]) -> str:
        c = self.r.random()
        x, y = self.atom(loop_vars), self.atom(loop_vars)
        if c < 0.35:
            return x
        if c < 0.6:
            return f"{x} {self.r.choice(['+', '-', '*'])} {y}"
        if c < 0.7:
            return f"({x} if {self.cond(loop_vars)} else {y})"
        if c < 0.8:
            return f"{x} % {self.r.randint(2, 5)}"
        if c < 0.88:
            return "sum(L)"
        if c < 0.94:
            return f"max({x}, {y})"
        return f"(lambda t: t + {y})({x})"

    def cond(self, loop_vars: List[str]) -> str:
        x, y = self.atom(loop_vars), self.atom(loop_vars)
        c = self.r.random()
        if c < 0.5:
            return f"{x} {self.r.choice(['<', '>', '<=', '=='])} {y}"
        if c < 0.8:
            return f"{x} % {self.r.randint(2, 4)} == {self.r.randint(0, 1)}"
        return f"({self.r.choice(INT_VARS)} := {self.expr(loop_vars)}) > {y}"

    # statements ----------------------------------------------------------------
    def block(self, depth: int, loop_vars: List[str], in_loop: bool, in_try: bool, n: int) -> List[str]:
        out: List[str] = []
        for _ in range(n):
            if self.budget <= 0:
                break
            out.extend(self.stmt(depth, loop_vars, in_loop, in_try))
        return out or ["pass"]

    @staticmethod
    def indent(lines: List[str]) -> List[str]:
        return ["    " + l for l in lines]

    def stmt(self, depth: int, loop_vars: List[str], in_loop: bool, in_try: bool) -> List[str]:
        self.budget -= 1
        r = self.r
        kinds = ["assign"] * 5 + ["aug"] * 2 + ["append", "dictset"]
        if depth < 3:
            kinds += ["if"] * 3 + ["for", "while", "try"]
        if in_loop:
            kinds += ["break_if", "continue_if"]
        if in_try:
            kinds += ["raise_if"]
        kinds += ["return_if"] + self.extra_kinds()
        k = r.choice(kinds)
        if k.startswith("call"):
            return self.call_stmt(k, loop_vars)
        if k == "assign":
            return [f"{r.choice(INT_VARS)} = {self.expr(loop_vars)}"]
        if k == "aug":
            return [f"{r.choice(INT_VARS)} {r.choice(['+=', '-=', '*='])} {self.expr(loop_vars)}"]
        if k == "append":
            return [f"L.append({self.expr(loop_vars)})"]
        if k == "dictset":
            return [f"D[{r.randint(0, 2)}] = {self.expr(loop_vars)}"]
        if k == "if":
            lines = [f"if {self.cond(loop_vars)}:"] + self.indent(self.block(depth + 1, loop_vars, in_loop, in_try, r.randint(1, 3)))
            if r.random() < 0.4:
                lines += [f"elif {self.cond(loop_vars)}:"] + self.indent(self.block(depth + 1, loop_vars, in_loop, in_try, 1))
            if r.random() < 0.5:
                lines += ["else:"] + self.indent(self.block(depth + 1, loop_vars, in_loop, in_try, r.randint(1, 2)))
            return lines
        if k == "for":
            self.loop_id += 1
            i = f"i{self.loop_id}"
            bound = r.choice(["3", "4", "(a % 3) + 1", "len(L) % 4"])
            return [f"for {i} in range({bound}):"] + self.indent(
                self.block(depth + 1, loop_vars + [i], True, in_try, r.randint(1, 3)))
        if k == "while":
            self.loop_id += 1
            c = f"c{self.loop_id}"
            body = self.block(depth + 1, loop_vars, True, in_try, r.randint(1, 3))
            # `continue` must not skip the counter, so the increment comes first
            return [f"{c} = 0", f"while {c} < {r.randint(1, 4)}:", f"    {c} += 1"] + self.indent(body)
        if k == "try":
            lines = ["try:"] + self.indent(self.block(depth + 1, loop_vars, in_loop, True, r.randint(1, 3)))
            lines += ["except ValueError:"] + self.indent(self.block(depth + 1, loop_vars, in_loop, in_try, r.randint(1, 2)))
            if r.random() < 0.4:
                lines += ["finally:"] + self.indent(self.block(depth + 1, loop_vars, False, in_try, 1))
            return lines
        if k == "break_if":
            return [f"if {self.cond(loop_vars)}:", "    break"]
        if k == "continue_if":
            return [f"if {self.cond(loop_vars)}:", "    continue"]
        if k == "raise_if":
            return [f"if {self.cond(loop_vars)}:", "    raise ValueError"]
        return [f"if {self.cond(loop_vars)}:", f"    return {self.expr(loop_vars)}"]  # return_if

    helpers: List[str] = []

    def extra_kinds(self) -> List[str]:
        return ["call_assign"] * 3 + ["call_stmt"] * 2 if self.helpers else []

    def call_stmt(self, k: str, loop_vars: List[str]) -> List[str]:
        h = self.r.choice(self.helpers)
        call = f"{h}({self.expr(loop_vars)}, {self.expr(loop_vars)}, L)"
        return [f"{self.r.choice(INT_VARS)} = {call}"] if k == "call_assign" else [call]

    def program(self) -> str:
        head = ["def f(a, b):", "    v0 = a", "    v1 = b", "    v2 = 0", "    v3 = 1", "    L = []", "    D = {}"]
        body = self.block(0, [], False, False, self.budget)
        final = self.r.choice([
            "v0", "v1", "v2", "v3", "v0 + v1", "sum(L)", "D.get(0, 0) + v2", "v3 * 2 + len(L)",
        ])
        return "\n".join(head + ["    " + l for l in body] + [f"    return {final}"]) + "\n"


# ---------------------------------------------------------------------- slicing
def reduce_program(tree: ast.FunctionDef, kept_lines: Set[int]) -> ast.FunctionDef:
    """Keep statements whose line is in ``kept_lines`` (and the compound statements around them)."""

    def reduce_block(stmts: List[ast.stmt]) -> List[ast.stmt]:
        out: List[ast.stmt] = []
        for s in stmts:
            r = reduce_stmt(s)
            if r is not None:
                out.append(r)
        return out

    def reduce_stmt(s: ast.stmt) -> Optional[ast.stmt]:
        if isinstance(s, (ast.If, ast.For, ast.While, ast.Try, ast.With)):
            if isinstance(s, ast.Try):
                s.body = reduce_block(s.body)
                s.orelse = reduce_block(s.orelse)
                s.finalbody = reduce_block(s.finalbody)
                for h in s.handlers:
                    h.body = reduce_block(h.body) or [ast.Pass()]
                if not s.body and not s.finalbody and not s.orelse and all(
                        h.body == [] or isinstance(h.body[0], ast.Pass) for h in s.handlers):
                    return None
                s.body = s.body or [ast.Pass()]
                return s
            s.body = reduce_block(s.body)
            s.orelse = reduce_block(getattr(s, "orelse", []))
            if s.body or s.orelse or s.lineno in kept_lines:
                s.body = s.body or [ast.Pass()]
                return s
            return None
        return s if s.lineno in kept_lines else None

    tree.body = reduce_block(tree.body) or [ast.Pass()]
    return tree


def compile_function(source: str):
    ns: dict = {}
    exec(compile(source, "<fuzz>", "exec"), ns)
    return ns["f"]


def run_limited(fn, args, limit: int = 200_000):
    steps = [0]

    def tracer(frame, event, arg):
        steps[0] += 1
        if steps[0] > limit:
            raise RuntimeError("step limit")
        return tracer

    old = sys.gettrace()
    sys.settrace(tracer)
    try:
        return ("ok", fn(*args))
    except RuntimeError as exc:
        return ("hang" if "step limit" in str(exc) else "error", type(exc).__name__)
    except Exception as exc:  # noqa: BLE001 - we only compare outcomes
        return ("error", type(exc).__name__)
    finally:
        sys.settrace(old)


def slice_source(source: str, backward) -> str:
    """``backward(pdg, criteria)`` returns the kept nodes; everything else becomes ``pass``."""
    from analyzer.program_dependence_graph import build_pdg
    tree = ast.parse(source)
    fn = tree.body[0]
    pdg = build_pdg(fn, "f")
    kept = set(pdg.lines_of(backward(pdg, pdg.return_nodes())))  # the function's whole return value
    reduced = reduce_program(fn, kept)
    ast.fix_missing_locations(reduced)
    return ast.unparse(ast.Module(body=[reduced], type_ignores=[]))


INPUTS = [(0, 0), (1, 2), (3, -1), (-2, 5), (7, 7), (4, 0), (5, 9), (-3, -3)]


def check_seed(seed: int, size: int = 14, backward=None):
    """Returns None when the slice behaves like the original on every input, else a description."""
    source = Gen(seed, size).program()
    if backward is None:
        backward = lambda pdg, crit: pdg.backward_slice(crit)  # noqa: E731
    sliced = slice_source(source, backward)
    f_orig, f_slice = compile_function(source), compile_function(sliced)
    for args in INPUTS:
        want = run_limited(f_orig, args)
        if want[0] != "ok":
            continue  # slicing does not preserve exceptions
        got = run_limited(f_slice, args)
        if got != want:
            return f"seed {seed} args {args}: original {want}, slice {got}\n--- original\n{source}--- slice\n{sliced}"
    return None


# -------------------------------------------------------------- across function calls
def make_helpers(r: random.Random, count: int) -> List[str]:
    """Helper functions h0.. taking (x, y, box); later ones may call earlier ones."""
    out: List[str] = []
    for k in range(count):
        kind = r.choice(["ret_x", "ret_y", "ret_both", "mutate", "mutate_ret_x", "chain", "chain_mutate", "branchy"])
        body: List[str]
        if kind == "ret_x":
            body = ["return x + 1"]
        elif kind == "ret_y":
            body = ["return y * 2"]
        elif kind == "ret_both":
            body = ["return x - y"]
        elif kind == "mutate":
            body = ["box.append(x)", "return y"]
        elif kind == "mutate_ret_x":
            body = ["box.append(y + 1)", "return x"]
        elif kind == "branchy":
            body = ["if x > y:", "    box.append(x)", "    return y", "return x"]
        elif k > 0:
            inner = f"h{r.randrange(k)}"
            if kind == "chain":
                body = [f"t = {inner}(y, x, box)", "return t + x"]
            else:
                body = [f"{inner}(x, x, box)", "return y"]
        else:
            body = ["return x"]
        out.append(f"def h{k}(x, y, box):\n" + "\n".join("    " + l for l in body) + "\n")
    return out


def project_program(seed: int, size: int = 14):
    r = random.Random(seed * 7919 + 13)
    helpers = make_helpers(r, r.randint(2, 4))
    g = Gen(seed, size)
    g.helpers = [f"h{k}" for k in range(len(helpers))]
    return "\n".join(helpers) + "\n\n" + g.program()


def slice_project(source: str, max_depth: int = 8) -> str:
    import tempfile
    from pathlib import Path
    from analyzer.interprocedural_analyzer import InterproceduralAnalyzer
    from analyzer.pipeline import analyze_codebase
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "m.py").write_text(source, encoding="utf-8")
        graph = analyze_codebase(tmp).dependency_graph
    key = next(k for k in graph.symbols if k.endswith("::f"))
    result = InterproceduralAnalyzer(graph).slice(key, max_depth=max_depth)
    kept = {k.split("::")[-1]: set(v.lines) for k, v in result.functions.items()}
    tree = ast.parse(source)
    for fn in tree.body:
        lines = kept.get(fn.name, set())
        reduce_program(fn, lines)
        if fn.name == "f":
            fn.body = ast.parse("v0 = v1 = v2 = v3 = 0\nL = []\nD = {}").body + fn.body
    ast.fix_missing_locations(tree)
    return ast.unparse(tree)


def compile_module(source: str):
    ns: dict = {}
    exec(compile(source, "<fuzz>", "exec"), ns)
    return ns["f"]


def check_project_seed(seed: int, size: int = 14):
    source = project_program(seed, size)
    sliced = slice_project(source)
    f_orig, f_slice = compile_module(source), compile_module(sliced)
    for args in INPUTS:
        want = run_limited(f_orig, args)
        if want[0] != "ok":
            continue
        got = run_limited(f_slice, args)
        if got != want:
            return f"seed {seed} args {args}: original {want}, slice {got}\n--- original\n{source}--- slice\n{sliced}"
    return None
