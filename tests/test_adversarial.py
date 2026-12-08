"""Awkward programs meant to break the analysis.

Each test says what a careful reader would need to see.  Cases the analysis cannot handle are
kept as ``expectedFailure`` so the limit stays visible (and the test turns into a failure, and
should be promoted, the day the limit is lifted).
"""
import contextlib
import io
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

from analyzer.interprocedural_analyzer import InterproceduralAnalyzer
from analyzer.pipeline import analyze_codebase
from analyzer.program_dependence_graph import build_pdg
from analyzer.slice_retrieval import retrieve_context


def _project(code, name="m.py"):
    tmp = tempfile.TemporaryDirectory()
    (Path(tmp.name) / name).write_text(textwrap.dedent(code).lstrip("\n"), encoding="utf-8")
    graph = analyze_codebase(tmp.name).dependency_graph
    tmp.cleanup()
    return graph


def _slice(code, target, **kw):
    """{qualname: set(lines)} of the interprocedural slice of ``target``'s return value."""
    graph = _project(code)
    key = next(k for k in graph.symbols if k.endswith("::" + target))
    result = InterproceduralAnalyzer(graph).slice(key, **kw)
    return {k.split("::")[-1]: set(v.lines) for k, v in result.functions.items()}, result


def _intra(code, line=None):
    import ast
    tree = ast.parse(textwrap.dedent(code).lstrip("\n"))
    pdg = build_pdg(tree.body[0], "f")
    nodes = [pdg.node_at_line(line).id] if line else pdg.return_nodes()
    return set(pdg.lines_of(pdg.backward_slice(nodes, include_jumps=True)))


class TestControlFlowTraps(unittest.TestCase):
    def test_break_stays_visible_under_a_kept_condition(self):
        got = _intra("""
            def f(items, stop):
                total = 0
                for x in items:
                    if x == stop:
                        break
                    total += x
                return total
        """)
        self.assertEqual(got, {2, 3, 4, 5, 6, 7})

    def test_for_else_and_while_else(self):
        got = _intra("""
            def f(items, want):
                found = 0
                for x in items:
                    if x == want:
                        found = 1
                        break
                else:
                    found = -1
                return found
        """)
        self.assertEqual(got, {3, 4, 5, 6, 8, 9})  # `found = 0` is always overwritten

    def test_early_return_under_guard_keeps_the_guard_and_the_value(self):
        got = _intra("""
            def f(a, b):
                if a < 0:
                    return b * 2
                c = a + 1
                return c
        """)
        self.assertEqual(got, {2, 3, 4, 5})

    def test_raise_inside_try_keeps_the_handler_story_together(self):
        got = _intra("""
            def f(a):
                r = 0
                try:
                    if a > 3:
                        raise ValueError
                    r = 1
                except ValueError:
                    r = 2
                return r
        """)
        self.assertEqual(got, {3, 4, 5, 6, 7, 8, 9})  # `raise` and the `except` line stay; `r = 0` is overwritten

    def test_del_item_is_a_change_of_the_container(self):
        got = _intra("""
            def f(k):
                d = {"a": 1, "b": 2}
                del d[k]
                return d
        """)
        self.assertEqual(got, {2, 3, 4})

    def test_lambda_and_comprehension_variables_do_not_hide_outer_names(self):
        got = _intra("""
            def f(x, r):
                x = x + 1
                z = x + (lambda x: x)(1)
                return z
        """)
        self.assertIn(2, got)

    def test_walrus_inside_a_comprehension_binds_outside(self):
        got = _intra("""
            def f(items):
                total = 0
                ys = [(total := total + i) for i in items]
                return total
        """)
        self.assertTrue({2, 3} <= got, got)

    def test_match_statement_with_captures_and_guard(self):
        got = _intra("""
            def f(cmd, limit):
                n = 0
                match cmd:
                    case [x, y] if x > limit:
                        n = y
                    case _:
                        n = -1
                return n
        """)
        self.assertEqual(got, {3, 4, 5, 6, 7, 8})  # `n = 0` is overwritten by every case

    def test_try_header_does_not_drag_in_the_whole_statement(self):
        got = _intra("""
            def f(a):
                x = 0
                try:
                    x = a + 1
                    unrelated = 5
                finally:
                    cleanup = 6
                return x
        """)
        self.assertNotIn(5, got)
        self.assertNotIn(7, got)

    @unittest.expectedFailure
    def test_known_gap_return_inside_try_runs_finally_which_may_override(self):
        """The CFG sends `return` straight to the exit, so a `return` in `finally` is unreachable."""
        got = _intra("""
            def f(a):
                try:
                    return a
                finally:
                    return 5
        """)
        self.assertIn(5, got)


class TestAcrossCalls(unittest.TestCase):
    def test_recursion_that_swaps_mutated_arguments_does_not_crash(self):
        lines, _ = _slice("""
            def walk(a, b, n):
                a.append(n)
                if n:
                    walk(b, a, n - 1)
                return n
        """, "walk")
        self.assertIn("walk", lines)

    def test_mutual_recursion_terminates(self):
        lines, _ = _slice("""
            def even(n):
                if n == 0:
                    return True
                return odd(n - 1)
            def odd(n):
                if n == 0:
                    return False
                return even(n - 1)
        """, "even", max_depth=20)
        self.assertEqual(set(lines), {"even", "odd"})

    def test_star_args_do_not_misplace_later_arguments(self):
        lines, _ = _slice("""
            def g(a, b):
                return b
            def f(xs, y0):
                y = y0 + 1
                return g(*xs, y)
        """, "f")
        self.assertIn(4, lines["f"])  # y = y0 + 1 must stay: y may be `b`

    def test_keyword_arguments_bind_by_name_not_position(self):
        lines, _ = _slice("""
            def g(a, b):
                return b
            def f(p, q):
                u = p + 1
                v = q + 2
                return g(b=v, a=u)
        """, "f")
        self.assertIn(5, lines["f"])
        self.assertNotIn(4, lines["f"])  # `a` is ignored by g

    def test_double_star_forwarding_keeps_everything_it_might_feed(self):
        lines, _ = _slice("""
            def g(a, b):
                return b
            def f(opts, p):
                q = p + 1
                return g(**opts, extra=q)
        """, "f")
        self.assertIn(4, lines["f"])

    def test_used_result_that_also_mutates_an_argument_keeps_its_inputs(self):
        lines, _ = _slice("""
            def fill(dst, src):
                dst.append(src)
                return True
            def f(items):
                v = compute()
                ok = fill(items, v)
                return items
        """, "f")
        self.assertIn(5, lines["f"])
        self.assertIn(2, lines["fill"])

    def test_an_ignored_argument_that_assigns_with_walrus_is_not_dropped(self):
        lines, _ = _slice("""
            def g(x, y):
                return x
            def f(a, b):
                v = 0
                g(a, (v := b + 1))
                return v
        """, "f")
        self.assertIn(5, lines["f"])  # g ignores y, but evaluating the argument sets v

    def test_an_ignored_argument_that_calls_something_is_not_dropped(self):
        lines, _ = _slice("""
            def g(x, y):
                return x
            def noisy(items):
                items.append(1)
                return 0
            def f(a):
                items = []
                g(a, noisy(items))
                return items
        """, "f")
        self.assertIn("noisy", lines)

    def test_same_helper_two_sites_only_the_used_one_matters(self):
        lines, _ = _slice("""
            def pick(x, y):
                return x
            def f(a, b):
                keep = pick(a, 0)
                drop = pick(b, 1)
                return keep
        """, "f")
        self.assertEqual(lines["f"], {4, 6})

    def test_method_mutating_self_reaches_the_reader_of_self(self):
        lines, _ = _slice("""
            class Counter:
                def add(self, n):
                    self.total = self.total + n
                def run(self):
                    self.add(3)
                    return self.total
        """, "Counter.run")
        self.assertIn(5, lines["Counter.run"])
        self.assertIn(3, lines["Counter.add"])

    def test_two_classes_with_the_same_method_name_are_both_followed(self):
        lines, result = _slice("""
            class A:
                def process(self, x):
                    return x + 1
            class B:
                def process(self, x):
                    return x * 2
            def f(obj, v):
                return obj.process(v)
        """, "f")
        self.assertEqual({"A.process", "B.process"}, set(lines) - {"f"})
        self.assertTrue(any("may be any of" in n.reason for n in result.uncertain))

    def test_dynamic_call_is_survived_and_its_inputs_kept(self):
        lines, _ = _slice("""
            def f(obj, name, p):
                q = p + 1
                return getattr(obj, name)(q)
        """, "f")
        self.assertIn(2, lines["f"])

    def test_async_generator_and_decorated_functions_do_not_crash(self):
        lines, _ = _slice("""
            import functools
            def deco(fn):
                @functools.wraps(fn)
                def inner(*a, **k):
                    return fn(*a, **k)
                return inner
            @deco
            def helper(x):
                return x + 1
            async def af(x):
                return helper(x)
            def gen(n):
                for i in range(n):
                    yield helper(i)
        """, "af")
        self.assertIn("helper", lines)

    def test_function_without_return_still_shows_the_target(self):
        lines, result = _slice("""
            def f(items):
                items.append(1)
        """, "f")
        self.assertIn("f", lines)
        self.assertTrue(result.uncertain)

    def test_default_argument_expressions_do_not_confuse_binding(self):
        lines, _ = _slice("""
            def g(a, b=10):
                return a
            def f(p, q):
                r = q + 1
                return g(p, r)
        """, "f")
        self.assertNotIn(4, lines["f"])  # b is ignored even though it has a default

    def test_deep_call_chain_respects_depth(self):
        chain = "\n".join(f"def h{i}(x):\n    return h{i + 1}(x) + 1" for i in range(30))
        lines, result = _slice(chain + "\ndef h30(x):\n    return x\n", "h0", max_depth=5)
        self.assertEqual(len(lines), 6)
        self.assertTrue(any("depth" in n.reason for n in result.skipped))

    def test_flush_left_multiline_string_in_a_method_still_has_a_dependence_graph(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "m.py").write_text(
                'class Repo:\n    def query(self, name):\n        sql = """\nSELECT * FROM t\nWHERE name = %s"""\n'
                '        return self.run(sql, name)\n    def run(self, sql, name):\n        return (sql, name)\n',
                encoding="utf-8")
            graph = analyze_codebase(tmp).dependency_graph
        res = retrieve_context(graph, "Repo.query")
        self.assertEqual([f.qualname for f in res.included][0], "Repo.query")

    @unittest.expectedFailure
    def test_known_gap_global_state_written_by_one_function_and_read_by_another(self):
        lines, _ = _slice("""
            COUNT = 0
            def bump():
                global COUNT
                COUNT += 1
            def read():
                return COUNT
            def f():
                bump()
                return read()
        """, "f")
        self.assertIn(8, lines["f"])  # `bump()` changes what `read()` returns

    @unittest.expectedFailure
    def test_known_gap_nonlocal_closure_mutation(self):
        lines, _ = _slice("""
            def f():
                n = 0
                def inc():
                    nonlocal n
                    n += 1
                inc()
                return n
        """, "f")
        self.assertIn(6, lines["f"])

    @unittest.expectedFailure
    def test_known_gap_mutation_through_an_alias(self):
        lines, _ = _slice("""
            def fill(box):
                box.append(1)
            def f():
                data = []
                alias = data
                fill(alias)
                return data
        """, "f")
        self.assertIn(6, lines["f"])


class TestSizeAndText(unittest.TestCase):
    def test_a_long_straight_line_function_finishes_quickly(self):
        body = "\n".join(f"    v{i} = v{i - 1} + {i}" for i in range(1, 400))
        code = f"def f(a):\n    v0 = a\n{body}\n    return v399\n"
        start = time.time()
        lines = _intra(code)
        self.assertLess(time.time() - start, 20)
        self.assertEqual(len(lines), 401)

    def test_deeply_nested_branches(self):
        depth = 40
        code = "def f(a):\n    r = 0\n"
        for i in range(depth):
            code += "    " * (i + 1) + f"if a > {i}:\n"
        code += "    " * (depth + 1) + "r = 1\n    return r\n"
        self.assertEqual(len(_intra(code)), depth + 3)

    def test_unicode_line_separators_do_not_shift_line_numbers(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "m.py").write_text(
                'def helper(x):\n    s = "a b"\n    return x + len(s)\n\n'
                'def top(a):\n    return helper(a)\n', encoding="utf-8")
            graph = analyze_codebase(tmp).dependency_graph
            res = retrieve_context(graph, "top")  # reads the file, so it must still exist
        code = {f.qualname: f.code for f in res.included}
        self.assertIn("return x + len(s)", code["helper"])
        self.assertIn("return helper(a)", code["top"])

    def test_cli_pdg_prints_the_right_lines_with_unicode_separators(self):
        from analyzer.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "m.py"
            f.write_text('def f(a):\n    s = "x y"\n    b = a + 1\n    return b\n', encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                main(["pdg", str(f), "f", "--line", "4"])
        self.assertIn("b = a + 1", out.getvalue())
        self.assertNotIn("s = ", out.getvalue())

    def test_budget_smaller_than_the_target_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "m.py").write_text("def top(a):\n    b = a + 1\n    c = b * 2\n    return c\n",
                                            encoding="utf-8")
            graph = analyze_codebase(tmp).dependency_graph
            res = retrieve_context(graph, "top", token_budget=1)
        self.assertTrue(any("budget" in n.reason for n in res.uncertain))


if __name__ == "__main__":
    unittest.main()
