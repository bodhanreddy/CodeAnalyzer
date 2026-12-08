import tempfile
import textwrap
import unittest
from pathlib import Path

from analyzer.interprocedural_analyzer import InterproceduralAnalyzer
from analyzer.pipeline import analyze_codebase
from analyzer.procedure_summaries import compute_summaries


def _setup(code):
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "m.py").write_text(textwrap.dedent(code).lstrip("\n"), encoding="utf-8")
        graph = analyze_codebase(tmp).dependency_graph
    table = compute_summaries(graph)
    return graph, table, InterproceduralAnalyzer(graph, table)


def _key(graph, name):
    return next(k for k in graph.symbols if k.endswith("::" + name))


class TestSummaries(unittest.TestCase):
    def test_return_and_mutation_parameters(self):
        g, t, _ = _setup("""
            def f(a, b, box):
                box.append(a)
                return b
        """)
        s = t[_key(g, "f")]
        self.assertEqual(s.return_params, {"b"})
        self.assertEqual(s.mutated_params, {"box": {"box", "a"}})

    def test_mutation_and_global_write_propagate_through_calls(self):
        g, t, _ = _setup("""
            LOG = []
            def fill(box, v):
                box.append(v)
            def outer(a, b):
                fill(b, a)
            def note(x):
                global LOG
                LOG = LOG + [x]
            def caller(z):
                note(z)
        """)
        self.assertEqual(set(t[_key(g, "outer")].mutated_params), {"b"})
        self.assertEqual(t[_key(g, "caller")].global_writes, {"LOG"})

    def test_method_mutating_self_propagates_to_receiver(self):
        g, t, _ = _setup("""
            class C:
                def bump(self, n):
                    self.total = n
                def run(self, k):
                    self.bump(k)
        """)
        self.assertEqual(t[_key(g, "C.run")].mutated_params["self"], {"self", "k"})

    def test_unresolved_calls_are_listed(self):
        g, t, _ = _setup("""
            def f(x):
                return helper_from_nowhere(x)
        """)
        self.assertEqual(t[_key(g, "f")].opaque_calls, ["helper_from_nowhere"])


class TestSlicing(unittest.TestCase):
    CODE = """
        def scale(x, factor):
            y = x * 2
            return y
        def report(a, n):
            base = n + 1
            net = scale(a, base)
            other = 5
            return net
    """

    def test_argument_the_callee_ignores_is_dropped_from_the_caller_slice(self):
        g, _, an = _setup(self.CODE)
        res = an.slice(_key(g, "report"))
        self.assertEqual(res.functions[_key(g, "report")].lines, [6, 8])
        self.assertEqual(res.functions[_key(g, "scale")].lines, [2, 3])
        self.assertEqual(len(res.dropped_args), 1)
        self.assertIn("base", res.dropped_args[0].reason)

    def test_same_callee_two_sites_use_their_own_arguments(self):
        g, _, an = _setup("""
            def first(x, y):
                return x
            def top(a, b):
                p = first(a, b)
                q = first(b, a)
                return p
        """)
        lines = an.slice(_key(g, "top")).functions[_key(g, "top")].lines
        self.assertIn(4, lines)
        self.assertNotIn(5, lines)

    def test_callee_mutation_is_followed_when_call_is_a_statement(self):
        g, _, an = _setup("""
            def fill(box, v):
                box.append(v)
            def outer(a):
                r = []
                fill(r, a)
                return r
        """)
        res = an.slice(_key(g, "outer"))
        self.assertEqual(res.functions[_key(g, "outer")].lines, [4, 5, 6])
        self.assertIn(_key(g, "fill"), res.functions)

    def test_side_effects_of_a_callee_are_followed_even_when_its_result_is_used(self):
        g, _, an = _setup("""
            LOG = []
            def tally(x):
                global LOG
                LOG = LOG + [x]
                return x + 1
            def top(a):
                return tally(a)
        """)
        res = an.slice(_key(g, "top"))
        self.assertIn(4, res.functions[_key(g, "tally")].lines)  # `LOG = LOG + [x]`

    def test_depth_limit_and_budget_are_reported(self):
        g, _, an = _setup("""
            def c(x):
                return x
            def b(x):
                return c(x)
            def a(x):
                return b(x)
        """)
        shallow = an.slice(_key(g, "a"), max_depth=1)
        self.assertNotIn(_key(g, "c"), shallow.functions)
        self.assertTrue(any("depth" in n.reason for n in shallow.skipped))
        budget = an.slice(_key(g, "a"), max_statements=1)
        self.assertTrue(any("budget" in n.reason for n in budget.skipped))

    def test_recursion_terminates(self):
        g, _, an = _setup("""
            def f(n):
                if n == 0:
                    return 0
                return f(n - 1)
        """)
        res = an.slice(_key(g, "f"), max_depth=5)
        self.assertEqual(set(res.functions), {_key(g, "f")})

    def test_unresolved_call_keeps_arguments_and_is_uncertain(self):
        g, _, an = _setup("""
            def f(a, b):
                c = a + 1
                return external(c, b)
        """)
        res = an.slice(_key(g, "f"))
        self.assertEqual(res.functions[_key(g, "f")].lines, [2, 3])
        self.assertTrue(any("external" in n.reason for n in res.uncertain))

    def test_slice_from_a_line(self):
        g, _, an = _setup(self.CODE)
        res = an.slice(_key(g, "report"), line=5)
        self.assertEqual(res.functions[_key(g, "report")].lines, [5])
        with self.assertRaises(ValueError):
            an.slice(_key(g, "report"), line=1)

    def test_every_function_of_the_analyzer_slices_without_error(self):
        root = Path(__file__).resolve().parent.parent / "analyzer"
        graph = analyze_codebase(str(root)).dependency_graph
        an = InterproceduralAnalyzer(graph)
        for key in graph.symbols:
            if key in an.table.pdgs:
                an.slice(key, max_depth=2)


if __name__ == "__main__":
    unittest.main()
