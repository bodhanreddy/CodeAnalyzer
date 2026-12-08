import tempfile
import textwrap
import unittest
from pathlib import Path

from analyzer.pipeline import analyze_codebase


def _graph(files):
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for name, src in files.items():
        (root / name).write_text(textwrap.dedent(src), encoding="utf-8")
    graph = analyze_codebase(str(root)).dependency_graph
    tmp.cleanup()
    return graph


def _key(graph, qualname):
    return next(k for k in graph.symbols if k.endswith(f"::{qualname}"))


def _sites(graph, caller, callee=None):
    sites = graph.call_sites_from(_key(graph, caller))
    return [s for s in sites if callee is None or (s.callee or "").endswith(f"::{callee}")]


class TestCallSiteIdentity(unittest.TestCase):
    def test_two_calls_to_the_same_helper_are_two_records_with_their_own_arguments(self):
        g = _graph({"m.py": """
            def scale(x, factor):
                return x * factor

            def report(a, n):
                net = scale(a, 0.8)
                count = scale(n, 2)
                return net + count
        """})
        first, second = _sites(g, "report", "scale")
        self.assertNotEqual(first.site_id, second.site_id)
        self.assertEqual([(b.expr, b.param) for b in first.args], [("a", "x"), ("0.8", "factor")])
        self.assertEqual([(b.expr, b.param) for b in second.args], [("n", "x"), ("2", "factor")])
        self.assertEqual((first.assigned_to, first.context), (["net"], "assign"))
        self.assertEqual(second.assigned_to, ["count"])
        # The function-level graph still has the single edge it always had.
        self.assertEqual(len(g.callees[_key(g, "report")]), 1)

    def test_keyword_arguments_bind_by_name(self):
        g = _graph({"m.py": """
            def f(a, b, *, c=1):
                return a

            def g(x):
                return f(b=x, a=1, c=2)
        """})
        (site,) = _sites(g, "g", "f")
        self.assertEqual({(b.expr, b.param, b.kind) for b in site.args},
                         {("x", "b", "keyword"), ("1", "a", "keyword"), ("2", "c", "keyword")})
        self.assertEqual(site.context, "return")

    def test_extra_positional_goes_to_vararg_and_unknown_keyword_to_kwargs(self):
        g = _graph({"m.py": """
            def f(a, *rest, **opts):
                return a

            def g():
                f(1, 2, 3, k=4)
        """})
        (site,) = _sites(g, "g", "f")
        self.assertEqual([(b.expr, b.param) for b in site.args],
                         [("1", "a"), ("2", "*rest"), ("3", "*rest"), ("4", "**opts")])
        self.assertEqual((site.unbound, site.context), ([], "statement"))

    def test_too_many_arguments_and_star_arguments_are_reported_unbound(self):
        g = _graph({"m.py": """
            def f(a):
                return a

            def g(xs, kw):
                f(1, 2)
                f(*xs)
                f(**kw)
        """})
        a, b, c = _sites(g, "g", "f")
        self.assertEqual(a.unbound, ["2"])
        self.assertEqual((b.unbound, b.args[0].kind), (["*xs"], "star"))
        self.assertEqual((c.unbound, c.args[0].kind), (["**kw"], "double_star"))


class TestMethodsAndResolution(unittest.TestCase):
    def test_receiver_is_not_an_argument_for_instance_calls_but_is_for_class_calls(self):
        g = _graph({"m.py": """
            class Cart:
                def put(self, item, qty):
                    return qty

                def go(self):
                    return self.put("x", 2)

            def use(c):
                a = c.put("y", 3)
                b = Cart.put(c, "z", 4)
                return a + b
        """})
        (inner,) = _sites(g, "Cart.go", "Cart.put")
        self.assertEqual([(b.expr, b.param) for b in inner.args], [("'x'", "item"), ("2", "qty")])
        via_instance, via_class = _sites(g, "use", "Cart.put")
        self.assertEqual([(b.expr, b.param) for b in via_instance.args], [("'y'", "item"), ("3", "qty")])
        self.assertEqual([(b.expr, b.param) for b in via_class.args],
                         [("c", "self"), ("'z'", "item"), ("4", "qty")])

    def test_ambiguous_receiver_gives_possible_records_one_per_candidate(self):
        g = _graph({"m.py": """
            class A:
                def run(self, x):
                    return x

            class B:
                def run(self, x):
                    return -x

            def go(obj):
                return obj.run(1)
        """})
        sites = _sites(g, "go")
        self.assertEqual(sorted(s.callee.split("::")[1] for s in sites), ["A.run", "B.run"])
        self.assertEqual({s.status for s in sites}, {"possible"})
        self.assertEqual(len({s.site_id for s in sites}), 1)  # same expression, two candidates

    def test_library_and_unknown_calls_are_unresolved_not_dropped(self):
        g = _graph({"m.py": "import json\n\ndef f(s):\n    return json.loads(s)\n"})
        (site,) = _sites(g, "f")
        self.assertEqual((site.status, site.callee, site.call_name), ("unresolved", None, "json.loads"))

    def test_cross_file_call_is_bound_to_the_imported_function(self):
        g = _graph({
            "lib.py": "def compute(a, b=0):\n    return a + b\n",
            "app.py": "from lib import compute\n\ndef run(x):\n    y = compute(x)\n    return y\n",
        })
        (site,) = _sites(g, "run", "compute")
        self.assertEqual((site.status, site.assigned_to), ("resolved", ["y"]))
        self.assertEqual([(b.expr, b.param) for b in site.args], [("x", "a")])

    def test_calls_to_a_function_are_found_from_the_callee_side(self):
        g = _graph({"m.py": """
            def h(v):
                return v

            def a():
                return h(1)

            def b():
                return h(2)
        """})
        callers = sorted(s.caller.split("::")[1] for s in g.call_sites_to(_key(g, "h")))
        self.assertEqual(callers, ["a", "b"])

    def test_line_points_at_the_call_in_the_file(self):
        g = _graph({"m.py": "def h():\n    return 1\n\n\ndef a():\n    x = 0\n    return h()\n"})
        (site,) = _sites(g, "a", "h")
        self.assertEqual(site.line, 7)

    def test_recursion_is_a_call_site_and_nested_function_calls_belong_to_the_nested_function(self):
        g = _graph({"m.py": """
            def fact(n):
                return 1 if n < 2 else n * fact(n - 1)

            def outer(v):
                def inner(w):
                    return fact(w)
                return inner(v)
        """})
        self.assertEqual([s.callee.split("::")[1] for s in _sites(g, "fact")], ["fact"])
        outer_calls = [s.call_name for s in _sites(g, "outer")]
        self.assertEqual(outer_calls, ["inner"])
        self.assertEqual([s.call_name for s in _sites(g, "outer.inner")], ["fact"])

    def test_call_site_serializes(self):
        g = _graph({"m.py": "def h(a):\n    return a\n\ndef f():\n    return h(1)\n"})
        d = _sites(g, "f", "h")[0].to_dict()
        self.assertEqual((d["status"], d["args"][0]), ("resolved", {"expr": "1", "param": "a", "kind": "positional"}))


if __name__ == "__main__":
    unittest.main()
