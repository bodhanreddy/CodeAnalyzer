import ast
import textwrap
import unittest

from analyzer.program_dependence_graph import build_pdg


def _pdg(code):
    src = textwrap.dedent(code).lstrip("\n")
    fn = next(n for n in ast.parse(src).body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
    return build_pdg(fn)


def _back(pdg, line, var=None):
    node = pdg.node_at_line(line)
    got = pdg.backward_slice([node.id], {var} if var else None)
    return {pdg.nodes[n].line for n in got if n > 1}


def _fwd(pdg, line):
    node = pdg.node_at_line(line)
    return {pdg.nodes[n].line for n in pdg.forward_slice([node.id]) if n > 1}


class TestDataDependence(unittest.TestCase):
    def test_straight_line_slice_drops_unrelated_statements(self):
        p = _pdg("""
            def f(a, b):
                x = a + 1
                y = b * 2
                z = x * 3
                return z
        """)
        self.assertEqual(_back(p, 5), {2, 4, 5})  # not line 3 (y)
        self.assertEqual(p.parameters_reached(p.backward_slice([p.node_at_line(5).id])), {"a"})

    def test_reassignment_kills_the_earlier_definition(self):
        p = _pdg("""
            def f(a):
                x = a
                x = 10
                return x
        """)
        self.assertEqual(_back(p, 4), {3, 4})

    def test_both_branch_definitions_reach_the_join(self):
        p = _pdg("""
            def f(c, a, b):
                if c:
                    x = a
                else:
                    x = b
                return x
        """)
        self.assertEqual(_back(p, 6), {2, 3, 5, 6})
        self.assertEqual(p.parameters_reached(p.backward_slice([p.node_at_line(6).id])), {"a", "b", "c"})

    def test_loop_carried_definition_reaches_its_own_use(self):
        p = _pdg("""
            def f(items):
                total = 0
                for i in items:
                    total = total + i
                return total
        """)
        self.assertEqual(_back(p, 5), {2, 3, 4, 5})
        into_update = {p.nodes[e.src].line for e in p.data_edges if e.dst == p.node_at_line(4).id and e.var == "total"}
        self.assertEqual(into_update, {2, 4})  # the initial value and its own previous iteration

    def test_container_mutation_is_a_weak_definition(self):
        p = _pdg("""
            def f(a, b):
                out = []
                out.append(a)
                out.append(b)
                return out
        """)
        self.assertEqual(_back(p, 5), {2, 3, 4, 5})
        # a subscript store keeps the earlier definition alive too
        p = _pdg("""
            def g(k, v):
                d = {}
                d[k] = v
                return d
        """)
        self.assertEqual(_back(p, 4), {2, 3, 4})

    def test_slice_on_one_variable_ignores_the_other_use(self):
        p = _pdg("""
            def f(a, b):
                x = a
                y = b
                return x + y
        """)
        self.assertEqual(_back(p, 4, "x"), {2, 4})
        self.assertEqual(_back(p, 4), {2, 3, 4})

    def test_unreached_names_are_free_uses(self):
        p = _pdg("""
            def f(a):
                return a + LIMIT
        """)
        self.assertEqual(p.free_uses[p.node_at_line(2).id], {"LIMIT"})

    def test_walrus_comprehension_and_lambda_variables(self):
        p = _pdg("""
            def f(items, k):
                if (n := len(items)) > 2:
                    return [x * k for x in items]
                return n
        """)
        self.assertEqual(p.node_at_line(3).uses, {"items", "k"})  # x is a comprehension variable, not a use
        self.assertIn("n", p.node_at_line(2).defs)

    def test_lambda_and_comprehension_variables_hide_only_their_own_scope(self):
        p = _pdg("""
            def f(x, r):
                x = x + 1
                z = x + (lambda x: x)(1)
                i = 2
                i = i * 2
                t = i + sum(i for i in r)
                return z, t
        """)
        self.assertIn("x", p.node_at_line(3).uses)   # the outer x is still read
        self.assertIn("i", p.node_at_line(6).uses)   # and so is the outer i
        self.assertIn(2, _back(p, 3))                # so line 2 stays in z's slice
        self.assertIn(5, _back(p, 6))

    def test_forward_slice(self):
        p = _pdg("""
            def f(a, b):
                x = a
                y = x + 1
                z = b
                return y
        """)
        self.assertEqual(_fwd(p, 2), {2, 3, 5})


class TestControlDependence(unittest.TestCase):
    def test_statement_in_a_branch_depends_on_the_condition(self):
        p = _pdg("""
            def f(c, a):
                x = 0
                if c:
                    x = a
                return x
        """)
        self.assertEqual(_back(p, 4), {3, 4})  # the assignment depends on the guard, not on x = 0
        self.assertEqual(_back(p, 5), {2, 3, 4, 5})  # x = 0 is overwritten only on one path
        self.assertEqual(p.parameters_reached(p.backward_slice([p.node_at_line(4).id])), {"a", "c"})

    def test_statement_after_an_early_return_depends_on_the_guard(self):
        p = _pdg("""
            def f(x, y):
                if x < 0:
                    return None
                z = y * 2
                return z
        """)
        self.assertIn(2, _back(p, 4))  # reaching line 4 depends on `x < 0` being false
        self.assertEqual(_back(p, 2), {2})  # the guard itself depends on nothing but the parameter

    def test_loop_body_depends_on_the_loop_header(self):
        p = _pdg("""
            def f(items):
                n = 0
                for i in items:
                    n += 1
                return n
        """)
        body = p.node_at_line(4).id
        self.assertIn(p.node_at_line(3).id, {a for a, b in p.control_edges if b == body})

    def test_top_level_statements_depend_on_entry_and_unrelated_ones_do_not_depend_on_each_other(self):
        p = _pdg("""
            def f(a):
                x = a
                y = 1
                return x
        """)
        self.assertIn(2, _back(p, 4))
        self.assertNotIn(3, _back(p, 4))

    def test_break_and_continue_create_dependence(self):
        p = _pdg("""
            def f(items, stop):
                out = 0
                for i in items:
                    if i == stop:
                        break
                    out += i
                return out
        """)
        self.assertEqual(p.parameters_reached(p.backward_slice([p.node_at_line(7).id])), {"items", "stop"})
        self.assertIn(4, _back(p, 6))

    def test_infinite_loop_does_not_break_the_analysis(self):
        p = _pdg("""
            def f(a):
                while True:
                    a = a + 1
                    if a > 3:
                        break
                return a
        """)
        self.assertIn(3, _back(p, 6))

    def test_try_except_handler_depends_on_the_body(self):
        p = _pdg("""
            def f(s):
                v = 0
                try:
                    v = int(s)
                except ValueError:
                    v = -1
                return v
        """)
        got = _back(p, 7)
        self.assertTrue({4, 6} <= got)  # the try result and the handler value
        self.assertNotIn(2, got)  # v = 0 is overwritten on the normal path and in the handler

    def test_with_and_match(self):
        p = _pdg("""
            def f(path, kind):
                with open(path) as fh:
                    data = fh.read()
                match kind:
                    case "a":
                        r = data
                    case _:
                        r = ""
                return r
        """)
        got = _back(p, 9)
        self.assertTrue({2, 3, 6, 8} <= got)
        self.assertEqual(p.parameters_reached(p.backward_slice([p.node_at_line(9).id])), {"path", "kind"})


class TestReachability(unittest.TestCase):
    def test_unreachable_statements_are_flagged_and_never_sliced_in(self):
        p = _pdg("""
            def f(a):
                return a
                x = 1
                return x
        """)
        dead = p.node_at_line(3)
        self.assertFalse(dead.reachable)
        self.assertEqual(p.backward_slice([p.node_at_line(4).id]), set())

    def test_constant_false_branch_is_pruned(self):
        p = _pdg("""
            def f(a):
                if False:
                    a = 99
                return a
        """)
        self.assertFalse(p.node_at_line(3).reachable)
        self.assertEqual(_back(p, 4), {4})

    def test_bounded_slice(self):
        p = _pdg("""
            def f(a):
                b = a
                c = b
                d = c
                return d
        """)
        got = p.backward_slice([p.node_at_line(5).id], max_nodes=2)
        self.assertEqual(len(got), 2)  # bounded, but not empty

    def test_to_dict_is_serializable(self):
        import json
        p = _pdg("def f(a):\n    return a\n")
        json.dumps(p.to_dict())


if __name__ == "__main__":
    unittest.main()


class TestRealCode(unittest.TestCase):
    def test_every_function_of_the_analyzer_itself_builds_and_is_control_dependent(self):
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent / "analyzer"
        count = 0
        for path in sorted(root.glob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    pdg = build_pdg(node, node.name)
                    depends = {b for _, b in pdg.control_edges}
                    orphans = [n.id for n in pdg.nodes.values() if n.id > 1 and n.reachable and n.id not in depends]
                    self.assertEqual(orphans, [], f"{path.name}:{node.name}")
                    count += 1
        self.assertGreater(count, 100)

    def test_cli_slices_a_line(self):
        import contextlib
        import io
        import tempfile
        from pathlib import Path
        from analyzer.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "m.py"
            f.write_text("def f(a, b):\n    x = a\n    y = b\n    return x\n", encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["pdg", str(f), "f", "--line", "4"])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("x = a", text)
        self.assertNotIn("y = b", text)
        self.assertIn("Parameters reached: a", text)
