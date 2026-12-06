"""Regression tests for risks R4-R11 from the code-analyzer report."""
import contextlib
import io
import os
import tempfile
import textwrap
import unittest
from pathlib import Path

from analyzer.ai_reasoner import propose_optimization
from analyzer.cli import main
from analyzer.pipeline import analyze_codebase, slice_and_optimize_symbol
from analyzer.taint import analyze_taint_in_file
from analyzer.verifier import verify_optimization
import ast


class _Tmp(unittest.TestCase):
    def project(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name, text in files.items():
            path = Path(tmp.name, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(text), encoding="utf-8")
        return tmp.name

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as exc:  # argparse errors
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def rules(self, source):
        issues = analyze_codebase(self.project({"m.py": source})).issues
        return {i.rule_id for i in issues}


class TestR4ImportAliases(_Tmp):
    def test_aliased_dangerous_calls_are_found(self):
        cases = {
            "SEC-002": ["import os as o\ndef f(c):\n    o.system(c)\n",
                        "from os import system as s\ndef f(c):\n    s(c)\n",
                        "from os import system\ndef f(c):\n    system(c)\n",
                        "import subprocess as sp\ndef f(c):\n    sp.run(c, shell=True)\n",
                        "from subprocess import run as r\ndef f(c):\n    r(c, shell=True)\n"],
            "SEC-005": ["import pickle as pk\ndef f(d):\n    return pk.loads(d)\n",
                        "from pickle import loads\ndef f(d):\n    return loads(d)\n"],
            "SEC-006": ["from hashlib import md5\ndef f(d):\n    return md5(d)\n",
                        "import hashlib as h\ndef f(d):\n    return h.sha1(d)\n"],
            "SEC-007": ["import yaml as y\ndef f(s):\n    return y.load(s)\n"],
            "SEC-008": ["import requests as r\ndef f(u):\n    return r.get(u, verify=False)\n"],
            "SEC-009": ["from tempfile import mktemp\ndef f():\n    return mktemp()\n"],
        }
        for rule, sources in cases.items():
            for source in sources:
                with self.subTest(rule=rule, source=source):
                    self.assertIn(rule, self.rules(source))

    def test_lookalike_names_that_are_not_the_stdlib_are_not_flagged(self):
        for source in (
            "def system(x):\n    return x\ndef f():\n    system('a')\n",
            "import mylib as o\ndef f(c):\n    o.system(c)\n",
            "from mylib import md5\ndef f(d):\n    return md5(d)\n",
        ):
            with self.subTest(source=source):
                self.assertFalse(self.rules(source) & {"SEC-002", "SEC-006", "TAINT-002"})

    def test_aliased_sources_and_sinks_are_tainted(self):
        flagged = [
            "import os as o\ndef f():\n    v = input()\n    o.system(v)\n",
            "from os import environ\ndef f():\n    cmd = environ.get('X')\n    eval(cmd)\n",
            "from sys import argv\ndef f():\n    eval(argv[1])\n",
            "import subprocess as sp\ndef f():\n    sp.run(input(), shell=True)\n",
        ]
        for source in flagged:
            with self.subTest(source=source):
                found = analyze_taint_in_file("m.py", ast.parse(source))
                self.assertTrue(found, "no taint finding")
                self.assertEqual(found[0].origin_kind, "source")

    def test_aliased_sanitizer_still_cleans(self):
        source = ("import os\nfrom shlex import quote as q\ndef f():\n"
                  "    os.system('ls ' + q(input()))\n")
        self.assertEqual(analyze_taint_in_file("m.py", ast.parse(source)), [])


class TestR5TaintChain(unittest.TestCase):
    def test_taint_survives_a_long_call_chain_regardless_of_definition_order(self):
        depth = 9
        funcs = ["def main():\n    f%d(input())\n" % depth]
        funcs += [f"def f{i}(x):\n    f{i - 1}(x)\n" for i in range(depth, 0, -1)]
        funcs.append("def f0(x):\n    os.system(x)\n")
        source = "import os\n" + "\n".join(funcs)
        found = analyze_taint_in_file("m.py", ast.parse(source))
        self.assertEqual([f.origin_kind for f in found if f.rule_id == "TAINT-002"], ["caller"])


class TestR6DependencyGraph(_Tmp):
    def edges(self, files):
        graph = analyze_codebase(self.project(files)).dependency_graph
        return {(k.split("::")[1], c.split("::")[1]) for k, cs in graph.callees.items() for c in cs}

    def test_unique_function_resolves_without_an_import_the_parser_understands(self):
        edges = self.edges({
            "lib.py": "def compute():\n    return 1\n",
            "app.py": "from . import lib\n\ndef run():\n    return lib.compute()\n",
        })
        self.assertIn(("run", "compute"), edges)

    def test_container_methods_do_not_become_edges_to_unrelated_classes(self):
        edges = self.edges({
            "a.py": "class S:\n    def get(self):\n        return 1\n",
            "b.py": "def use(d):\n    return d.get('k')\n",
        })
        self.assertNotIn(("use", "S.get"), edges)

    def test_method_called_on_a_chained_receiver_still_resolves(self):
        # The parser records ``make().total()`` as the bare name ``total``.
        edges = self.edges({"a.py": ("class Cart:\n    def total(self):\n        return 1\n"
                                     "def make():\n    return Cart()\ndef run():\n    return make().total()\n")})
        self.assertIn(("run", "Cart.total"), edges)

    def test_bare_call_does_not_link_to_a_method_when_a_function_has_the_name(self):
        edges = self.edges({"a.py": ("class S:\n    def walk(self):\n        return 1\n"
                                     "def walk():\n    return 2\ndef run():\n    return walk()\n")})
        self.assertIn(("run", "walk"), edges)
        self.assertNotIn(("run", "S.walk"), edges)

    def test_real_method_calls_still_resolve(self):
        edges = self.edges({
            "a.py": ("class Cart:\n    def total(self):\n        return self.tax()\n"
                     "    def tax(self):\n        return 1\n"
                     "def checkout(c):\n    return c.total()\n"),
        })
        self.assertIn(("Cart.total", "Cart.tax"), edges)
        self.assertIn(("checkout", "Cart.total"), edges)


class TestR7ScanSurvivesBadFiles(_Tmp):
    def test_broken_symlink_does_not_abort_the_scan(self):
        root = self.project({"ok.py": "import os\n"})
        try:
            os.symlink(os.path.join(root, "nowhere.py"), os.path.join(root, "broken.py"))
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        summary = analyze_codebase(root)
        flagged = {Path(i.file_path).name for i in summary.issues if i.rule_id == "SYN-001"}
        self.assertEqual(flagged, {"broken.py"})
        self.assertIn("DEF-005", {i.rule_id for i in summary.issues if Path(i.file_path).name == "ok.py"})

    def test_extremely_deep_expression_does_not_abort_the_scan(self):
        root = self.project({"ok.py": "import os\n", "deep.py": "x = " + "+".join(["1"] * 6000) + "\n"})
        summary = analyze_codebase(root)
        flagged = {Path(i.file_path).name for i in summary.issues if i.rule_id == "SYN-001"}
        self.assertEqual(flagged, {"deep.py"})
        self.assertIn("DEF-005", {i.rule_id for i in summary.issues if Path(i.file_path).name == "ok.py"})

    def test_unreadable_file_is_reported_not_called_a_syntax_error(self):
        root = self.project({"deep.py": "x = " + "+".join(["1"] * 6000) + "\n"})
        issue = next(i for i in analyze_codebase(root).issues if i.rule_id == "SYN-001")
        self.assertNotEqual(issue.title, "Python syntax error")
        self.assertIn("deep", issue.description.lower())

    def test_internal_failure_exit_code_differs_from_fail_on(self):
        root = self.project({"ok.py": "x = 1\n"})
        from unittest import mock
        with mock.patch("analyzer.cli.analyze_codebase", side_effect=RuntimeError("boom")):
            code, _, err = self.run_cli("analyze", root, "--fail-on", "low")
        self.assertEqual(code, 3)
        self.assertIn("boom", err)
        self.assertNotIn("Traceback", err)


class TestR8Verifier(_Tmp):
    def verify(self, original, proposed, inputs):
        return verify_optimization("f", textwrap.dedent(original), textwrap.dedent(proposed), test_inputs=inputs)

    def test_int_and_float_results_are_different(self):
        r = self.verify("def f(a):\n    return 1\n", "def f(a):\n    return 1.0\n", [((0,), {})])
        self.assertFalse(r.verified)

    def test_bool_and_int_results_are_different(self):
        r = self.verify("def f(a):\n    return 1\n", "def f(a):\n    return True\n", [((0,), {})])
        self.assertFalse(r.verified)

    def test_nested_element_types_are_compared(self):
        r = self.verify("def f(a):\n    return [1, {'k': 2}]\n", "def f(a):\n    return [1, {'k': 2.0}]\n", [((0,), {})])
        self.assertFalse(r.verified)

    def test_identical_nan_results_match(self):
        code = "def f(a):\n    return float('nan')\n"
        self.assertTrue(self.verify(code, code, [((0,), {})]).verified)

    def test_equal_results_of_equal_type_still_pass(self):
        r = self.verify("def f(a):\n    return [x * 2 for x in a]\n", "def f(a):\n    return list(map(lambda x: x * 2, a))\n",
                        [(([1, 2],), {}), (([],), {})])
        self.assertTrue(r.verified, r.notes)

    def test_module_imports_are_available_to_the_target(self):
        root = self.project({"m.py": ("import math\n\ndef target(nums):\n"
                                      "    return sum([math.floor(n) for n in nums])\n")})
        summary = analyze_codebase(root)
        # Non-empty input: without the module's imports both versions die with the same NameError.
        _, _, _, verification = slice_and_optimize_symbol(summary, "target", test_inputs=[(([1.5, 2.5],), {})])
        self.assertTrue(verification.verified, verification.notes)

    def test_a_name_error_on_some_inputs_shared_by_both_versions_is_not_a_pass(self):
        code = "def f(a):\n    if a:\n        return missing_name(a)\n    return 0\n"
        r = self.verify(code, code, [((0,), {}), ((1,), {})])
        self.assertFalse(r.verified)
        self.assertIn("missing_name", " ".join(r.notes))

    def test_module_constants_the_target_reads_are_available(self):
        root = self.project({"m.py": "LIMIT = 3\n\ndef target(nums):\n    return sum([n + LIMIT for n in nums])\n"})
        _, _, _, verification = slice_and_optimize_symbol(analyze_codebase(root), "target", test_inputs=[(([1, 2],), {})])
        self.assertTrue(verification.verified, verification.notes)

    def test_a_name_error_shared_by_both_versions_is_not_a_pass(self):
        code = "def f(a):\n    return missing_name(a)\n"
        self.assertFalse(self.verify(code, code, [((1,), {})]).verified)

    def test_methods_are_verified_against_a_stand_in_self(self):
        root = self.project({"m.py": ("class C:\n    def target(self, nums):\n"
                                      "        return sum([n for n in nums])\n")})
        code, out, err = self.run_cli("slice", root, "C.target", "--verify")
        self.assertIn("Verification: PASSED", out, err)
        self.assertIn("stand-in", out)

    def test_methods_that_need_instance_state_are_not_reported_as_verified(self):
        root = self.project({"m.py": ("class C:\n    def target(self, nums):\n"
                                      "        return sum([n * self.k for n in nums])\n")})
        code, out, err = self.run_cli("slice", root, "C.target", "--verify")
        self.assertIn("Verification: NOT VERIFIED", out, err)


class TestR9Parser(_Tmp):
    def test_elif_chain_is_not_deeper_than_the_if_it_extends(self):
        root = self.project({"m.py": ("def f(x):\n    if x == 1:\n        return 1\n    elif x == 2:\n        return 2\n"
                                      "    elif x == 3:\n        return 3\n    elif x == 4:\n        return 4\n    return 0\n")})
        fn = next(iter(analyze_codebase(root).ast_infos.values())).functions["f"]
        self.assertEqual(fn.max_nesting_depth, 1)
        self.assertEqual(fn.cyclomatic_complexity, 5)

    def test_real_nesting_inside_elif_still_counts(self):
        root = self.project({"m.py": ("def f(x, y):\n    if x:\n        return 1\n    elif y:\n        for i in y:\n"
                                      "            return i\n    return 0\n")})
        fn = next(iter(analyze_codebase(root).ast_infos.values())).functions["f"]
        self.assertEqual(fn.max_nesting_depth, 2)

    def test_reexport_is_matched_by_module_path_not_file_stem(self):
        root = self.project({"a/utils.py": "import json\n", "b/utils.py": "import json\n",
                             "main.py": "from b.utils import json\n"})
        issues = analyze_codebase(root).issues
        flagged = {Path(i.file_path).parent.name for i in issues if i.rule_id == "DEF-005" and Path(i.file_path).name == "utils.py"}
        self.assertEqual(flagged, {"a"})

    def test_relative_reexport_still_counts(self):
        root = self.project({"pkg/a.py": "import json\n", "pkg/b.py": "from .a import json\nprint(json)\n"})
        issues = analyze_codebase(root).issues
        self.assertEqual([i for i in issues if i.rule_id == "DEF-005"], [])

    def test_nested_class_method_slice_includes_its_owner_class(self):
        root = self.project({"m.py": ("class Outer:\n    class Inner:\n        K = 1\n        def __init__(self):\n"
                                      "            self.v = self.K\n        def m(self, x):\n            return x + self.K\n")})
        summary = analyze_codebase(root)
        sl, _, _, _ = slice_and_optimize_symbol(summary, "Outer.Inner.m", run_verification=False)
        self.assertIn("Outer.Inner", sl.included_classes)
        self.assertIn("K = 1", sl.sliced_code)
        self.assertIn("def __init__", sl.sliced_code)

    def test_class_defined_inside_a_function_is_recorded(self):
        root = self.project({"m.py": "def make():\n    class Local:\n        def q(self):\n            return 2\n    return Local\n"})
        info = next(iter(analyze_codebase(root).ast_infos.values()))
        self.assertIn("make.Local", info.classes)


class TestR10Comments(unittest.TestCase):
    def propose(self, source):
        source = textwrap.dedent(source)
        from analyzer.models import Issue  # noqa: F401
        return propose_optimization(source, "target", "m.py", [], None)

    def test_comments_survive_a_rewrite_where_their_line_is_unchanged(self):
        proposal = self.propose('''
            def target(nums):
                # total of everything
                count = len(nums)  # how many
                return sum([n for n in nums])
        ''')
        self.assertIn("# total of everything", proposal.proposed_code)
        self.assertIn("count = len(nums)  # how many", proposal.proposed_code)
        compile(proposal.proposed_code, "<t>", "exec")

    def test_comment_on_a_rewritten_line_is_reported_as_not_carried_over(self):
        proposal = self.propose('''
            def target(nums):
                return sum([n for n in nums])  # keep this note
        ''')
        self.assertIn("keep this note", proposal.rationale)
        self.assertIn("not carried over", proposal.rationale)

    def test_no_note_when_nothing_was_lost(self):
        proposal = self.propose('''
            def target(nums):
                return sum([n for n in nums])
        ''')
        self.assertNotIn("not carried over", proposal.rationale)

    def test_hash_inside_a_string_is_not_a_comment(self):
        proposal = self.propose('''
            def target(nums):
                tag = "# not a comment"
                return sum([n for n in nums])
        ''')
        self.assertNotIn("not carried over", proposal.rationale)


class TestR11FriendlyErrors(_Tmp):
    def assert_clean_error(self, argv):
        code, out, err = self.run_cli(*argv)
        self.assertEqual(code, 2, (out, err))
        self.assertTrue(err.startswith("error:") or "\nerror:" in err, err)
        self.assertNotIn("Traceback", err)

    def test_cfg_missing_file(self):
        self.assert_clean_error(["cfg", os.path.join(tempfile.gettempdir(), "no_such_file_zz.py"), "f"])

    def test_cfg_syntax_error(self):
        root = self.project({"bad.py": "def f(:\n"})
        self.assert_clean_error(["cfg", os.path.join(root, "bad.py"), "f"])

    def test_taint_missing_file(self):
        self.assert_clean_error(["taint", os.path.join(tempfile.gettempdir(), "no_such_file_zz.py")])

    def test_taint_syntax_error(self):
        root = self.project({"bad.py": "def f(:\n"})
        self.assert_clean_error(["taint", os.path.join(root, "bad.py")])

    def test_taint_undecodable_file(self):
        root = self.project({})
        Path(root, "bin.py").write_bytes(b"\xff\xfe\x00bad")
        self.assert_clean_error(["taint", os.path.join(root, "bin.py")])

    def test_html_report_to_unwritable_path(self):
        root = self.project({"ok.py": "x = 1\n"})
        self.assert_clean_error(["analyze", root, "--html", os.path.join(root, "ok.py", "r.html")])

    def test_sarif_report_to_unwritable_path(self):
        root = self.project({"ok.py": "x = 1\n"})
        self.assert_clean_error(["analyze", root, "--sarif", os.path.join(root, "ok.py", "r.sarif")])

    def test_cfg_function_not_found_is_still_exit_1(self):
        root = self.project({"ok.py": "def g():\n    return 1\n"})
        code, _, err = self.run_cli("cfg", os.path.join(root, "ok.py"), "f")
        self.assertEqual(code, 1)
        self.assertIn("not found", err)


if __name__ == "__main__":
    unittest.main()
