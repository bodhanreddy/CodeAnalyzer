import ast
import tempfile
import unittest
from pathlib import Path

from analyzer.pipeline import analyze_codebase
from analyzer.taint import analyze_taint_in_file, analyze_taint_project


def _t(code):
    return analyze_taint_in_file("m.py", ast.parse(code))


def _project(files):
    trees = {name: ast.parse(src) for name, src in files.items()}
    return analyze_taint_project(trees, {n: n.removesuffix(".py") for n in files})


class TestParametersAreNotSources(unittest.TestCase):
    def test_param_with_only_constant_callers_is_not_reported(self):
        code = "def read(p):\n    return open(p)\n\ndef main():\n    return read('a.txt')\n"
        self.assertEqual(_t(code), [])

    def test_uncalled_function_param_is_only_a_possible_low_confidence_flow(self):
        code = "def q(cur, name):\n    sql = 'select ' + name\n    cur.execute(sql)\n"
        (f,) = _t(code)
        self.assertEqual((f.rule_id, f.origin_kind, f.confidence), ("TAINT-001", "parameter", "low"))

    def test_path_sink_on_param_is_not_reported_when_uncalled(self):
        self.assertEqual(_t("def read(p):\n    return open(p)\n"), [])

    def test_real_source_is_reported_with_high_confidence(self):
        (f,) = _t("def f():\n    return open(input())\n")
        self.assertEqual((f.rule_id, f.origin_kind, f.confidence), ("TAINT-004", "source", "high"))


class TestInterprocedural(unittest.TestCase):
    def test_source_passed_to_helper_reaches_sink_inside_helper(self):
        code = "def read(p):\n    return open(p)\n\ndef main():\n    return read(input())\n"
        (f,) = _t(code)
        self.assertEqual((f.rule_id, f.line, f.origin_kind), ("TAINT-004", 2, "caller"))
        self.assertTrue(any(step.startswith("call:read") for step in f.trace))

    def test_chain_through_two_helpers(self):
        code = (
            "def a(x):\n    return b(x)\n\n"
            "def b(y):\n    return open(y)\n\n"
            "def main():\n    return a(input())\n"
        )
        (f,) = _t(code)
        self.assertEqual((f.line, f.origin_kind), (5, "caller"))

    def test_return_value_carries_taint(self):
        code = "def get():\n    return input()\n\ndef main():\n    return open(get())\n"
        self.assertEqual([f.rule_id for f in _t(code)], ["TAINT-004"])

    def test_helper_that_ignores_its_argument_does_not_propagate(self):
        code = "def label(x):\n    return 'fixed'\n\ndef main():\n    return open(label(input()))\n"
        self.assertEqual(_t(code), [])

    def test_across_files(self):
        found = _project({
            "util.py": "def read(p):\n    return open(p)\n",
            "app.py": "from util import read\n\ndef main():\n    return read(input())\n",
        })
        self.assertEqual([(f.file_path, f.line, f.origin_kind) for f in found], [("util.py", 2, "caller")])

    def test_keyword_and_method_binding(self):
        code = (
            "class C:\n"
            "    def read(self, path):\n        return open(path)\n"
            "    def go(self):\n        return self.read(path=input())\n"
        )
        (f,) = _t(code)
        self.assertEqual((f.line, f.origin_kind, f.function), (3, "caller", "C.read"))

    def test_recursion_terminates(self):
        code = "def f(x):\n    return f(x) if x else open(x)\n\ndef main():\n    return f(input())\n"
        self.assertEqual(len(_t(code)), 1)


class TestSanitizers(unittest.TestCase):
    def test_int_clears_all_sinks(self):
        self.assertEqual(_t("def f():\n    n = int(input())\n    q = 'x' + str(n)\n    cur.execute(q)\n"), [])

    def test_shlex_quote_clears_command_sink_only(self):
        ok = "import os, shlex\ndef f():\n    c = shlex.quote(input())\n    cmd = 'ls ' + c\n    os.popen(cmd)\n"
        self.assertEqual(_t(ok), [])
        wrong = "import shlex\ndef f():\n    c = shlex.quote(input())\n    open(c)\n"
        self.assertEqual([x.rule_id for x in _t(wrong)], ["TAINT-004"])

    def test_sanitizing_only_one_branch_does_not_clear_taint(self):
        code = (
            "def f(flag):\n    v = input()\n    if flag:\n        v = int(v)\n    return open(v)\n"
        )
        self.assertEqual([x.rule_id for x in _t(code)], ["TAINT-004"])


class TestModuleLevel(unittest.TestCase):
    def test_script_style_code_is_traced(self):
        (f,) = _t("name = input()\nopen(name)\n")
        self.assertEqual((f.rule_id, f.function), ("TAINT-004", ""))

    def test_container_assignment_taints_the_container(self):
        code = "def f():\n    d = {}\n    d['k'] = input()\n    return open(d)\n"
        self.assertEqual([x.rule_id for x in _t(code)], ["TAINT-004"])


class TestIntegration(unittest.TestCase):
    def test_possible_flow_is_low_severity_in_the_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "m.py"
            f.write_text("def q(cur, name):\n    sql = 'x' + name\n    cur.execute(sql)\n", encoding="utf-8")
            issues = [i for i in analyze_codebase(str(f)).issues if i.rule_id == "TAINT-001"]
        self.assertEqual([(i.severity.value, i.title) for i in issues], [("low", "Possible taint flow: SQL Injection (.execute)")])


if __name__ == "__main__":
    unittest.main()
