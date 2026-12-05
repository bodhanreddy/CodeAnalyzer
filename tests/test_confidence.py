import re
import tempfile
import unittest
from pathlib import Path

from analyzer.cli import apply_confidence_filter
from analyzer.confidence import CONFIDENCE_LEVELS, RULE_CONFIDENCE, at_least
from analyzer.pipeline import analyze_codebase, slice_and_optimize_symbol

ANALYZER_DIR = Path(__file__).resolve().parent.parent / "analyzer"


def _project(files):
    tmp = tempfile.TemporaryDirectory()
    for name, src in files.items():
        (Path(tmp.name) / name).write_text(src, encoding="utf-8")
    return tmp


class TestConfidenceTable(unittest.TestCase):
    def test_every_rule_id_in_the_code_has_an_explicit_confidence(self):
        ids = set()
        for path in ANALYZER_DIR.glob("*.py"):
            if path.name in {"confidence.py", "taint.py"}:
                continue
            ids |= set(re.findall(r'"((?:DEF|SEC|OPT|CMP|SYN)-\d+)"', path.read_text(encoding="utf-8")))
        ids |= {"TAINT-001", "TAINT-002", "TAINT-003", "TAINT-004"}
        self.assertEqual(sorted(ids - set(RULE_CONFIDENCE)), [])

    def test_levels_are_valid_and_ordered(self):
        self.assertTrue(set(RULE_CONFIDENCE.values()) <= set(CONFIDENCE_LEVELS))
        self.assertTrue(at_least("high", "medium") and at_least("medium", "medium"))
        self.assertFalse(at_least("low", "medium"))


class TestAssignment(unittest.TestCase):
    def _issues(self, code):
        with _project({"m.py": code}) as d:
            return {i.rule_id: i for i in analyze_codebase(d).issues}

    def test_pattern_findings_get_graded(self):
        got = self._issues("def f(a=[]):\n    return a\n\ndef g(x):\n    return x == None\n")
        self.assertEqual(got["DEF-001"].confidence, "high")

    def test_possible_taint_flow_is_low_but_traced_flow_is_high(self):
        got = self._issues("def q(cur, name):\n    s = 'x' + name\n    cur.execute(s)\n")
        self.assertEqual(got["TAINT-001"].confidence, "low")
        got = self._issues("def r():\n    return open(input())\n")
        self.assertEqual(got["TAINT-004"].confidence, "high")

    def test_pattern_finding_traced_by_taint_is_upgraded(self):
        plain = self._issues("def f(code):\n    return eval(code)\n")["SEC-001"]
        traced = self._issues("def f():\n    return eval(input())\n")["SEC-001"]
        self.assertEqual((plain.confidence, traced.confidence), ("medium", "high"))


class TestCliFilter(unittest.TestCase):
    def test_filter_hides_low_and_reports_how_many(self):
        code = "import os\n\ndef f(a=[]):\n    return a\n\ndef g(x):\n" + "".join(f"    if x == {i}:\n        return {i}\n" for i in range(12)) + "    return 0\n"
        with _project({"m.py": code}) as d:
            data = analyze_codebase(d).to_dict()
        shown = apply_confidence_filter(data, "medium")
        self.assertGreater(shown["hidden_by_confidence"], 0)
        self.assertTrue(all(i["confidence"] != "low" for i in shown["issues"]))
        self.assertEqual(shown["total_issues"], len(shown["issues"]))
        everything = apply_confidence_filter(data, "low")
        self.assertEqual(everything["hidden_by_confidence"], 0)
        self.assertEqual(len(everything["issues"]), len(data["issues"]))


class TestSliceRelevance(unittest.TestCase):
    def test_slice_keeps_target_findings_and_drops_noise(self):
        files = {
            "m.py": (
                "API_KEY = 'sk-live-abcdef123456'\n\n"
                "def helper(rows):\n    return sum([r for r in rows])\n\n"
                "def target(rows, key=API_KEY):\n    a = helper(rows)\n    return open(rows)\n"
            ),
        }
        with _project(files) as d:
            summary = analyze_codebase(d)
            ctx, _, _, _ = slice_and_optimize_symbol(summary, "target", run_verification=False)
        ids = {i.rule_id for i in ctx.issues}
        self.assertNotIn("OPT-004", ids)  # optimization advice about a dependency
        self.assertEqual(ctx.excluded["findings_omitted"]["dependency_suggestions"], 1)

    def test_min_confidence_low_brings_back_hints(self):
        code = "def t(x):\n    r = 0\n" + "".join(f"    if x == {i}:\n        r += {i}\n" for i in range(12)) + "    return r\n"
        with _project({"m.py": code}) as d:
            summary = analyze_codebase(d)
            default, _, _, _ = slice_and_optimize_symbol(summary, "t", run_verification=False)
            low, _, _, _ = slice_and_optimize_symbol(summary, "t", run_verification=False, min_confidence="low")
        self.assertNotIn("CMP-001", {i.rule_id for i in default.issues})
        self.assertIn("CMP-001", {i.rule_id for i in low.issues})


if __name__ == "__main__":
    unittest.main()
