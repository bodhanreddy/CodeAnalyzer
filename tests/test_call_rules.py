"""One row per call rule: a snippet that must fire and one that must not.

To cover a new rule added in analyzer/call_rules.py, append a row to CASES.
"""
import tempfile
import unittest
from pathlib import Path

from analyzer.call_rules import CALL_RULES
from analyzer.pipeline import analyze_codebase


def _ids(code: str):
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "m.py"
        f.write_text(code, encoding="utf-8")
        return [i.rule_id for i in analyze_codebase(str(f)).issues]


# (rule_id, code that must trigger it, code that must NOT trigger it)
CASES = [
    ("SEC-001", "eval(s)\n", "import ast\nast.literal_eval(s)\n"),
    ("SEC-002", "import os\nos.system(c)\n", "import subprocess\nsubprocess.run(['ls'])\n"),
    ("SEC-004", "def f(cur, n):\n    cur.execute(f'select {n}')\n", "def f(cur, n):\n    cur.execute('select ?', (n,))\n"),
    ("SEC-005", "import pickle\npickle.loads(b)\n", "import json\njson.loads(b)\n"),
    ("SEC-006", "import hashlib\nhashlib.md5(b)\n", "import hashlib\nhashlib.sha256(b)\n"),
    ("SEC-007", "import yaml\nyaml.load(s)\n", "import yaml\nyaml.load(s, Loader=yaml.SafeLoader)\n"),
    ("SEC-008", "import requests\nrequests.get(u, verify=False)\n", "import requests\nrequests.get(u)\n"),
    ("SEC-009", "import tempfile\ntempfile.mktemp()\n", "import tempfile\ntempfile.mkdtemp()\n"),
    ("OPT-004", "def f(a):\n    return sum([x for x in a])\n", "def f(a):\n    return sum(x for x in a)\n"),
    ("OPT-009", "def f(h):\n    return h.readlines()\n", "def f(h):\n    return list(h)\n"),
    ("OPT-006",
     "def f(a, b):\n    for x in a:\n        for y in b:\n            a.index(y)\n",
     "def f(a, b):\n    for x in a:\n        a.index(x)\n"),
]


class TestCallRules(unittest.TestCase):
    def test_every_rule_fires_on_bad_code_and_stays_quiet_on_good_code(self):
        for rule_id, bad, good in CASES:
            with self.subTest(rule=rule_id):
                self.assertIn(rule_id, _ids(bad))
                self.assertNotIn(rule_id, _ids(good))

    def test_every_registered_rule_has_a_test_case(self):
        self.assertEqual(len(CALL_RULES), len(CASES))


class TestSuppression(unittest.TestCase):
    def test_bare_noqa_silences_line(self):
        self.assertNotIn("SEC-001", _ids("eval(s)  # noqa\n"))

    def test_noqa_with_matching_id_silences(self):
        self.assertNotIn("SEC-001", _ids("eval(s)  # noqa: SEC-001\n"))

    def test_noqa_with_other_id_does_not_silence(self):
        self.assertIn("SEC-001", _ids("eval(s)  # noqa: DEF-005\n"))

    def test_noqa_on_def_line_silences_function_finding(self):
        code = "def f():  # noqa: DEF-006\n    unused = 1\n    return 2\n"
        self.assertNotIn("DEF-006", _ids(code))

    def test_findings_carry_the_flagged_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "m.py"
            f.write_text("x = 1\neval(s)\n", encoding="utf-8")
            issue = next(i for i in analyze_codebase(str(f)).issues if i.rule_id == "SEC-001")
        self.assertEqual(issue.snippet, "eval(s)")

    def test_ignore_rules_option_hides_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "m.py"
            f.write_text("eval(s)\n", encoding="utf-8")
            ids = [i.rule_id for i in analyze_codebase(str(f), ignore_rules=["sec-001"]).issues]
        self.assertNotIn("SEC-001", ids)


if __name__ == "__main__":
    unittest.main()
