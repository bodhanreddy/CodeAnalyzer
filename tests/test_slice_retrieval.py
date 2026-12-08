import contextlib
import io
import json
import tempfile
import textwrap
import unittest
from pathlib import Path

from analyzer.cli import main
from analyzer.pipeline import analyze_codebase
from analyzer.slice_retrieval import retrieve_context

CODE = """
    def helper(x, unused):
        return x + 1

    def noise():
        print("noise")

    def top(a, b):
        r = helper(a, b)
        noise()
        return r
"""


class TestRetrieval(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "m.py").write_text(textwrap.dedent(CODE).lstrip("\n"), encoding="utf-8")
        self.graph = analyze_codebase(str(self.root)).dependency_graph

    def tearDown(self):
        self.tmp.cleanup()

    def test_included_statements_have_reasons_and_excluded_functions_are_named(self):
        res = retrieve_context(self.graph, "top")
        names = [f.qualname for f in res.included]
        self.assertEqual(names, ["top", "helper"])
        self.assertTrue(all(f.reasons for f in res.included))
        self.assertNotIn("print", res.render())
        self.assertEqual([e.qualname for e in res.excluded], ["noise"])
        self.assertIn("dependence path", res.excluded[0].reason)
        self.assertTrue(any("unused" in n.reason or "b" in n.reason for n in res.dropped_args))

    def test_budget_drops_deepest_functions_and_says_so(self):
        full = retrieve_context(self.graph, "top")
        res = retrieve_context(self.graph, "top", token_budget=full.tokens - 1)
        self.assertEqual([f.qualname for f in res.included], ["top"])
        self.assertTrue(any("budget" in e.reason for e in res.excluded))

    def test_line_criterion(self):
        res = retrieve_context(self.graph, "top", line=9)
        self.assertEqual(res.criterion, "line 9")

    def test_cli_text_and_json_and_errors(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["retrieve", str(self.root), "top"]), 0)
        self.assertIn("Left out:", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["retrieve", str(self.root), "top", "--json"]), 0)
        self.assertIn("included", json.loads(out.getvalue()))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(main(["retrieve", str(self.root), "nope"]), 2)


if __name__ == "__main__":
    unittest.main()
