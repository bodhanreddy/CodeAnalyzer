import ast
import tempfile
import unittest
from pathlib import Path

from analyzer.bytecode_analyzer import profile_bytecode
from analyzer.cfg_taint import analyze_taint_in_file, build_cfg
from analyzer.patcher import apply_verified_patch, generate_unified_diff
from analyzer.pipeline import analyze_codebase, slice_and_optimize_symbol
from analyzer.reporter import render_html_report
from analyzer.verifier import verify_optimization


class TestV2Capabilities(unittest.TestCase):
    def test_cfg_unreachable_detection(self):
        code = (
            "def f(x):\n"
            "    if False:\n"
            "        y = 1\n"
            "    return x\n"
            "    z = 2\n"
        )
        tree = ast.parse(code)
        cfg = build_cfg(tree.body[0], "f")
        self.assertGreaterEqual(len(cfg.unreachable_lines), 2)
        self.assertIn(3, cfg.unreachable_lines)
        self.assertIn(5, cfg.unreachable_lines)

    def test_taint_tracking_source_to_sink(self):
        code = (
            "def search(cursor, user_input):\n"
            "    q = f'SELECT * FROM t WHERE name = {user_input}'\n"
            "    return cursor.execute(q)\n"
        )
        tree = ast.parse(code)
        findings = analyze_taint_in_file("app.py", tree)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "TAINT-001")
        self.assertTrue(any("assign:q" in step for step in findings[0].trace))

    def test_bytecode_profiler_and_fuzz_verification(self):
        orig = "def sum_sq(nums):\n    return sum([x * x for x in nums])\n"
        opt = "def sum_sq(nums):\n    return sum((x * x for x in nums))\n"
        bc_orig = profile_bytecode(orig, "sum_sq")
        bc_opt = profile_bytecode(opt, "sum_sq")
        self.assertGreater(bc_orig.instruction_count, 0)
        self.assertGreater(bc_opt.instruction_count, 0)

        # Auto-fuzz verification (no explicit test_inputs)
        res = verify_optimization("sum_sq", orig, opt, test_inputs=None, iterations=10)
        self.assertTrue(res.verified)
        self.assertGreater(res.tests_run, 0)

    def test_patcher_and_html_reporter(self):
        sample_dir = Path(__file__).resolve().parent.parent / "sample_project"
        summary = analyze_codebase(str(sample_dir), exclude_tests=True)
        nums = [1, -2, 3, 4]
        ctx, _, proposal, ver = slice_and_optimize_symbol(
            summary, "total_positive_squares", test_inputs=[((nums,), {})], iterations=10
        )
        self.assertIsNotNone(proposal)
        self.assertIsNotNone(ver)
        diff = generate_unified_diff(proposal)
        self.assertIn("--- a/", diff)
        self.assertIn("+++ b/", diff)

        dry_diff = apply_verified_patch(proposal, ver, dry_run=True)
        self.assertEqual(diff, dry_diff)

        with tempfile.TemporaryDirectory() as tmp:
            out_html = Path(tmp) / "report.html"
            rendered = render_html_report(summary, str(out_html), ctx, proposal, ver)
            self.assertTrue(Path(rendered).exists())
            content = Path(rendered).read_text(encoding="utf-8")
            self.assertIn("Intelligent Code Analysis", content)
            self.assertIn("TAINT-", content)


if __name__ == "__main__":
    unittest.main()
