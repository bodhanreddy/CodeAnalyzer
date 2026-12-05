import unittest
from pathlib import Path

from analyzer.pipeline import analyze_codebase, slice_and_optimize_symbol


SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_project"


class TestPipelineE2E(unittest.TestCase):
    def test_end_to_end_optimization_and_verification(self):
        summary = analyze_codebase(str(SAMPLE_DIR), exclude_tests=True)
        self.assertGreaterEqual(summary.total_functions, 8)
        self.assertGreaterEqual(len(summary.issues), 10)

        rows = [{"id": i, "name": f"n{i}", "score": i} for i in range(100)]
        ctx, prompt, proposal, verification = slice_and_optimize_symbol(
            summary,
            "build_csv_report",
            test_inputs=[((rows,), {})],
            iterations=20,
        )
        self.assertGreater(ctx.reduction_pct, 50.0)
        self.assertIn("OPT-001", prompt)
        self.assertIsNotNone(proposal)
        self.assertIsNotNone(verification)
        self.assertTrue(verification.verified)

    def test_sum_generator_optimization_e2e(self):
        summary = analyze_codebase(str(SAMPLE_DIR), exclude_tests=True)
        nums = list(range(-50, 200))
        ctx, _, proposal, verification = slice_and_optimize_symbol(
            summary,
            "total_positive_squares",
            test_inputs=[((nums,), {})],
            iterations=30,
        )
        self.assertIsNotNone(proposal)
        self.assertIsNotNone(verification)
        self.assertTrue(verification.verified)


if __name__ == "__main__":
    unittest.main()
