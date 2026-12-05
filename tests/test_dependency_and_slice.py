import unittest
from pathlib import Path

from analyzer.ast_parser import parse_codebase
from analyzer.context_reducer import extract_context_slice
from analyzer.dependency_graph import build_dependency_graph
from analyzer.rules import run_deterministic_rules


SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_project"


class TestDependencyAndSlice(unittest.TestCase):
    def test_cross_file_dependency_and_context_reduction(self):
        ast_infos, trees = parse_codebase(str(SAMPLE_DIR), exclude_tests=True)
        issues = run_deterministic_rules(ast_infos, trees)
        graph = build_dependency_graph(ast_infos)

        ctx = extract_context_slice("summarize_scores", ast_infos, graph, issues, max_depth=2)
        self.assertIn("summarize_scores", ctx.included_symbols)
        self.assertIn("total_positive_squares", ctx.included_symbols)
        self.assertGreater(ctx.reduction_pct, 50.0)
        self.assertLess(ctx.sliced_est_tokens, ctx.original_est_tokens)


if __name__ == "__main__":
    unittest.main()
