import unittest
from pathlib import Path

from analyzer.ast_parser import parse_codebase


SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_project"


class TestASTParser(unittest.TestCase):
    def test_parse_sample_codebase(self):
        ast_infos, trees = parse_codebase(str(SAMPLE_DIR), exclude_tests=True)
        self.assertGreaterEqual(len(ast_infos), 3)
        self.assertEqual(len(ast_infos), len(trees))

        all_funcs = {
            fn_name
            for info in ast_infos.values()
            for fn_name in info.functions
        }
        self.assertIn("append_tag", all_funcs)
        self.assertIn("build_csv_report", all_funcs)
        self.assertIn("evaluate_rule", all_funcs)

    def test_complexity_and_calls_extracted(self):
        ast_infos, _ = parse_codebase(str(SAMPLE_DIR), exclude_tests=True)
        report_info = next(
            info for path, info in ast_infos.items() if path.endswith("report_builder.py")
        )
        fn = report_info.functions["build_csv_report"]
        self.assertIn("format_row", fn.calls)
        self.assertGreaterEqual(fn.cyclomatic_complexity, 2)
        self.assertGreaterEqual(fn.max_nesting_depth, 1)


if __name__ == "__main__":
    unittest.main()
