import ast
import json
import tempfile
import unittest
from pathlib import Path

from analyzer.ast_parser import parse_file
from analyzer.cli import main as cli_main
from analyzer.bytecode_analyzer import profile_bytecode
from analyzer.cfg_taint import analyze_taint_in_file, build_cfg
from analyzer.pipeline import analyze_codebase, slice_and_optimize_symbol
from analyzer.models import OptimizationProposal
from analyzer.patcher import generate_unified_diff
from analyzer.rules import run_rules_on_file
from analyzer.sarif import to_sarif, write_sarif
from analyzer.verifier import verify_optimization


class TestAnalyzerImprovements(unittest.TestCase):
    def test_def003_does_not_confuse_ints_with_booleans(self):
        code = """\
def f(a, b, c, d):
    x = a != 0
    y = b == 1
    z = c == None
    w = d == True
    return x, y, z, w
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.py"
            path.write_text(code, encoding="utf-8")
            info, tree = parse_file(str(path))
            issues = run_rules_on_file(info, tree)
        matches = [issue for issue in issues if issue.rule_id == "DEF-003"]
        self.assertEqual(len(matches), 2)
        self.assertTrue(all(issue.line in {4, 5} for issue in matches))

    def test_cognitive_complexity_and_length_metrics(self):
        code = """\
def f(a, b, c):
    if a:
        if b:
            if c:
                return 1
    return 0
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "complex.py"
            path.write_text(code, encoding="utf-8")
            info, _ = parse_file(str(path))
        fn = info.functions["f"]
        self.assertGreater(fn.cognitive_complexity, 0)
        self.assertGreaterEqual(fn.max_nesting_depth, 3)

    def test_taint_assignment_kill_and_branch_join(self):
        safe_code = """\
def run(cursor, user):
    query = user
    query = "SELECT 1"
    cursor.execute(query)
"""
        safe_findings = analyze_taint_in_file("safe.py", ast.parse(safe_code))
        self.assertEqual(safe_findings, [])

        branch_code = """\
def run(cursor, user, flag):
    query = "SELECT 1"
    if flag:
        query = "SELECT * FROM t WHERE name = '" + user
    cursor.execute(query)
"""
        findings = analyze_taint_in_file("branch.py", ast.parse(branch_code))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "TAINT-001")

    def test_taint_propagates_from_iterable_to_loop_target(self):
        code = """\
def run(cursor, request):
    for name in request.args:
        cursor.execute("SELECT * FROM users WHERE name = '" + name)
"""
        findings = analyze_taint_in_file("loop_taint.py", ast.parse(code))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "TAINT-001")

    def test_cfg_marks_nested_statements_after_terminator_unreachable(self):
        code = """\
def f():
    return 1
    if True:
        value = 2
"""
        cfg = build_cfg(ast.parse(code).body[0], "f")
        self.assertIn(3, cfg.unreachable_lines)
        self.assertIn(4, cfg.unreachable_lines)

    def test_taint_annotated_assignment_and_augmented_assignment(self):
        code = """\
def run(cursor, user):
    query: str = "SELECT * FROM t WHERE name = "
    query += user
    cursor.execute(query)
"""
        findings = analyze_taint_in_file("taint.py", ast.parse(code))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "TAINT-001")

    def test_cfg_models_break_continue_and_infinite_loop(self):
        code = """\
def f(flag):
    while True:
        if flag:
            break
        continue
    return 1
    dead = 2
"""
        cfg = build_cfg(ast.parse(code).body[0], "f")
        self.assertIn(7, cfg.unreachable_lines)
        self.assertTrue(any(block.label == "loop_header" for block in cfg.blocks.values()))

        infinite = """\
def g():
    while True:
        pass
    return 5
"""
        cfg2 = build_cfg(ast.parse(infinite).body[0], "g")
        self.assertIn(4, cfg2.unreachable_lines)

    def test_verifier_detects_mutation_difference_even_when_return_matches(self):
        original = "def f(items):\n    items.append(1)\n    return 7\n"
        proposed = "def f(items):\n    return 7\n"
        result = verify_optimization("f", original, proposed, test_inputs=[(([],), {})], iterations=2)
        self.assertFalse(result.verified)
        self.assertEqual(result.tests_failed, 1)

    def test_bytecode_profile_does_not_execute_module_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "executed.txt"
            code = f"open({str(marker)!r}, 'w').write('bad')\ndef f(x):\n    return x + 1\n"
            profile = profile_bytecode(code, "f")
            self.assertGreater(profile.instruction_count, 0)
            self.assertFalse(marker.exists())

    def test_sarif_output_is_well_formed(self):
        sample = Path(__file__).resolve().parent.parent / "sample_project"
        summary = analyze_codebase(str(sample), exclude_tests=True)
        data = to_sarif(summary)
        self.assertEqual(data["version"], "2.1.0")
        self.assertTrue(data["runs"][0]["tool"]["driver"]["rules"])
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(write_sarif(summary, str(Path(tmp) / "report.sarif")))
            loaded = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(loaded["version"], "2.1.0")

    def test_additional_security_rules_and_yaml_loader_validation(self):
        code = """\
import requests, tempfile, yaml
requests.get('https://example.com', verify=False)
name = tempfile.mktemp()
yaml.load(data, Loader=yaml.Loader)
yaml.load(data, Loader=yaml.SafeLoader)
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "security.py"
            path.write_text(code, encoding="utf-8")
            info, tree = parse_file(str(path))
            issues = run_rules_on_file(info, tree)
        rule_ids = [issue.rule_id for issue in issues]
        self.assertIn("SEC-008", rule_ids)
        self.assertIn("SEC-009", rule_ids)
        self.assertEqual(rule_ids.count("SEC-007"), 1)

    def test_nested_functions_are_counted_and_analyzed(self):
        code = """\
import os as operating_system
from pathlib import Path as P

def outer(x):
    def inner(value):
        if value == None:
            return P(value)
        return value
    return inner(x)
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested.py"
            path.write_text(code, encoding="utf-8")
            summary = analyze_codebase(tmp)
        symbols = {fn.qualname for info in summary.ast_infos.values() for fn in info.functions.values()}
        self.assertIn("outer.inner", symbols)
        self.assertTrue(any(issue.rule_id == "DEF-003" and issue.symbol == "outer.inner" for issue in summary.issues))
        # The aliased Path import is considered used; only os is unused.
        unused = [issue for issue in summary.issues if issue.rule_id == "DEF-005"]
        self.assertEqual(len(unused), 1)

    def test_cfg_findings_are_integrated_into_analysis(self):
        code = """\
def f():
    if False:
        dead = 10
    return 1
"""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "dead.py").write_text(code, encoding="utf-8")
            summary = analyze_codebase(tmp)
        findings = [issue for issue in summary.issues if issue.rule_id == "DEF-004"]
        self.assertTrue(any(issue.line == 3 for issue in findings))

    def test_pipeline_uses_generated_inputs_when_none_are_provided(self):
        sample = Path(__file__).resolve().parent.parent / "sample_project"
        summary = analyze_codebase(str(sample), exclude_tests=True)
        _, _, proposal, verification = slice_and_optimize_symbol(summary, "build_csv_report", iterations=2)
        self.assertIsNotNone(proposal)
        self.assertIsNotNone(verification)
        self.assertGreater(verification.tests_run, 0)

    def test_mutable_default_rewrite_is_not_auto_verified_if_behavior_changes(self):
        sample = Path(__file__).resolve().parent.parent / "sample_project"
        summary = analyze_codebase(str(sample), exclude_tests=True)
        _, _, proposal, verification = slice_and_optimize_symbol(summary, "append_tag", iterations=2)
        self.assertIsNotNone(proposal)
        self.assertIsNotNone(verification)
        self.assertFalse(verification.verified)

    def test_cli_fail_on_threshold(self):
        # A medium complexity hotspot should fail at medium, but not at high.
        code = "\n".join(
            ["def complicated(a, b, c, d, e, f, g, h, i, j, k):"]
            + [f"    if {name}: value = {idx}" for idx, name in enumerate("abcdefghijk", 1)]
            + ["    return value", ""]
        )
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as tmp:
            main_file = Path(tmp) / "main.py"
            main_file.write_text(code, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["analyze", str(main_file), "--fail-on", "high"]), 0)
            with contextlib.redirect_stdout(io.StringIO()):
                # complexity hints are low-confidence, hidden by default, so they cannot fail a build...
                self.assertEqual(cli_main(["analyze", str(main_file), "--fail-on", "medium"]), 0)
            with contextlib.redirect_stdout(io.StringIO()):
                # ...unless the caller opts in to seeing them.
                self.assertEqual(
                    cli_main(["analyze", str(main_file), "--fail-on", "medium", "--min-confidence", "low"]), 1
                )

    def test_unified_diff_keeps_last_line_separate(self):
        proposal = OptimizationProposal(
            target_symbol="f", file_path="sample.py", strategy="deterministic",
            rationale="test", original_code="def f():\n    return 1",
            proposed_code="def f():\n    return 2", expected_impact="test",
        )
        diff = generate_unified_diff(proposal)
        self.assertIn("-    return 1\n+    return 2\n", diff)

    def test_cli_slice_runs_and_reports_verification(self):
        sample = Path(__file__).resolve().parent.parent / "sample_project"
        import contextlib
        import io
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = cli_main(["slice", str(sample), "build_csv_report"])
        self.assertEqual(result, 0)
        self.assertIn("--- Optimization Proposal ---", output.getvalue())
        self.assertIn("Verification:", output.getvalue())

    def test_parse_errors_are_reported_in_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.py"
            path.write_text("def broken(:\n    pass\n", encoding="utf-8")
            summary = analyze_codebase(tmp)
        self.assertTrue(any(issue.rule_id == "SYN-001" for issue in summary.issues))
        self.assertEqual(summary.to_dict()["quality_metrics"]["files_with_parse_errors"], 1)


if __name__ == "__main__":
    unittest.main()
