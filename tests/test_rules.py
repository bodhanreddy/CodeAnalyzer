import unittest
from pathlib import Path

from analyzer.ast_parser import parse_codebase
from analyzer.rules import run_deterministic_rules


SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_project"


class TestDeterministicRules(unittest.TestCase):
    def test_detects_defects_security_and_optimizations(self):
        ast_infos, trees = parse_codebase(str(SAMPLE_DIR), exclude_tests=True)
        issues = run_deterministic_rules(ast_infos, trees)
        rule_ids = {iss.rule_id for iss in issues}

        # Defects
        self.assertIn("DEF-001", rule_ids)  # mutable default
        self.assertIn("DEF-002", rule_ids)  # bare except
        self.assertIn("DEF-003", rule_ids)  # == True
        self.assertIn("DEF-005", rule_ids)  # unused import

        # Security
        self.assertIn("SEC-001", rule_ids)  # eval
        self.assertIn("SEC-002", rule_ids)  # subprocess shell=True
        self.assertIn("SEC-003", rule_ids)  # hardcoded secret
        self.assertIn("SEC-004", rule_ids)  # SQL f-string
        self.assertIn("SEC-005", rule_ids)  # pickle.loads

        # Optimizations
        self.assertIn("OPT-001", rule_ids)  # string += in loop
        self.assertIn("OPT-002", rule_ids)  # nested loop list membership
        self.assertIn("OPT-003", rule_ids)  # range(len(...))
        self.assertIn("OPT-004", rule_ids)  # sum([...])


if __name__ == "__main__":
    unittest.main()
