"""Regression gate: the ground-truth benchmark must stay perfect.

If this fails, either a change introduced a false positive / missed a known
bug / produced an incomplete context slice / mis-judged an optimization, or the
corpus needs a deliberate update (edit benchmarks/ and say why in the commit).
"""
import unittest

from analyzer.confidence import RULE_CONFIDENCE
from benchmarks.run import ROOT, _expected, run_context, run_detection, run_golden, run_optimizations


class TestBenchmark(unittest.TestCase):
    def test_detection_has_no_false_positives_or_misses(self):
        result = run_detection()
        self.assertEqual(result["problems"], [], "\n".join(result["problems"]))

    def test_context_slices_are_complete_and_runnable(self):
        result = run_context()
        failed = [f"{c['case']}: {c['failures']}" for c in result["cases"] if not c["passed"]]
        self.assertEqual(failed, [])

    def test_optimization_verdicts_match_ground_truth(self):
        result = run_optimizations()
        wrong = [r for r in result["cases"] if not r["known_gap"] and not r["agrees"]]
        self.assertEqual(wrong, [])
        self.assertEqual((result["false_accepts"], result["false_rejects"]), (0, 0))

    def test_known_verifier_gaps_are_still_gaps(self):
        # If the verifier improves and one of these starts passing, promote the case
        # to a normal one (remove "known_gap") so the improvement is protected.
        result = run_optimizations()
        fixed = [r["case"] for r in result["cases"] if r["known_gap"] and r["agrees"]]
        self.assertEqual(fixed, [], "known gaps now handled correctly - promote them to regular cases")

    def test_sample_project_findings_unchanged(self):
        diff = run_golden()
        self.assertEqual((diff["added"], diff["removed"]), ([], []),
                         "findings on sample_project changed; review, then run: python -m benchmarks.run --update-golden")

    def test_every_rule_is_exercised_by_the_bad_corpus(self):
        covered = set()
        for path in (ROOT / "detection" / "bad").glob("*.py"):
            covered |= {rule for _, rule in _expected(path)}
        # SYN-001 is covered by the robustness tests (it needs an unparsable file);
        # TAINT-002/003 are always merged into the SEC-002/SEC-001 finding on the same
        # call, so they never appear as separate findings (see tests/test_taint.py).
        untested = sorted(set(RULE_CONFIDENCE) - covered - {"CMP-001", "SYN-001", "TAINT-002", "TAINT-003"})
        self.assertEqual(untested, [], "rules with no ground-truth example in benchmarks/detection/bad")

if __name__ == "__main__":
    unittest.main()
