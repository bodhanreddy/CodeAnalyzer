"""Differential tests: a slice must behave like the program it was cut from.

Random programs (see slice_fuzz_support.py) are sliced, every statement outside the slice is
replaced by ``pass``, and both versions are run on the same inputs.  The seeds are fixed so a
failure is reproducible, but the programs are not hand-picked: loops with break/continue,
try/except around raise, early returns, walrus, lambdas, list/dict mutation, and calls to helpers
that return, mutate arguments, branch or call each other.

To investigate a failure:  python -c "import tests.slice_fuzz_support as s; print(s.check_seed(SEED))"
"""
import unittest

from slice_fuzz_support import check_project_seed, check_seed


def _with_jumps(pdg, criteria):
    return pdg.backward_slice(criteria, include_jumps=True)


class TestSliceBehavesLikeTheOriginal(unittest.TestCase):
    def _run(self, seeds, **kw):
        failures = [r for r in (check_seed(s, **kw) for s in seeds) if r]
        self.assertEqual(failures, [], f"{len(failures)} of {len(seeds)} slices changed behaviour\n"
                         + (failures[0] if failures else ""))

    def test_small_random_programs(self):
        self._run(range(0, 400), backward=_with_jumps)

    def test_larger_random_programs(self):
        self._run(range(10_000, 10_150), size=35, backward=_with_jumps)

    def test_programs_with_calls_to_helpers(self):
        failures = [r for r in (check_project_seed(s) for s in range(0, 250)) if r]
        self.assertEqual(failures, [], f"{len(failures)} of 250 project slices changed behaviour\n"
                         + (failures[0] if failures else ""))

    def test_dropping_break_and_continue_is_what_the_jump_option_prevents(self):
        """Seeds where a plain slice loses a `break`: they must fail without the option, pass with it."""
        broken = [s for s in (110, 140, 152) if check_seed(s) is not None]
        self.assertTrue(broken, "these seeds are meant to need include_jumps; pick new ones")
        for s in broken:
            self.assertIsNone(check_seed(s, backward=_with_jumps), s)


class TestTheFuzzerCanFail(unittest.TestCase):
    """A differential test that cannot fail proves nothing; break the analysis on purpose."""

    def test_pretending_callees_need_no_arguments_is_caught(self):
        from analyzer import interprocedural_analyzer as ia
        original = ia.InterproceduralAnalyzer._needed_params
        ia.InterproceduralAnalyzer._needed_params = lambda self, group: [set() for _ in group]
        try:
            caught = sum(1 for s in range(60) if check_project_seed(s))
        finally:
            ia.InterproceduralAnalyzer._needed_params = original
        self.assertGreater(caught, 3)

    def test_ignoring_what_callees_mutate_is_caught(self):
        from analyzer import interprocedural_analyzer as ia
        original = ia.InterproceduralAnalyzer._callee_criteria
        ia.InterproceduralAnalyzer._callee_criteria = lambda self, callee, site: set(self.table.pdgs[callee].return_nodes())
        try:
            caught = sum(1 for s in range(60) if check_project_seed(s))
        finally:
            ia.InterproceduralAnalyzer._callee_criteria = original
        self.assertGreater(caught, 3)


if __name__ == "__main__":
    unittest.main()
