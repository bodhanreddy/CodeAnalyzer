import unittest

from analyzer.verifier import check_syntax, verify_optimization


class TestVerifier(unittest.TestCase):
    def test_syntax_check(self):
        ok, err = check_syntax("def f(x):\n    return x + 1\n")
        self.assertTrue(ok)
        self.assertIsNone(err)

        bad_ok, bad_err = check_syntax("def f(x):\n    return (\n")
        self.assertFalse(bad_ok)
        self.assertIsNotNone(bad_err)

    def test_verify_optimization_equivalence_and_mismatch(self):
        orig = "def sum_sq(nums):\n    return sum([x * x for x in nums])\n"
        good = "def sum_sq(nums):\n    return sum((x * x for x in nums))\n"
        bad = "def sum_sq(nums):\n    return sum((x for x in nums))\n"

        inputs = [(([1, 2, 3, 4],), {}), (([],), {})]

        res_ok = verify_optimization("sum_sq", orig, good, inputs, iterations=20)
        self.assertTrue(res_ok.verified)
        self.assertTrue(res_ok.tests_passed)

        res_bad = verify_optimization("sum_sq", orig, bad, inputs, iterations=5)
        self.assertFalse(res_bad.verified)
        self.assertFalse(res_bad.tests_passed)
        self.assertEqual(res_bad.tests_failed, 1)


if __name__ == "__main__":
    unittest.main()
