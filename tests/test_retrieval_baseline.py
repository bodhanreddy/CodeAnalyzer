"""Retrieval quality may improve but must not fall below the recorded baselines."""
import json
import unittest

from benchmarks.retrieval_run import BASELINE, SLICE_BASELINE, run_all


def _worse(path, config):
    recorded = {c["case"]: c for c in json.loads(path.read_text(encoding="utf-8"))["cases"]}
    worse = []
    for row in run_all(config)["cases"]:
        old = recorded[row["case"]]
        if row["recall"] < old["recall"] or row["precision"] < old["precision"]:
            worse.append((row["case"], (old["precision"], old["recall"]), (row["precision"], row["recall"])))
    return worse


class TestRetrievalBaseline(unittest.TestCase):
    HINT = "retrieval got worse; if intended, run: python -m benchmarks.retrieval_run [--config B] --update"

    def test_configuration_a_does_not_get_worse(self):
        self.assertEqual(_worse(BASELINE, "A"), [], self.HINT)

    def test_configuration_b_does_not_get_worse(self):
        self.assertEqual(_worse(SLICE_BASELINE, "B"), [], self.HINT)

    def test_b_is_more_precise_and_uses_fewer_tokens_than_a(self):
        a, b = run_all("A"), run_all("B")
        self.assertGreater(b["mean_precision"], a["mean_precision"])
        self.assertLess(b["mean_tokens"], a["mean_tokens"])

    def test_b_misses_nothing_a_finds_except_the_documented_alias_case(self):
        a = {r["case"]: set(r["missed"]) for r in run_all("A")["cases"]}
        for row in run_all("B")["cases"]:
            extra = set(row["missed"]) - a[row["case"]]
            if row["case"] == "mutation through an alias (known gap)":
                self.assertEqual(extra, {"fill_via_alias"})
            else:
                self.assertEqual(extra, set(), row["case"])


if __name__ == "__main__":
    unittest.main()
