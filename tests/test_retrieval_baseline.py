"""Retrieval quality may improve but must not fall below the recorded baseline."""
import json
import unittest

from benchmarks.retrieval_run import BASELINE, run_all


class TestRetrievalBaseline(unittest.TestCase):
    def test_no_case_gets_worse_than_the_recorded_baseline(self):
        recorded = {c["case"]: c for c in json.loads(BASELINE.read_text(encoding="utf-8"))["cases"]}
        worse = []
        for row in run_all()["cases"]:
            old = recorded[row["case"]]
            if row["recall"] < old["recall"] or row["precision"] < old["precision"]:
                worse.append((row["case"], (old["precision"], old["recall"]), (row["precision"], row["recall"])))
        self.assertEqual(worse, [], "retrieval got worse; if intended, run: python -m benchmarks.retrieval_run --update")


if __name__ == "__main__":
    unittest.main()
