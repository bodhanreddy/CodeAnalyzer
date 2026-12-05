import unittest

from sample_project.data_processor import total_positive_squares
from sample_project.report_builder import build_csv_report


class TestSampleProject(unittest.TestCase):
    def test_total_positive_squares(self):
        self.assertEqual(total_positive_squares([-2, 0, 3, 4]), 25)

    def test_build_csv_report(self):
        rows = [{"id": 1, "name": "a", "score": 10}, {"id": 2, "name": "b", "score": 20}]
        self.assertEqual(build_csv_report(rows), "1,a,10\n2,b,20\n")


if __name__ == "__main__":
    unittest.main()
