import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run_assessment as ra

class AssessmentTests(unittest.TestCase):
    def test_score_and_findings(self):
        _, results, findings, _ = ra.load()
        self.assertEqual(ra.score(results), 25.0)
        self.assertEqual(len(findings), 8)

    def test_missing_baa_is_critical(self):
        vendors = ra.load()[3]
        self.assertEqual(vendors[1]["tier"], "Critical")

if __name__ == "__main__":
    unittest.main()
