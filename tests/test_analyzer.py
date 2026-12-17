import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from analyzer import analyse, build_report, extract_permissions

SAMPLES = Path(__file__).resolve().parent.parent / "samples"

class TestAnalyzer(unittest.TestCase):
    def test_extract_from_manifest(self):
        text = (SAMPLES / "suspicious-manifest.xml").read_text()
        perms = extract_permissions(text)
        self.assertIn("READ_SMS", perms)
        self.assertIn("BIND_ACCESSIBILITY_SERVICE", perms)
        self.assertIn("INTERNET", perms)

    def test_suspicious_scores_critical(self):
        text = (SAMPLES / "suspicious-manifest.xml").read_text()
        score, rating, findings, combos = analyse(extract_permissions(text))
        self.assertEqual(rating, "Critical")
        self.assertGreaterEqual(score, 70)
        self.assertTrue(combos)

    def test_benign_scores_low(self):
        text = (SAMPLES / "benign-permissions.txt").read_text()
        score, rating, findings, combos = analyse(extract_permissions(text))
        self.assertEqual((score, rating), (0, "Low"))
        self.assertEqual(findings, [])

    def test_report_mentions_score_and_combinations(self):
        report = build_report("x.xml", {"READ_SMS", "INTERNET"})
        self.assertIn("Risk score", report)
        self.assertIn("OTP", report)

if __name__ == "__main__":
    unittest.main()
