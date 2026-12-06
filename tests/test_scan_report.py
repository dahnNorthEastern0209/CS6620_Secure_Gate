import json
import sys
import tempfile
import unittest

from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "scripts")
)

from scan_report import (
    sanitize_report,
    save_report,
    ReportValidationError,
)


class TestScanReport(unittest.TestCase):

    def setUp(self):
        self.filename = "sample.js"

    def clean_report(self):
        return {
            "success": True,
            "filename": self.filename,
            "summary": {
                "totalVulnerabilities": 0,
                "high": 0,
                "medium": 0,
                "low": 0
            },
            "vulnerabilities": []
        }

    def vulnerable_report(self):
        report = self.clean_report()

        report["summary"]["totalVulnerabilities"] = 1
        report["summary"]["high"] = 1

        report["vulnerabilities"].append({
            "id": "HARDCODED_SECRET",
            "name": "Hardcoded Secret",
            "severity": "HIGH",
            "file": self.filename,
            "line": 1,
            "column": 7,
            "evidence": 'const password = "demo-only";',
            "description": "Hardcoded password",
            "message": "Remove hardcoded credentials"
        })

        return report

    def test_clean_report(self):
        report = sanitize_report(
            self.clean_report(),
            self.filename
        )

        self.assertEqual(report["securityGate"], "PASS")
        self.assertEqual(report["summary"]["high"], 0)
        self.assertTrue(report["sanitized"])

    def test_vulnerable_report(self):
        report = sanitize_report(
            self.vulnerable_report(),
            self.filename
        )

        self.assertEqual(report["securityGate"], "FAIL")
        self.assertEqual(report["summary"]["high"], 1)
        self.assertTrue(report["sanitized"])

    def test_sensitive_evidence_removed(self):
        report = sanitize_report(
            self.vulnerable_report(),
            self.filename
        )

        finding = report["vulnerabilities"][0]

        self.assertNotIn("evidence", finding)
        self.assertNotIn("description", finding)
        self.assertNotIn("message", finding)
        self.assertNotIn("demo-only", json.dumps(report))

    def test_unknown_rule_rejected(self):
        report = self.vulnerable_report()
        report["vulnerabilities"][0]["id"] = "UNKNOWN_RULE"

        with self.assertRaises(ReportValidationError):
            sanitize_report(report, self.filename)

    def test_incorrect_severity_rejected(self):
        report = self.vulnerable_report()
        report["vulnerabilities"][0]["severity"] = "LOW"

        with self.assertRaises(ReportValidationError):
            sanitize_report(report, self.filename)

    def test_invalid_count_rejected(self):
        for invalid_count in (-1, True, "1", None, 1.5):
            with self.subTest(count=invalid_count):
                report = self.clean_report()
                report["summary"]["high"] = invalid_count

                with self.assertRaises(ReportValidationError):
                    sanitize_report(report, self.filename)

    def test_inconsistent_summary_rejected(self):
        report = self.vulnerable_report()

        report["summary"]["high"] = 0
        report["summary"]["totalVulnerabilities"] = 0

        with self.assertRaises(ReportValidationError):
            sanitize_report(report, self.filename)

    def test_incorrect_filename_rejected(self):
        report = self.clean_report()
        report["filename"] = "different.js"

        with self.assertRaises(ReportValidationError):
            sanitize_report(report, self.filename)

    def test_unsuccessful_response_rejected(self):
        report = self.clean_report()
        report["success"] = False

        with self.assertRaises(ReportValidationError):
            sanitize_report(report, self.filename)

    def test_save_report(self):
        with tempfile.TemporaryDirectory() as directory:
            path = save_report(
                self.vulnerable_report(),
                self.filename,
                directory
            )

            self.assertTrue(path.is_file())

            content = path.read_text(encoding="utf-8")
            saved = json.loads(content)

            self.assertEqual(saved["securityGate"], "FAIL")
            self.assertEqual(saved["summary"]["high"], 1)
            self.assertNotIn("demo-only", content)

    def test_distinct_report_filenames(self):
        with tempfile.TemporaryDirectory() as directory:
            first = self.clean_report()
            first["filename"] = "src/frontend/app.js"

            second = self.clean_report()
            second["filename"] = "src/backend/app.js"

            first_path = save_report(
                first, first["filename"], directory
            )

            second_path = save_report(
                second, second["filename"], directory
            )

            self.assertNotEqual(first_path, second_path)
            self.assertTrue(first_path.is_file())
            self.assertTrue(second_path.is_file())

    def test_invalid_report_not_saved(self):
        report = self.clean_report()
        report["success"] = False

        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ReportValidationError):
                save_report(
                    report,
                    self.filename,
                    directory
                )

            self.assertEqual(
                list(Path(directory).glob("*.json")),
                []
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
