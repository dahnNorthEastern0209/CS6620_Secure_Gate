import json
import os
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "scripts")
)

import scan_changed_js as scanner


class TestScanIntegration(unittest.TestCase):

    def setUp(self):
        self.filename = "sample.js"

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.report_directory = (
            Path(self.temp_dir.name) / "reports"
        )

        self.environment = {
            "SCANNER_URL": "http://127.0.0.1:3001",
            "SCANNER_API_KEY": "integration-test-key",
            "SCAN_REPORT_DIR": str(self.report_directory)
        }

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
            "severity": "HIGH",
            "file": self.filename,
            "line": 1,
            "column": 7,
            "evidence": 'const password = "demo-only";'
        })

        return report

    def run_scan(
        self,
        body,
        scanner_error=None
    ):
        with patch.dict(
            os.environ, self.environment, clear=True
        ), patch.object(
            sys, "argv",
            ["scan_changed_js.py", "base", "head"]
        ), patch.object(
            scanner.subprocess,
            "check_output",
            side_effect=[
                b"sample.js\0",
                b"const answer = 42;"
            ]
        ), patch.object(
            scanner,
            "request_scan",
            return_value=body,
            side_effect=scanner_error
        ):
            try:
                return scanner.main()
            except SystemExit as error:
                return (
                    error.code
                    if isinstance(error.code, int)
                    else 1
                )

    def saved_reports(self):
        return list(
            self.report_directory.glob("*.json")
        )

    def test_clean_scan_preserves_report(self):
        body = json.dumps(
            self.clean_report()
        ).encode()

        exit_code = self.run_scan(body)

        self.assertEqual(exit_code, 0)

        reports = self.saved_reports()
        self.assertEqual(len(reports), 1)

        saved = json.loads(
            reports[0].read_text(encoding="utf-8")
        )

        self.assertEqual(saved["securityGate"], "PASS")
        self.assertEqual(saved["summary"]["high"], 0)
        self.assertTrue(saved["sanitized"])

    def test_high_finding_preserves_report(self):
        body = json.dumps(
            self.vulnerable_report()
        ).encode()

        exit_code = self.run_scan(body)

        self.assertEqual(exit_code, 1)

        reports = self.saved_reports()
        self.assertEqual(len(reports), 1)

        content = reports[0].read_text(
            encoding="utf-8"
        )

        saved = json.loads(content)

        self.assertEqual(saved["securityGate"], "FAIL")
        self.assertEqual(saved["summary"]["high"], 1)
        self.assertNotIn("demo-only", content)

        self.assertNotIn(
            "evidence",
            saved["vulnerabilities"][0]
        )

    def test_inconsistent_report_fails_closed(self):
        report = self.vulnerable_report()

        report["summary"]["high"] = 0
        report["summary"]["totalVulnerabilities"] = 0

        exit_code = self.run_scan(
            json.dumps(report).encode()
        )

        self.assertEqual(exit_code, 1)
        self.assertEqual(self.saved_reports(), [])

    def test_invalid_json_fails_closed(self):
        exit_code = self.run_scan(
            b"invalid JSON response"
        )

        self.assertEqual(exit_code, 1)
        self.assertEqual(self.saved_reports(), [])

    def test_scanner_unavailable_fails_closed(self):
        exit_code = self.run_scan(
            b"",
            scanner_error=SystemExit(
                "Scan incomplete: retry attempts exhausted."
            )
        )

        self.assertEqual(exit_code, 1)
        self.assertEqual(self.saved_reports(), [])

    def test_report_write_failure_fails_closed(self):
        body = json.dumps(
            self.clean_report()
        ).encode()

        with patch.object(
            scanner,
            "save_report",
            side_effect=OSError("Simulated write failure")
        ):
            exit_code = self.run_scan(body)

        self.assertEqual(exit_code, 1)
        self.assertEqual(self.saved_reports(), [])

    def test_scan_without_report_directory(self):
        self.environment.pop("SCAN_REPORT_DIR")

        body = json.dumps(
            self.clean_report()
        ).encode()

        exit_code = self.run_scan(body)

        self.assertEqual(exit_code, 0)
        self.assertEqual(self.saved_reports(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
