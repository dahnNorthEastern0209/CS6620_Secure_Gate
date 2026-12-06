import json
import os
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch


SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import scan_changed_js


class TestScanMultifile(unittest.TestCase):

    FILES = [
        "auth.js",
        "app.js",
        "index.js",
    ]

    def make_report(self, filename, high=False):
        findings = []

        if high:
            findings.append({
                "id": "HARDCODED_SECRET",
                "severity": "HIGH",
                "file": filename,
                "line": 1,
                "column": 7,
                "evidence": 'const password = "demo-only";'
            })

        return {
            "success": True,
            "filename": filename,
            "summary": {
                "totalVulnerabilities": len(findings),
                "high": len(findings),
                "medium": 0,
                "low": 0
            },
            "vulnerabilities": findings
        }

    def execute_scan(
        self,
        directory,
        high_files=None,
        unavailable_file=None
    ):
        high_files = set(high_files or [])
        scanned = []

        def fake_git(command, *args, **kwargs):
            if command[:2] == ["git", "diff"]:
                return (
                    "\0".join(self.FILES) + "\0"
                ).encode()

            if command[:2] == ["git", "show"]:
                return b"const answer = 42;"

            raise AssertionError("Unexpected Git command.")

        def fake_scan(command, payload, filename):
            scanned.append(filename)

            if filename == unavailable_file:
                raise SystemExit(
                    "Scan incomplete: scanner unavailable."
                )

            report = self.make_report(
                filename,
                high=filename in high_files
            )

            return json.dumps(report).encode()

        environment = {
            "SCANNER_URL": "http://127.0.0.1:3001",
            "SCANNER_API_KEY": "securegate-test-key",
            "SCAN_REPORT_DIR": directory
        }

        with patch.dict(os.environ, environment), \
             patch.object(
                 sys, "argv",
                 ["scan_changed_js.py", "base", "head"]
             ), \
             patch.object(
                 scan_changed_js.subprocess,
                 "check_output",
                 side_effect=fake_git
             ), \
             patch.object(
                 scan_changed_js,
                 "request_scan",
                 side_effect=fake_scan
             ):

            try:
                status = scan_changed_js.main()
            except SystemExit as error:
                status = (
                    error.code
                    if isinstance(error.code, int)
                    else 1
                )

        reports = {}

        for path in Path(directory).glob("*.json"):
            content = path.read_text(encoding="utf-8")
            report = json.loads(content)

            self.assertTrue(report["sanitized"])
            self.assertNotIn("demo-only", content)

            reports[report["filename"]] = report

        return status, scanned, reports

    def test_all_clean_files_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            status, scanned, reports = self.execute_scan(
                directory
            )

            self.assertEqual(status, 0)
            self.assertEqual(scanned, self.FILES)
            self.assertEqual(set(reports), set(self.FILES))
            self.assertEqual(len(reports), 3)

            for report in reports.values():
                self.assertEqual(
                    report["securityGate"], "PASS"
                )

    def test_first_high_finding_does_not_stop_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            status, scanned, reports = self.execute_scan(
                directory,
                high_files={"auth.js"}
            )

            self.assertEqual(status, 1)
            self.assertEqual(scanned, self.FILES)
            self.assertEqual(set(reports), set(self.FILES))
            self.assertEqual(len(reports), 3)

            self.assertEqual(
                reports["auth.js"]["securityGate"], "FAIL"
            )

            self.assertEqual(
                reports["app.js"]["securityGate"], "PASS"
            )

            self.assertEqual(
                reports["index.js"]["securityGate"], "PASS"
            )

    def test_multiple_high_findings_preserve_all_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            status, scanned, reports = self.execute_scan(
                directory,
                high_files={"auth.js", "index.js"}
            )

            self.assertEqual(status, 1)
            self.assertEqual(scanned, self.FILES)
            self.assertEqual(set(reports), set(self.FILES))
            self.assertEqual(len(reports), 3)

            total_high = sum(
                report["summary"]["high"]
                for report in reports.values()
            )

            self.assertEqual(total_high, 2)

    def test_operational_failure_preserves_partial_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            status, scanned, reports = self.execute_scan(
                directory,
                unavailable_file="app.js"
            )

            self.assertEqual(status, 1)

            self.assertEqual(
                scanned,
                ["auth.js", "app.js"]
            )

            self.assertEqual(len(reports), 1)
            self.assertIn("auth.js", reports)
            self.assertNotIn("app.js", reports)
            self.assertNotIn("index.js", reports)



    def test_clean_scan_creates_completion_manifest(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "reports"
            manifest = Path(root) / "manifest.json"

            with patch.dict(os.environ, {
                "SCAN_MANIFEST_PATH": str(manifest)
            }):
                status, scanned, reports = self.execute_scan(
                    str(directory)
                )

            self.assertEqual(status, 0)
            self.assertEqual(len(reports), 3)
            self.assertTrue(manifest.is_file())

            result = json.loads(
                manifest.read_text(encoding="utf-8")
            )

            self.assertTrue(result["scanCompleted"])
            self.assertEqual(result["filesExpected"], 3)
            self.assertEqual(result["filesScanned"], 3)
            self.assertEqual(result["securityGate"], "PASS")
            self.assertEqual(result["expectedFiles"], self.FILES)

    def test_vulnerable_scan_creates_completion_manifest(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "reports"
            manifest = Path(root) / "manifest.json"

            with patch.dict(os.environ, {
                "SCAN_MANIFEST_PATH": str(manifest)
            }):
                status, scanned, reports = self.execute_scan(
                    str(directory),
                    high_files={"auth.js"}
                )

            self.assertEqual(status, 1)
            self.assertEqual(len(reports), 3)
            self.assertTrue(manifest.is_file())

            result = json.loads(
                manifest.read_text(encoding="utf-8")
            )

            self.assertTrue(result["scanCompleted"])
            self.assertEqual(result["filesScanned"], 3)
            self.assertEqual(result["securityGate"], "FAIL")

    def test_incomplete_scan_has_no_manifest(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "reports"
            manifest = Path(root) / "manifest.json"

            with patch.dict(os.environ, {
                "SCAN_MANIFEST_PATH": str(manifest)
            }):
                status, scanned, reports = self.execute_scan(
                    str(directory),
                    unavailable_file="app.js"
                )

            self.assertEqual(status, 1)
            self.assertEqual(len(reports), 1)
            self.assertFalse(manifest.exists())

    def test_stale_manifest_removed_on_failure(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "reports"
            manifest = Path(root) / "manifest.json"

            manifest.write_text(
                '{"scanCompleted": true}',
                encoding="utf-8"
            )

            self.assertTrue(manifest.exists())

            with patch.dict(os.environ, {
                "SCAN_MANIFEST_PATH": str(manifest)
            }):
                status, scanned, reports = self.execute_scan(
                    str(directory),
                    unavailable_file="auth.js"
                )

            self.assertEqual(status, 1)
            self.assertEqual(len(reports), 0)
            self.assertFalse(manifest.exists())

    def test_zero_files_creates_empty_manifest(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "reports"
            manifest = Path(root) / "manifest.json"

            with patch.dict(os.environ, {
                "SCAN_MANIFEST_PATH": str(manifest)
            }), patch.object(self, "FILES", []):
                status, scanned, reports = self.execute_scan(
                    str(directory)
                )

            self.assertEqual(status, 0)
            self.assertEqual(len(reports), 0)
            self.assertTrue(manifest.is_file())

            result = json.loads(
                manifest.read_text(encoding="utf-8")
            )

            self.assertTrue(result["scanCompleted"])
            self.assertEqual(result["filesExpected"], 0)
            self.assertEqual(result["filesScanned"], 0)
            self.assertEqual(result["securityGate"], "PASS")
            self.assertEqual(result["expectedFiles"], [])

if __name__ == "__main__":
    unittest.main()
