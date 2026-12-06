import json
import sys
import tempfile
import unittest

from pathlib import Path


SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from aggregate_scan_reports import (
    aggregate_reports,
    load_completion_manifest,
    save_aggregated_report,
)

from scan_report import (
    ReportValidationError,
    save_report,
)


class TestAggregateScanReports(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)
        self.report_dir = self.root / "reports"
        self.report_dir.mkdir()

        self.manifest = self.root / "manifest.json"
        self.output = self.root / "aggregated-report.json"

    def create_report(self, filename, rules=None):
        rules = rules or []

        findings = []

        summary = {
            "totalVulnerabilities": len(rules),
            "high": 0,
            "medium": 0,
            "low": 0,
        }

        for rule_id, severity in rules:
            summary[severity.lower()] += 1

            findings.append({
                "id": rule_id,
                "severity": severity,
                "file": filename,
                "line": 1,
                "column": 7,
                "evidence": "demo-only",
            })

        report = {
            "success": True,
            "filename": filename,
            "summary": summary,
            "vulnerabilities": findings,
        }

        return save_report(
            report,
            filename,
            self.report_dir,
        )

    def create_manifest(self, files, gate="PASS", **overrides):
        manifest = {
            "schemaVersion": 1,
            "scanCompleted": True,
            "filesExpected": len(files),
            "filesScanned": len(files),
            "securityGate": gate,
            "expectedFiles": files,
        }

        manifest.update(overrides)

        self.manifest.write_text(
            json.dumps(manifest),
            encoding="utf-8",
        )

    def aggregate(self):
        return aggregate_reports(
            self.report_dir,
            self.manifest,
        )

    def test_all_clean_reports(self):
        self.create_report("app.js")
        self.create_report("index.js")

        self.create_manifest([
            "app.js",
            "index.js",
        ])

        result = self.aggregate()

        self.assertEqual(result["schemaVersion"], 1)

        self.assertEqual(result["summary"], {
            "filesScanned": 2,
            "high": 0,
            "medium": 0,
            "low": 0,
        })

        self.assertEqual(len(result["files"]), 2)

    def test_mixed_clean_and_vulnerable_reports(self):
        self.create_report("app.js")

        self.create_report("auth.js", [
            ("HARDCODED_SECRET", "HIGH"),
        ])

        self.create_manifest(
            ["app.js", "auth.js"],
            gate="FAIL",
        )

        result = self.aggregate()

        self.assertEqual(
            result["summary"]["filesScanned"], 2
        )

        self.assertEqual(
            result["summary"]["high"], 1
        )

        self.assertEqual(len(result["files"]), 2)

        self.assertNotIn(
            "demo-only",
            json.dumps(result),
        )

    def test_multiple_severity_totals(self):
        self.create_report("auth.js", [
            ("HARDCODED_SECRET", "HIGH"),
            ("WEAK_CRYPTO", "MEDIUM"),
        ])

        self.create_report("app.js", [
            ("SECURITY_TODO", "LOW"),
            ("INSECURE_RANDOM", "MEDIUM"),
        ])

        self.create_manifest(
            ["auth.js", "app.js"],
            gate="FAIL",
        )

        result = self.aggregate()

        self.assertEqual(result["summary"], {
            "filesScanned": 2,
            "high": 1,
            "medium": 2,
            "low": 1,
        })

    def test_missing_manifest_rejected(self):
        self.create_report("app.js")

        with self.assertRaises(ReportValidationError):
            self.aggregate()

    def test_incomplete_manifest_rejected(self):
        self.create_manifest(
            ["app.js"],
            scanCompleted=False,
        )

        with self.assertRaises(ReportValidationError):
            self.aggregate()

    def test_missing_report_rejected(self):
        self.create_report("app.js")

        self.create_manifest([
            "app.js",
            "auth.js",
        ])

        with self.assertRaises(ReportValidationError):
            self.aggregate()

    def test_unexpected_report_rejected(self):
        self.create_report("app.js")
        self.create_report("unexpected.js")

        self.create_manifest(["app.js"])

        with self.assertRaises(ReportValidationError):
            self.aggregate()

    def test_duplicate_expected_files_rejected(self):
        self.create_manifest([
            "app.js",
            "app.js",
        ])

        with self.assertRaises(ReportValidationError):
            self.aggregate()

    def test_inconsistent_manifest_counts_rejected(self):
        self.create_manifest(
            ["app.js"],
            filesScanned=0,
        )

        with self.assertRaises(ReportValidationError):
            self.aggregate()

    def test_incorrect_security_gate_rejected(self):
        self.create_report("auth.js", [
            ("HARDCODED_SECRET", "HIGH"),
        ])

        self.create_manifest(
            ["auth.js"],
            gate="PASS",
        )

        with self.assertRaises(ReportValidationError):
            self.aggregate()

    def test_unsanitized_report_rejected(self):
        path = self.create_report("auth.js", [
            ("HARDCODED_SECRET", "HIGH"),
        ])

        report = json.loads(
            path.read_text(encoding="utf-8")
        )

        report["vulnerabilities"][0]["evidence"] = (
            "demo-only"
        )

        path.write_text(
            json.dumps(report),
            encoding="utf-8",
        )

        self.create_manifest(
            ["auth.js"],
            gate="FAIL",
        )

        with self.assertRaises(ReportValidationError):
            self.aggregate()

    def test_invalid_json_report_rejected(self):
        path = self.create_report("app.js")

        path.write_text(
            "{invalid-json",
            encoding="utf-8",
        )

        self.create_manifest(["app.js"])

        with self.assertRaises(ReportValidationError):
            self.aggregate()

    def test_zero_files_aggregate(self):
        self.create_manifest([])

        result = self.aggregate()

        self.assertEqual(result["summary"], {
            "filesScanned": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        })

        self.assertEqual(result["files"], [])

    def test_deterministic_file_ordering(self):
        self.create_report("zebra.js")
        self.create_report("middle.js")
        self.create_report("apple.js")

        self.create_manifest([
            "zebra.js",
            "middle.js",
            "apple.js",
        ])

        result = self.aggregate()

        filenames = [
            report["filename"]
            for report in result["files"]
        ]

        self.assertEqual(filenames, [
            "apple.js",
            "middle.js",
            "zebra.js",
        ])

    def test_save_aggregated_report(self):
        self.create_report("app.js")
        self.create_manifest(["app.js"])

        result = self.aggregate()

        path = save_aggregated_report(
            result,
            self.output,
        )

        self.assertTrue(path.is_file())

        saved = json.loads(
            path.read_text(encoding="utf-8")
        )

        self.assertEqual(saved, result)

        temporary = path.with_name(
            path.name + ".tmp"
        )

        self.assertFalse(temporary.exists())


if __name__ == "__main__":
    unittest.main()
