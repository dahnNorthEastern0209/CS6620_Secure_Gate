
import json
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "scripts")
)

import upload_scan_reports as uploader

from scan_report import (
    save_report,
    ReportValidationError,
)


class TestUploadScanReports(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.directory = Path(self.temp_dir.name)

        self.owner = "example-owner"
        self.repo = "SecureGate"
        self.sha = "a" * 40
        self.account = "123456789012"
        self.bucket = "securegate-test-reports"

        self.parameter = "/securegate/reports-bucket"

        self.s3 = Mock()
        self.ssm = Mock()

        self.ssm.get_parameter.return_value = {
            "Parameter": {
                "Value": self.bucket
            }
        }

        self.s3.put_object.return_value = {
            "VersionId": "test-version"
        }

    def make_report(self, filename="sample.js", high=0):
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

        report = {
            "success": True,
            "filename": filename,
            "summary": {
                "totalVulnerabilities": high,
                "high": high,
                "medium": 0,
                "low": 0,
            },
            "vulnerabilities": findings,
        }

        return save_report(
            report,
            filename,
            self.directory,
        )

    def upload(self, **overrides):
        arguments = {
            "report_directory": self.directory,
            "owner": self.owner,
            "repo": self.repo,
            "sha": self.sha,
            "parameter_name": self.parameter,
            "expected_bucket_owner": self.account,
            "s3_client": self.s3,
            "ssm_client": self.ssm,
        }

        arguments.update(overrides)

        return uploader.upload_reports(**arguments)

    def modify_report(self, path, changes):
        report = json.loads(
            path.read_text(encoding="utf-8")
        )

        changes(report)

        path.write_text(
            json.dumps(report),
            encoding="utf-8"
        )

    def test_valid_clean_report(self):
        path = self.make_report()

        content = uploader.validate_saved_report(path)

        self.assertEqual(content, path.read_bytes())
        self.assertEqual(
            json.loads(content)["securityGate"],
            "PASS"
        )

    def test_valid_vulnerable_report(self):
        path = self.make_report(high=1)

        content = uploader.validate_saved_report(path)
        report = json.loads(content)

        self.assertEqual(report["securityGate"], "FAIL")
        self.assertEqual(report["summary"]["high"], 1)
        self.assertNotIn(b"demo-only", content)

    def test_correct_object_key(self):
        name = "b" * 64 + ".json"

        key = uploader.build_object_key(
            self.owner,
            self.repo,
            self.sha,
            name,
        )

        self.assertEqual(
            key,
            f"repos/{self.owner}/{self.repo}/"
            f"commits/{self.sha}/scans/{name}"
        )

    def test_invalid_commit_sha(self):
        self.make_report()

        with self.assertRaises(ValueError):
            self.upload(sha="abc123")

        self.s3.put_object.assert_not_called()

    def test_invalid_repository(self):
        self.make_report()

        with self.assertRaises(ValueError):
            self.upload(owner="../invalid")

        self.s3.put_object.assert_not_called()

    def test_invalid_bucket_owner(self):
        self.make_report()

        with self.assertRaises(ValueError):
            self.upload(expected_bucket_owner="123")

        self.s3.put_object.assert_not_called()

    def test_invalid_json(self):
        path = self.make_report()
        path.write_text("invalid JSON", encoding="utf-8")

        with self.assertRaises(ReportValidationError):
            uploader.validate_saved_report(path)

    def test_unsanitized_report_rejected(self):
        path = self.make_report()

        self.modify_report(
            path,
            lambda report: report.update(
                {"sanitized": False}
            )
        )

        with self.assertRaises(ReportValidationError):
            uploader.validate_saved_report(path)

    def test_sensitive_evidence_rejected(self):
        path = self.make_report(high=1)

        self.modify_report(
            path,
            lambda report: report["vulnerabilities"][0].update(
                {"evidence": "sensitive-test-value"}
            )
        )

        with self.assertRaises(ReportValidationError):
            self.upload()

        self.s3.put_object.assert_not_called()

    def test_inconsistent_summary_rejected(self):
        path = self.make_report(high=1)

        self.modify_report(
            path,
            lambda report: report["summary"].update(
                {"high": 0}
            )
        )

        with self.assertRaises(ReportValidationError):
            uploader.validate_saved_report(path)

    def test_incorrect_gate_rejected(self):
        path = self.make_report(high=1)

        self.modify_report(
            path,
            lambda report: report.update(
                {"securityGate": "PASS"}
            )
        )

        with self.assertRaises(ReportValidationError):
            uploader.validate_saved_report(path)

    def test_invalid_timestamp_rejected(self):
        path = self.make_report()

        self.modify_report(
            path,
            lambda report: report.update(
                {"scannedAt": "invalid-date"}
            )
        )

        with self.assertRaises(ReportValidationError):
            uploader.validate_saved_report(path)

    def test_duplicate_json_keys_rejected(self):
        path = self.make_report()

        path.write_text(
            '{"success": true, "success": false}',
            encoding="utf-8"
        )

        with self.assertRaises(ReportValidationError):
            uploader.validate_saved_report(path)

    def test_incorrect_report_filename_rejected(self):
        path = self.make_report()

        renamed = path.with_name("incorrect.json")
        path.rename(renamed)

        with self.assertRaises(ReportValidationError):
            uploader.validate_saved_report(renamed)

    def test_bucket_discovery(self):
        bucket = uploader.discover_bucket(
            self.ssm,
            self.parameter
        )

        self.assertEqual(bucket, self.bucket)

        self.ssm.get_parameter.assert_called_once_with(
            Name=self.parameter
        )

    def test_upload_configuration(self):
        path = self.make_report()

        keys = self.upload()

        expected_key = uploader.build_object_key(
            self.owner,
            self.repo,
            self.sha,
            path.name,
        )

        self.assertEqual(keys, [expected_key])

        self.s3.put_object.assert_called_once_with(
            Bucket=self.bucket,
            Key=expected_key,
            Body=path.read_bytes(),
            ContentType="application/json",
            ServerSideEncryption="AES256",
            ExpectedBucketOwner=self.account,
        )

    def test_upload_vulnerable_report(self):
        self.make_report(high=1)

        keys = self.upload()

        self.assertEqual(len(keys), 1)

        arguments = self.s3.put_object.call_args.kwargs
        report = json.loads(arguments["Body"])

        self.assertEqual(report["securityGate"], "FAIL")
        self.assertEqual(report["summary"]["high"], 1)

    def test_missing_directory(self):
        with self.assertRaises(ValueError):
            self.upload(
                report_directory=self.directory / "missing"
            )

        self.s3.put_object.assert_not_called()

    def test_empty_directory(self):
        with self.assertRaises(ValueError):
            self.upload()

        self.s3.put_object.assert_not_called()

    def test_all_reports_validated_before_upload(self):
        self.make_report(filename="clean.js")

        invalid = self.make_report(
            filename="invalid.js"
        )

        invalid.write_text(
            "invalid JSON",
            encoding="utf-8"
        )

        with self.assertRaises(ReportValidationError):
            self.upload()

        self.s3.put_object.assert_not_called()

    def test_s3_access_denied(self):
        self.make_report()

        self.s3.put_object.side_effect = ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "Test access denied"
                }
            },
            "PutObject"
        )

        with self.assertRaises(ClientError):
            self.upload()

    def test_parameter_store_failure(self):
        self.make_report()

        self.ssm.get_parameter.side_effect = ClientError(
            {
                "Error": {
                    "Code": "ParameterNotFound",
                    "Message": "Test parameter missing"
                }
            },
            "GetParameter"
        )

        with self.assertRaises(ClientError):
            self.upload()

        self.s3.put_object.assert_not_called()

    def test_multiple_reports_uploaded(self):
        self.make_report(filename="first.js")
        self.make_report(filename="second.js", high=1)

        keys = self.upload()

        self.assertEqual(len(keys), 2)
        self.assertEqual(len(set(keys)), 2)
        self.assertEqual(
            self.s3.put_object.call_count,
            2
        )

    @patch("upload_scan_reports.boto3.session.Session")
    def test_cli_returns_failure_on_aws_error(self, session):
        self.make_report()

        session.return_value.client.side_effect = ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "Test access denied"
                }
            },
            "CreateClient"
        )

        arguments = [
            "upload_scan_reports.py",
            "--report-dir", str(self.directory),
            "--owner", self.owner,
            "--repo", self.repo,
            "--sha", self.sha,
            "--bucket-param", self.parameter,
            "--expected-bucket-owner", self.account,
        ]

        with patch.object(sys, "argv", arguments):
            result = uploader.main()

        self.assertEqual(result, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
