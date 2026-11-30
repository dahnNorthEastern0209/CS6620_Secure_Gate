
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch


SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import submit_scan_report as client

from scan_report import (
    ReportValidationError,
    sanitize_report,
)


class TestSubmitScanReport(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)

        self.certificate = self.root / "test-cert.pem"
        self.certificate.write_text(
            "mock certificate",
            encoding="utf-8",
        )

        self.url = "https://scanner.example.com"
        self.api_key = "test-api-key"

        self.repository = "example-owner/SecureGate"
        self.commit = "a" * 40
        self.run_id = "123456789"
        self.run_attempt = "1"

        self.expected_key = client.build_expected_key(
            self.repository,
            self.commit,
            self.run_id,
            self.run_attempt,
        )

        self.report = self.make_report()

    def make_report(self, vulnerable=False):
        filename = "app.js"
        high = 1 if vulnerable else 0

        findings = []

        if vulnerable:
            findings.append({
                "id": "HARDCODED_SECRET",
                "severity": "HIGH",
                "file": filename,
                "line": 1,
                "column": 7,
                "evidence": "demo-only",
            })

        raw_report = {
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

        sanitized = sanitize_report(
            raw_report,
            filename,
        )

        return {
            "schemaVersion": 1,
            "summary": {
                "filesScanned": 1,
                "high": high,
                "medium": 0,
                "low": 0,
            },
            "files": [sanitized],
        }

    def payload(self, report=None, **overrides):
        arguments = {
            "report": (
                self.report if report is None else report
            ),
            "repository": self.repository,
            "commit": self.commit,
            "run_id": self.run_id,
            "run_attempt": self.run_attempt,
        }

        arguments.update(overrides)

        return client.build_payload(**arguments)

    def mock_response(
        self,
        status=201,
        body=None,
        returncode=0,
    ):
        if body is None:
            body = {
                "stored": True,
                "key": self.expected_key,
            }

        if isinstance(body, dict):
            body = json.dumps(body).encode("utf-8")

        return subprocess.CompletedProcess(
            args=["curl"],
            returncode=returncode,
            stdout=body + f"\n{status}".encode(),
            stderr=b"",
        )

    def submit(self, **overrides):
        arguments = {
            "url": self.url,
            "key": self.api_key,
            "certificate": str(self.certificate),
            "payload": self.payload(),
            "expected_key": self.expected_key,
        }

        arguments.update(overrides)

        return client.submit_report(**arguments)

    def assert_http_failure(self, status):
        response = self.mock_response(
            status=status,
            body={"stored": False},
        )

        with patch.object(
            client.subprocess,
            "run",
            return_value=response,
        ) as request:

            with self.assertRaisesRegex(
                client.SubmissionError,
                f"HTTP {status}",
            ):
                self.submit()

            request.assert_called_once()

    # ----------------------------------------
    # Payload and report validation tests
    # ----------------------------------------

    def test_valid_nested_payload(self):
        decoded = json.loads(self.payload())

        self.assertEqual(set(decoded), {
            "repository",
            "commit",
            "runId",
            "runAttempt",
            "report",
        })

        self.assertEqual(
            decoded["repository"],
            self.repository,
        )

        self.assertEqual(
            decoded["commit"],
            self.commit,
        )

        self.assertEqual(
            decoded["runId"],
            self.run_id,
        )

        self.assertEqual(
            decoded["runAttempt"],
            self.run_attempt,
        )

        self.assertEqual(
            decoded["report"],
            self.report,
        )

    def test_invalid_repository_rejected(self):
        for repository in (
            "invalid",
            "owner/repo/extra",
            "../SecureGate",
            "owner/..",
        ):
            with self.subTest(repository=repository):
                with self.assertRaises((
                    client.SubmissionError,
                    ValueError,
                )):
                    self.payload(
                        repository=repository,
                    )

    def test_invalid_commit_sha_rejected(self):
        with self.assertRaises(ValueError):
            self.payload(commit="abc123")

    def test_invalid_run_id_rejected(self):
        for value in ("0", "-1", "abc", ""):
            with self.subTest(run_id=value):
                with self.assertRaises(
                    client.SubmissionError
                ):
                    self.payload(run_id=value)

    def test_invalid_run_attempt_rejected(self):
        for value in ("0", "-1", "abc", ""):
            with self.subTest(run_attempt=value):
                with self.assertRaises(
                    client.SubmissionError
                ):
                    self.payload(run_attempt=value)

    def test_oversized_request_rejected(self):
        with patch.object(
            client,
            "MAX_REQUEST_BYTES",
            100,
        ):
            with self.assertRaisesRegex(
                client.SubmissionError,
                "1 MB limit",
            ):
                self.payload()

    def test_inconsistent_totals_rejected(self):
        report = copy.deepcopy(self.report)

        report["summary"]["high"] = 5

        with self.assertRaises(
            ReportValidationError
        ):
            self.payload(report=report)

    def test_unsanitized_report_rejected(self):
        report = self.make_report(
            vulnerable=True
        )

        report["files"][0]["vulnerabilities"][0][
            "evidence"
        ] = "demo-only"

        with self.assertRaises(
            ReportValidationError
        ):
            self.payload(report=report)

    # ----------------------------------------
    # S3 object-key tests
    # ----------------------------------------

    def test_workflow_attempt_keys_are_unique(self):
        first = client.build_expected_key(
            self.repository,
            self.commit,
            self.run_id,
            "1",
        )

        second = client.build_expected_key(
            self.repository,
            self.commit,
            self.run_id,
            "2",
        )

        self.assertNotEqual(first, second)

        self.assertEqual(
            first,
            f"repos/{self.repository}/commits/"
            f"{self.commit}/scans/{self.run_id}-1.json",
        )

        self.assertTrue(
            second.endswith(
                f"/{self.run_id}-2.json"
            )
        )

    # ----------------------------------------
    # HTTP response tests
    # ----------------------------------------

    def test_http_201_success(self):
        with patch.object(
            client.subprocess,
            "run",
            return_value=self.mock_response(),
        ) as request:

            result = self.submit()

        self.assertIs(result["stored"], True)

        self.assertEqual(
            result["key"],
            self.expected_key,
        )

        request.assert_called_once()

        command = request.call_args.args[0]
        options = request.call_args.kwargs

        self.assertIn("--cacert", command)
        self.assertIn(str(self.certificate), command)
        self.assertIn("--proto", command)
        self.assertIn("=https", command)

        self.assertIn(
            f"x-api-key: {self.api_key}",
            command,
        )

        self.assertIn(
            "Content-Type: application/json",
            command,
        )

        self.assertIn(
            f"{self.url}/reports",
            command,
        )

        self.assertNotIn("--insecure", command)
        self.assertNotIn("-k", command)

        self.assertEqual(
            options["timeout"],
            20,
        )

        self.assertEqual(
            json.loads(options["input"])["report"],
            self.report,
        )

    def test_http_400_rejected(self):
        self.assert_http_failure(400)

    def test_http_401_rejected(self):
        self.assert_http_failure(401)

    def test_http_413_rejected(self):
        self.assert_http_failure(413)

    def test_http_502_rejected(self):
        self.assert_http_failure(502)

    def test_http_503_rejected(self):
        self.assert_http_failure(503)

    # ----------------------------------------
    # Response validation tests
    # ----------------------------------------

    def test_invalid_json_response_rejected(self):
        response = self.mock_response(
            body=b"{invalid-json"
        )

        with patch.object(
            client.subprocess,
            "run",
            return_value=response,
        ):
            with self.assertRaisesRegex(
                client.SubmissionError,
                "Invalid report submission response",
            ):
                self.submit()

    def test_incorrect_s3_key_rejected(self):
        response = self.mock_response(
            body={
                "stored": True,
                "key": "incorrect/path.json",
            }
        )

        with patch.object(
            client.subprocess,
            "run",
            return_value=response,
        ):
            with self.assertRaisesRegex(
                client.SubmissionError,
                "S3 object key does not match",
            ):
                self.submit()

    def test_missing_storage_confirmation_rejected(self):
        response = self.mock_response(
            body={
                "key": self.expected_key,
            }
        )

        with patch.object(
            client.subprocess,
            "run",
            return_value=response,
        ):
            with self.assertRaisesRegex(
                client.SubmissionError,
                "did not confirm report storage",
            ):
                self.submit()

    # ----------------------------------------
    # Timeout and TLS tests
    # ----------------------------------------

    def test_request_timeout_handled(self):
        with patch.object(
            client.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(
                cmd=["curl"],
                timeout=20,
            ),
        ) as request:

            with self.assertRaisesRegex(
                client.SubmissionError,
                "timed out",
            ):
                self.submit()

            request.assert_called_once()

    def test_tls_verification_failure_handled(self):
        response = self.mock_response(
            status="000",
            body=b"",
            returncode=60,
        )

        with patch.object(
            client.subprocess,
            "run",
            return_value=response,
        ) as request:

            with self.assertRaisesRegex(
                client.SubmissionError,
                "curl exit code 60",
            ):
                self.submit()

            request.assert_called_once()

    def test_insecure_http_url_rejected(self):
        with patch.object(
            client.subprocess,
            "run",
        ) as request:

            with self.assertRaisesRegex(
                client.SubmissionError,
                "HTTPS scanner base URL",
            ):
                self.submit(
                    url="http://scanner.example.com"
                )

            request.assert_not_called()

    def test_missing_certificate_rejected(self):
        missing = self.root / "missing.pem"

        with patch.object(
            client.subprocess,
            "run",
        ) as request:

            with self.assertRaisesRegex(
                client.SubmissionError,
                "certificate is missing",
            ):
                self.submit(
                    certificate=str(missing)
                )

            request.assert_not_called()

    def test_missing_api_key_rejected(self):
        with patch.object(
            client.subprocess,
            "run",
        ) as request:

            with self.assertRaisesRegex(
                client.SubmissionError,
                "API key is missing or invalid",
            ):
                self.submit(key="")

            request.assert_not_called()

    def test_failed_submission_is_not_retried(self):
        response = self.mock_response(
            status=502,
            body={"stored": False},
        )

        with patch.object(
            client.subprocess,
            "run",
            return_value=response,
        ) as request:

            with self.assertRaises(
                client.SubmissionError
            ):
                self.submit()

            self.assertEqual(
                request.call_count,
                1,
            )

    # ----------------------------------------
    # Command-line integration test
    # ----------------------------------------

    def test_empty_report_submission_skipped(self):
        empty_report = {
            "schemaVersion": 1,
            "summary": {
                "filesScanned": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
            },
            "files": [],
        }

        report_path = self.root / "aggregate.json"

        report_path.write_text(
            json.dumps(empty_report),
            encoding="utf-8",
        )

        arguments = [
            "submit_scan_report.py",
            "--report", str(report_path),
            "--repository", self.repository,
            "--commit", self.commit,
            "--run-id", self.run_id,
            "--run-attempt", self.run_attempt,
        ]

        with patch.object(
            sys,
            "argv",
            arguments,
        ), patch.object(
            client,
            "submit_report",
        ) as submit:

            status = client.main()

        self.assertEqual(status, 0)
        submit.assert_not_called()


if __name__ == "__main__":
    unittest.main()
