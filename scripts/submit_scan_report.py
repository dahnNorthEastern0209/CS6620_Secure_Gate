import argparse
import json
import os
import re
import subprocess
import sys

from pathlib import Path
from urllib.parse import urlsplit

from scan_report import (
    SCHEMA_VERSION,
    ReportValidationError,
    require_integer,
    sanitize_report,
)

from upload_scan_reports import (
    reject_duplicate_keys,
    validate_repository,
    validate_commit_sha,
)


MAX_REQUEST_BYTES = 1_000_000


class SubmissionError(RuntimeError):
    """Raised when a scan report cannot be submitted."""


def validate_run_identifier(value, field):
    """Require a positive numeric GitHub Actions identifier."""

    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[1-9][0-9]*", value)
    ):
        raise SubmissionError(f"Invalid {field}.")

    return value


def validate_aggregated_report(report):
    """Verify aggregated report structure and vulnerability totals."""

    if not isinstance(report, dict):
        raise ReportValidationError(
            "Invalid aggregated report."
        )

    if set(report) != {
        "schemaVersion", "summary", "files"
    }:
        raise ReportValidationError(
            "Unexpected aggregated report fields."
        )

    if (
        type(report.get("schemaVersion")) is not int
        or report["schemaVersion"] != SCHEMA_VERSION
    ):
        raise ReportValidationError(
            "Unsupported aggregated report schema."
        )

    summary = report.get("summary")
    files = report.get("files")

    if not isinstance(summary, dict):
        raise ReportValidationError(
            "Invalid aggregated summary."
        )

    if not isinstance(files, list):
        raise ReportValidationError(
            "Invalid aggregated file list."
        )

    expected_summary = {
        "filesScanned": len(files),
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    if set(summary) != set(expected_summary):
        raise ReportValidationError(
            "Unexpected aggregated summary fields."
        )

    for field in expected_summary:
        require_integer(
            summary.get(field),
            f"summary.{field}"
        )

    filenames = set()

    for item in files:
        if not isinstance(item, dict):
            raise ReportValidationError(
                "Invalid individual report."
            )

        filename = item.get("filename")

        if (
            not isinstance(filename, str)
            or not filename
            or not filename.endswith(".js")
        ):
            raise ReportValidationError(
                "Invalid scanned filename."
            )

        if filename in filenames:
            raise ReportValidationError(
                "Duplicate scanned filename."
            )

        filenames.add(filename)

        expected = sanitize_report(item, filename)

        timestamp = item.get("scannedAt")

        from datetime import datetime, timedelta

        if not isinstance(timestamp, str):
            raise ReportValidationError(
                "Missing scan timestamp."
            )

        try:
            parsed = datetime.fromisoformat(timestamp)
        except ValueError:
            raise ReportValidationError(
                "Invalid scan timestamp."
            ) from None

        if parsed.utcoffset() != timedelta(0):
            raise ReportValidationError(
                "Scan timestamp must use UTC."
            )

        expected["scannedAt"] = timestamp

        if item != expected:
            raise ReportValidationError(
                "Unexpected or unsanitized report fields."
            )

        for severity in ("high", "medium", "low"):
            expected_summary[severity] += (
                item["summary"][severity]
            )

    if summary != expected_summary:
        raise ReportValidationError(
            "Aggregated vulnerability counts do not match."
        )

    return report


def load_aggregated_report(report_path):
    """Load and validate the saved aggregated report."""

    try:
        report = json.loads(
            Path(report_path).read_text(encoding="utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )

    except (ValueError, UnicodeError):
        raise ReportValidationError(
            "Invalid aggregated JSON report."
        ) from None

    return validate_aggregated_report(report)


def build_payload(report, repository, commit, run_id, run_attempt):
    """Construct the agreed POST /reports request."""

    if (
        not isinstance(repository, str)
        or repository.count("/") != 1
    ):
        raise SubmissionError(
            "Invalid GitHub repository."
        )

    owner, repo = repository.split("/")

    validate_repository(owner, repo)
    validate_commit_sha(commit)

    validate_run_identifier(run_id, "runId")
    validate_run_identifier(run_attempt, "runAttempt")

    validate_aggregated_report(report)

    payload = {
        "repository": repository,
        "commit": commit,
        "runId": run_id,
        "runAttempt": run_attempt,
        "report": report,
    }

    content = json.dumps(
        payload,
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("utf-8")

    if len(content) > MAX_REQUEST_BYTES:
        raise SubmissionError(
            "Report request exceeds the 1 MB limit."
        )

    return content


def build_expected_key(repository, commit, run_id, run_attempt):
    """Construct the expected S3 object key."""

    return (
        f"repos/{repository}/commits/{commit}/"
        f"scans/{run_id}-{run_attempt}.json"
    )


def submit_report(url, key, certificate, payload, expected_key):
    """Submit a report once over verified HTTPS."""

    parsed_url = urlsplit(url)

    if (
        parsed_url.scheme != "https"
        or not parsed_url.hostname
        or parsed_url.username is not None
        or parsed_url.password is not None
        or parsed_url.query
        or parsed_url.fragment
        or parsed_url.path not in ("", "/")
    ):
        raise SubmissionError(
            "A valid HTTPS scanner base URL is required."
        )

    if (
        not key
        or "\r" in key
        or "\n" in key
    ):
        raise SubmissionError(
            "Scanner API key is missing or invalid."
        )

    if not certificate or not Path(certificate).is_file():
        raise SubmissionError(
            "Scanner CA certificate is missing."
        )

    command = [
        "curl",
        "-q",
        "--silent",
        "--show-error",
        "--proto", "=https",
        "--cacert", str(certificate),
        "--connect-timeout", "5",
        "--max-time", "15",
        "-H", "Content-Type: application/json",
        "-H", f"x-api-key: {key}",
        "--data-binary", "@-",
        "--write-out", "\n%{http_code}",
        f"{url.rstrip('/')}/reports",
    ]

    try:
        response = subprocess.run(
            command,
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
        )

    except subprocess.TimeoutExpired:
        raise SubmissionError(
            "Report submission timed out; storage status is unknown."
        ) from None

    except OSError:
        raise SubmissionError(
            "Unable to execute the report submission request."
        ) from None

    if response.returncode != 0:
        raise SubmissionError(
            f"Report submission failed: curl exit code "
            f"{response.returncode}. Storage status is unconfirmed."
        )

    body, separator, status = response.stdout.rpartition(b"\n")

    if (
        not separator
        or len(status) != 3
        or not status.isdigit()
    ):
        raise SubmissionError(
            "Invalid HTTP response status."
        )

    http_status = int(status)

    error_messages = {
        400: "Invalid report request.",
        401: "Scanner authentication failed.",
        413: "Report request exceeds the server size limit.",
        502: "Server failed to store the report in S3.",
        503: "Report endpoint is unavailable.",
        504: "Report endpoint timed out.",
    }

    if http_status != 201:
        reason = error_messages.get(
            http_status,
            "Unexpected report endpoint response.",
        )

        raise SubmissionError(
            f"HTTP {http_status}: {reason}"
        )

    try:
        result = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )

    except (ValueError, UnicodeError):
        raise SubmissionError(
            "Invalid report submission response."
        ) from None

    if (
        not isinstance(result, dict)
        or result.get("stored") is not True
    ):
        raise SubmissionError(
            "Server did not confirm report storage."
        )

    if result.get("key") != expected_key:
        raise SubmissionError(
            "Returned S3 object key does not match."
        )

    return result


def main():
    parser = argparse.ArgumentParser(
        description="Submit an aggregated SecureGate report over HTTPS."
    )

    parser.add_argument("--report", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)

    args = parser.parse_args()

    try:
        report = load_aggregated_report(args.report)

        if report["summary"]["filesScanned"] == 0:
            print("No scanned JavaScript files. Report submission skipped.")
            return 0

        payload = build_payload(
            report,
            args.repository,
            args.commit,
            args.run_id,
            args.run_attempt,
        )

        expected_key = build_expected_key(
            args.repository,
            args.commit,
            args.run_id,
            args.run_attempt,
        )

        result = submit_report(
            os.environ.get("SCANNER_URL", ""),
            os.environ.get("SCANNER_API_KEY", ""),
            os.environ.get("SCANNER_CA_CERT", ""),
            payload,
            expected_key,
        )

    except (SubmissionError, ReportValidationError,
            ValueError, OSError) as error:

        print(
            f"Report submission failed: {error}",
            file=sys.stderr,
        )

        return 1

    print("HTTP 201: Report stored successfully.")
    print(f"S3 object key: {result['key']}")
    print("SecureGate report submission completed.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
