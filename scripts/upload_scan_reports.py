import argparse
import hashlib
import json
import re
import sys

from datetime import datetime, timedelta
from pathlib import Path

import boto3

from botocore.exceptions import BotoCoreError, ClientError

from scan_report import (
    SCHEMA_VERSION,
    ReportValidationError,
    sanitize_report,
)


def validate_repository(owner, repo):
    """Validate GitHub repository identifiers."""

    for value in (owner, repo):
        if (
            not re.fullmatch(r"[A-Za-z0-9_.-]+", value)
            or value in (".", "..")
        ):
            raise ValueError("Invalid repository identifier.")


def validate_commit_sha(sha):
    """Require a complete Git commit SHA."""

    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("Invalid full commit SHA.")

    return sha


def validate_bucket_owner(account_id):
    """Validate the expected AWS account ID."""

    if not re.fullmatch(r"[0-9]{12}", account_id):
        raise ValueError("Invalid expected bucket owner.")


def reject_duplicate_keys(pairs):
    """Reject JSON objects containing duplicate keys."""

    result = {}

    for key, value in pairs:
        if key in result:
            raise ReportValidationError(
                "Duplicate JSON field detected."
            )

        result[key] = value

    return result


def validate_saved_report(report_path):
    """Validate a saved report without modifying its contents."""

    content = report_path.read_bytes()

    try:
        report = json.loads(
            content.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )

    except (ValueError, UnicodeError):
        raise ReportValidationError(
            "Invalid saved JSON report."
        ) from None

    if not isinstance(report, dict):
        raise ReportValidationError(
            "Invalid saved report structure."
        )

    if (
        type(report.get("schemaVersion")) is not int
        or report["schemaVersion"] != SCHEMA_VERSION
    ):
        raise ReportValidationError(
            "Unsupported report schema version."
        )

    if report.get("sanitized") is not True:
        raise ReportValidationError(
            "Report is not marked as sanitized."
        )

    filename = report.get("filename")

    if (
        not isinstance(filename, str)
        or not filename
        or not filename.endswith(".js")
    ):
        raise ReportValidationError(
            "Invalid scanned filename."
        )

    timestamp = report.get("scannedAt")

    if not isinstance(timestamp, str):
        raise ReportValidationError(
            "Missing scan timestamp."
        )

    try:
        parsed_timestamp = datetime.fromisoformat(timestamp)

    except ValueError:
        raise ReportValidationError(
            "Invalid scan timestamp."
        ) from None

    if parsed_timestamp.utcoffset() != timedelta(0):
        raise ReportValidationError(
            "Scan timestamp must use UTC."
        )

    expected_report = sanitize_report(report, filename)

    # Preserve the original scan timestamp.
    expected_report["scannedAt"] = timestamp

    # Require the saved report to match the sanitized schema.
    if report != expected_report:
        raise ReportValidationError(
            "Report contains unexpected or unsanitized fields."
        )

    expected_filename = hashlib.sha256(
        filename.encode("utf-8")
    ).hexdigest() + ".json"

    if report_path.name != expected_filename:
        raise ReportValidationError(
            "Report filename does not match scanned file hash."
        )

    return content


def build_object_key(owner, repo, sha, report_name):
    """Construct a commit-specific S3 object key."""

    validate_repository(owner, repo)
    validate_commit_sha(sha)

    if not re.fullmatch(r"[0-9a-f]{64}\.json", report_name):
        raise ValueError("Invalid report object filename.")

    return (
        f"repos/{owner}/{repo}/commits/"
        f"{sha}/scans/{report_name}"
    )


def discover_bucket(ssm_client, parameter_name):
    """Retrieve the reports bucket name from Parameter Store."""

    response = ssm_client.get_parameter(
        Name=parameter_name
    )

    bucket = response["Parameter"]["Value"]

    if not isinstance(bucket, str) or not bucket.strip():
        raise ValueError("Reports bucket name is missing.")

    return bucket


def upload_reports(
    report_directory,
    owner,
    repo,
    sha,
    parameter_name,
    expected_bucket_owner,
    s3_client,
    ssm_client,
):
    """Validate and upload all preserved scanner reports."""

    validate_repository(owner, repo)
    validate_commit_sha(sha)
    validate_bucket_owner(expected_bucket_owner)

    directory = Path(report_directory)

    if not directory.is_dir():
        raise ValueError("Report directory does not exist.")

    report_paths = sorted(directory.glob("*.json"))

    if not report_paths:
        raise ValueError("No JSON reports available to upload.")

    validated_reports = []

    # Validate every report before starting any upload.
    for report_path in report_paths:
        if report_path.is_symlink() or not report_path.is_file():
            raise ValueError("Invalid report file.")

        content = validate_saved_report(report_path)

        object_key = build_object_key(
            owner,
            repo,
            sha,
            report_path.name,
        )

        validated_reports.append((object_key, content))

    bucket = discover_bucket(
        ssm_client,
        parameter_name,
    )

    uploaded_keys = []

    for object_key, content in validated_reports:
        response = s3_client.put_object(
            Bucket=bucket,
            Key=object_key,
            Body=content,
            ContentType="application/json",
            ServerSideEncryption="AES256",
            ExpectedBucketOwner=expected_bucket_owner,
        )

        uploaded_keys.append(object_key)

        print(f"Uploaded: s3://{bucket}/{object_key}")

        version_id = response.get("VersionId")

        if version_id:
            print(f"Version ID: {version_id}")

    print(f"Successfully uploaded {len(uploaded_keys)} report(s).")

    return uploaded_keys


def main():
    parser = argparse.ArgumentParser(
        description="Upload sanitized SecureGate reports to AWS S3."
    )

    parser.add_argument("--report-dir", required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--bucket-param", required=True)
    parser.add_argument("--expected-bucket-owner", required=True)
    parser.add_argument("--region", default="us-east-1")

    args = parser.parse_args()

    try:
        session = boto3.session.Session(
            region_name=args.region
        )

        upload_reports(
            report_directory=args.report_dir,
            owner=args.owner,
            repo=args.repo,
            sha=args.sha,
            parameter_name=args.bucket_param,
            expected_bucket_owner=args.expected_bucket_owner,
            s3_client=session.client("s3"),
            ssm_client=session.client("ssm"),
        )

        return 0

    except ClientError as error:
        error_code = error.response.get(
            "Error", {}
        ).get("Code", "Unknown")

        print(
            f"Report upload failed: AWS error {error_code}.",
            file=sys.stderr,
        )

        return 1

    except BotoCoreError:
        print(
            "Report upload failed: AWS SDK error.",
            file=sys.stderr,
        )

        return 1

    except (ValueError, OSError, KeyError, TypeError):
        print(
            "Report upload failed: invalid report or configuration.",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    sys.exit(main())
