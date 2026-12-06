import argparse
import json
import sys

from pathlib import Path

from scan_report import (
    SCHEMA_VERSION,
    ReportValidationError,
    require_integer,
)

from upload_scan_reports import (
    reject_duplicate_keys,
    validate_saved_report,
)


def load_completion_manifest(manifest_path):
    """Load and validate a completed scan manifest."""

    path = Path(manifest_path)

    if not path.is_file():
        raise ReportValidationError(
            "Scan completion manifest is missing."
        )

    try:
        manifest = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )

    except (ValueError, UnicodeError):
        raise ReportValidationError(
            "Invalid scan completion manifest."
        ) from None

    if not isinstance(manifest, dict):
        raise ReportValidationError(
            "Invalid manifest structure."
        )

    if (
        type(manifest.get("schemaVersion")) is not int
        or manifest["schemaVersion"] != SCHEMA_VERSION
    ):
        raise ReportValidationError(
            "Unsupported manifest schema version."
        )

    if manifest.get("scanCompleted") is not True:
        raise ReportValidationError(
            "Scan did not complete."
        )

    expected_count = require_integer(
        manifest.get("filesExpected"),
        "filesExpected"
    )

    scanned_count = require_integer(
        manifest.get("filesScanned"),
        "filesScanned"
    )

    if expected_count != scanned_count:
        raise ReportValidationError(
            "Scan completion counts do not match."
        )

    expected_files = manifest.get("expectedFiles")

    if not isinstance(expected_files, list):
        raise ReportValidationError(
            "Invalid expected file list."
        )

    for filename in expected_files:
        if (
            not isinstance(filename, str)
            or not filename
            or not filename.endswith(".js")
        ):
            raise ReportValidationError(
                "Invalid expected JavaScript filename."
            )

    if len(expected_files) != expected_count:
        raise ReportValidationError(
            "Expected file count does not match manifest."
        )

    if len(set(expected_files)) != len(expected_files):
        raise ReportValidationError(
            "Duplicate expected filenames."
        )

    if manifest.get("securityGate") not in ("PASS", "FAIL"):
        raise ReportValidationError(
            "Invalid manifest security gate result."
        )

    return manifest


def aggregate_reports(report_directory, manifest_path):
    """Validate and combine all completed file reports."""

    manifest = load_completion_manifest(manifest_path)

    directory = Path(report_directory)

    if directory.exists() and not directory.is_dir():
        raise ReportValidationError(
            "Invalid scan report directory."
        )

    reports = []
    filenames = set()

    summary = {
        "filesScanned": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    for report_path in sorted(directory.glob("*.json")):

        content = validate_saved_report(report_path)

        report = json.loads(
            content.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )

        filename = report["filename"]

        if filename in filenames:
            raise ReportValidationError(
                "Duplicate scanned filename."
            )

        filenames.add(filename)

        reports.append(report)

        summary["filesScanned"] += 1

        for severity in ("high", "medium", "low"):
            summary[severity] += report["summary"][severity]

    expected_files = set(manifest["expectedFiles"])

    if filenames != expected_files:
        raise ReportValidationError(
            "Saved reports do not match expected scanned files."
        )

    if summary["filesScanned"] != manifest["filesScanned"]:
        raise ReportValidationError(
            "Saved report count does not match manifest."
        )

    expected_gate = (
        "FAIL" if summary["high"] > 0 else "PASS"
    )

    if expected_gate != manifest["securityGate"]:
        raise ReportValidationError(
            "Aggregated security gate does not match manifest."
        )

    reports.sort(key=lambda report: report["filename"])

    return {
        "schemaVersion": SCHEMA_VERSION,
        "summary": summary,
        "files": reports,
    }


def save_aggregated_report(report, output_path):
    """Save the aggregated report as JSON."""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary_path = path.with_name(path.name + ".tmp")

    try:
        with temporary_path.open(
            "w", encoding="utf-8"
        ) as output:
            json.dump(report, output, indent=2)
            output.write("\n")

        temporary_path.replace(path)

    finally:
        if temporary_path.exists():
            temporary_path.unlink()

    return path


def main():
    parser = argparse.ArgumentParser(
        description="Aggregate completed SecureGate scan reports."
    )

    parser.add_argument(
        "--report-dir",
        required=True,
    )

    parser.add_argument(
        "--manifest",
        required=True,
    )

    parser.add_argument(
        "--output",
        required=True,
    )

    args = parser.parse_args()

    try:
        output_path = Path(args.output)
        report_directory = Path(args.report_dir).resolve()

        if output_path.resolve().is_relative_to(report_directory):
            raise ReportValidationError(
                "Aggregated output must be outside the report directory."
            )

        if output_path.resolve() == Path(args.manifest).resolve():
            raise ReportValidationError(
                "Aggregated output must not replace the manifest."
            )

        output_path.unlink(missing_ok=True)

        report = aggregate_reports(
            args.report_dir,
            args.manifest,
        )

        path = save_aggregated_report(
            report,
            output_path,
        )

    except (ReportValidationError, OSError, ValueError) as error:
        print(
            f"Report aggregation failed: {error}",
            file=sys.stderr,
        )

        return 1

    summary = report["summary"]

    print(f"Aggregated report saved: {path.name}")
    print(f"Files scanned: {summary['filesScanned']}")
    print(f"HIGH findings: {summary['high']}")
    print(f"MEDIUM findings: {summary['medium']}")
    print(f"LOW findings: {summary['low']}")
    print("Report aggregation completed successfully.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
