import json
import hashlib

from datetime import datetime, timezone
from pathlib import Path


SCHEMA_VERSION = 1

VULNERABILITY_RULES = {
    "HARDCODED_SECRET": ("Hardcoded Secret", "HIGH"),
    "NOSQL_INJECTION": ("NoSQL Injection Risk", "HIGH"),
    "XSS": ("Cross-Site Scripting (XSS)", "HIGH"),
    "PATH_TRAVERSAL": ("Path Traversal", "HIGH"),
    "SQL_INJECTION": ("SQL Injection Risk", "HIGH"),
    "INSECURE_FUNCTION": ("Insecure Function Usage", "HIGH"),
    "INSECURE_RANDOM": ("Insecure Randomness", "MEDIUM"),
    "SENSITIVE_DATA_LOG": ("Sensitive Data Logging", "MEDIUM"),
    "HARDCODED_IP": ("Hardcoded IP Address", "MEDIUM"),
    "WEAK_CRYPTO": ("Weak Cryptography", "MEDIUM"),
    "SECURITY_TODO": ("Security TODO/FIXME", "LOW"),
}


class ReportValidationError(ValueError):
    """Raised when a scanner report cannot be safely preserved."""


def require_integer(value, field, minimum=0):
    """Validate an integer report field."""

    if type(value) is not int or value < minimum:
        raise ReportValidationError(
            f"Invalid report field: {field}."
        )

    return value

def validate_summary(summary):
    """Validate vulnerability counts in a scanner response."""

    if not isinstance(summary, dict):
        raise ReportValidationError(
            "Missing or invalid vulnerability summary."
        )

    validated = {}

    for field in (
        "totalVulnerabilities",
        "high",
        "medium",
        "low",
    ):
        validated[field] = require_integer(
            summary.get(field),
            f"summary.{field}"
        )

    expected_total = (
        validated["high"]
        + validated["medium"]
        + validated["low"]
    )

    if validated["totalVulnerabilities"] != expected_total:
        raise ReportValidationError(
            "Vulnerability summary counts do not match."
        )

    return validated

def sanitize_vulnerability(finding, filename):
    """Validate and sanitize an individual vulnerability finding."""

    if not isinstance(finding, dict):
        raise ReportValidationError(
            "Invalid vulnerability finding."
        )

    rule_id = finding.get("id")

    if (
        not isinstance(rule_id, str)
        or rule_id not in VULNERABILITY_RULES
    ):
        raise ReportValidationError(
            "Unknown vulnerability rule."
        )

    name, expected_severity = VULNERABILITY_RULES[rule_id]

    if finding.get("severity") != expected_severity:
        raise ReportValidationError(
            "Vulnerability severity does not match its rule."
        )

    if finding.get("file") != filename:
        raise ReportValidationError(
            "Vulnerability filename does not match scanned file."
        )

    return {
        "id": rule_id,
        "name": name,
        "severity": expected_severity,
        "file": filename,
        "line": require_integer(
            finding.get("line"), "line", minimum=1
        ),
        "column": require_integer(
            finding.get("column"), "column", minimum=1
        ),
    }

def sanitize_report(report, filename):
    """Validate and sanitize a complete scanner response."""

    if not isinstance(report, dict):
        raise ReportValidationError(
            "Invalid scanner report."
        )

    if report.get("success") is not True:
        raise ReportValidationError(
            "Unsuccessful scanner report."
        )

    if report.get("filename") != filename:
        raise ReportValidationError(
            "Report filename does not match scanned file."
        )

    summary = validate_summary(
        report.get("summary")
    )

    findings = report.get("vulnerabilities")

    if not isinstance(findings, list):
        raise ReportValidationError(
            "Missing or invalid vulnerability list."
        )

    sanitized_findings = [
        sanitize_vulnerability(finding, filename)
        for finding in findings
    ]

    actual_counts = {
        "high": 0,
        "medium": 0,
        "low": 0
    }

    for finding in sanitized_findings:
        severity = finding["severity"].lower()
        actual_counts[severity] += 1

    for severity, count in actual_counts.items():
        if summary[severity] != count:
            raise ReportValidationError(
                "Summary does not match vulnerability findings."
            )

    if summary["totalVulnerabilities"] != len(
        sanitized_findings
    ):
        raise ReportValidationError(
            "Total does not match vulnerability findings."
        )

    return {
        "schemaVersion": SCHEMA_VERSION,
        "success": True,
        "filename": filename,
        "scannedAt": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "vulnerabilities": sanitized_findings,
        "securityGate": (
            "FAIL" if summary["high"] > 0 else "PASS"
        ),
        "sanitized": True
    }

def save_report(report, filename, report_directory):
    """Sanitize and preserve a scanner report as a JSON file."""

    sanitized = sanitize_report(report, filename)

    directory = Path(report_directory)
    directory.mkdir(
        parents=True,
        exist_ok=True
    )

    filename_hash = hashlib.sha256(
        filename.encode("utf-8")
    ).hexdigest()

    report_path = directory / f"{filename_hash}.json"

    with report_path.open("w", encoding="utf-8") as output:
        json.dump(
            sanitized,
            output,
            indent=2,
            ensure_ascii=True
        )
        output.write("\n")

    return report_path






