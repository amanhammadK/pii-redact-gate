"""Output formatters for scan reports: plain text, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any

from .detectors import RULE_SPECS
from .models import ScanReport, Severity

TOOL_NAME = "pii-redact-gate"
TOOL_VERSION = "0.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_SARIF_LEVELS: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def format_report(
    report: ScanReport,
    *,
    output_format: str = "text",
    include_values: bool = False,
) -> str:
    """Render a ScanReport in text, json, or sarif format."""
    fmt = output_format.strip().lower()
    if fmt == "text":
        return format_text(report, include_values=include_values)
    if fmt == "json":
        return format_json(report, include_values=include_values)
    if fmt == "sarif":
        return format_sarif(report, include_values=include_values)
    raise ValueError(f"Unsupported report format '{output_format}'. Use text, json, or sarif.")


def format_text(report: ScanReport, *, include_values: bool = False) -> str:
    """Render a concise, human-readable terminal report."""
    summary = report.summary
    lines: list[str] = []
    if report.findings:
        for finding in report.findings:
            loc = f"{finding.file_path}:{finding.line}:{finding.col}"
            if finding.field_path:
                loc = f"{loc} ({finding.field_path})"
            shown = finding.value if include_values else finding.masked_value()
            lines.append(
                f"[{finding.severity.value.upper():8s}] {finding.rule_id} "
                f"{finding.entity_type.value:11s} {loc} -> {shown}"
            )
    else:
        lines.append("No PII or secret findings detected.")

    if report.warnings:
        lines.append("")
        lines.append("Warnings:")
        for warning in report.warnings:
            lines.append(f"  - {warning}")

    lines.append("")
    lines.append(
        f"Summary: {summary.total_findings} finding(s) across "
        f"{summary.files_with_findings}/{summary.files_scanned} file(s)."
    )
    if summary.by_entity:
        breakdown = ", ".join(f"{k}={v}" for k, v in summary.by_entity.items())
        lines.append(f"By entity: {breakdown}")
    if summary.by_severity:
        sev_breakdown = ", ".join(f"{k}={v}" for k, v in summary.by_severity.items())
        lines.append(f"By severity: {sev_breakdown}")
    return "\n".join(lines) + "\n"


def format_json(report: ScanReport, *, include_values: bool = False) -> str:
    """Render a structured JSON report suitable for CI artifacts and downstream pipelines."""
    summary = report.summary
    payload: dict[str, Any] = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "summary": {
            "files_scanned": summary.files_scanned,
            "files_with_findings": summary.files_with_findings,
            "total_findings": summary.total_findings,
            "by_entity": summary.by_entity,
            "by_severity": summary.by_severity,
        },
        "warnings": list(report.warnings),
        "findings": [f.to_dict(include_values=include_values) for f in report.findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def format_sarif(report: ScanReport, *, include_values: bool = False) -> str:
    """Render a SARIF v2.1.0 document compatible with GitHub Code Scanning."""
    rules_payload = []
    for spec in sorted(RULE_SPECS.values(), key=lambda s: s.rule_id):
        rules_payload.append(
            {
                "id": spec.rule_id,
                "name": spec.entity_type.value,
                "shortDescription": {"text": f"Detect {spec.entity_type.value}"},
                "fullDescription": {"text": spec.description},
                "defaultConfiguration": {"level": _SARIF_LEVELS[spec.severity]},
                "properties": {
                    "hipaa_category": spec.hipaa_category,
                    "validation": spec.validation,
                    "security-severity": _security_severity_score(spec.severity),
                },
            }
        )

    results_payload = []
    for finding in report.findings:
        display_val = finding.value if include_values else finding.masked_value()
        field_note = f" in field '{finding.field_path}'" if finding.field_path else ""
        message = (
            f"Detected {finding.entity_type.value} ({finding.rule_id}){field_note}: {display_val}"
        )
        uri = finding.file_path.replace("\\", "/")
        result_entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": _SARIF_LEVELS[finding.severity],
            "message": {"text": message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {
                            "startLine": max(1, finding.line),
                            "startColumn": max(1, finding.col),
                            "endColumn": max(1, finding.col + len(finding.value)),
                        },
                    }
                }
            ],
            "properties": {
                "entity_type": finding.entity_type.value,
                "severity": finding.severity.value,
                "confidence": round(finding.confidence, 3),
            },
        }
        if finding.field_path:
            result_entry["properties"]["field_path"] = finding.field_path
        results_payload.append(result_entry)

    sarif_doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/amanhammadK/pii-redact-gate",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n"


def _security_severity_score(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "7.8",
        Severity.MEDIUM: "5.5",
        Severity.LOW: "3.1",
    }[severity]
