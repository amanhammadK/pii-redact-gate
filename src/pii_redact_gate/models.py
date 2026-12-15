"""Core data structures for pii-redact-gate."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class EntityType(str, Enum):
    """Supported PII, HIPAA Safe Harbor, and secret entity types."""

    EMAIL = "EMAIL"
    PHONE = "PHONE"
    SSN = "SSN"
    CREDIT_CARD = "CREDIT_CARD"
    IPV4 = "IPV4"
    IPV6 = "IPV6"
    IBAN = "IBAN"
    MRN = "MRN"
    DOB = "DOB"
    API_SECRET = "API_SECRET"


class Severity(str, Enum):
    """Finding severity levels ordered from lowest to highest."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class RedactionMode(str, Enum):
    """Supported redaction transformation modes."""

    MASK = "mask"
    HASH = "hash"
    TYPED_TAG = "typed-tag"


class FileFormat(str, Enum):
    """Supported corpus file formats."""

    TEXT = "text"
    MARKDOWN = "markdown"
    CSV = "csv"
    TSV = "tsv"
    JSONL = "jsonl"
    JSON = "json"


@dataclass(frozen=True)
class RuleSpec:
    """Metadata describing a built-in detection rule."""

    entity_type: EntityType
    rule_id: str
    severity: Severity
    priority: int
    hipaa_category: str
    description: str
    validation: str


@dataclass(frozen=True)
class Finding:
    """A single validated PII or secret detection."""

    entity_type: EntityType
    rule_id: str
    severity: Severity
    value: str
    start: int
    end: int
    line: int = 1
    col: int = 1
    file_path: str = "<stdin>"
    field_path: str | None = None
    context_preview: str = ""
    confidence: float = 1.0

    def masked_value(self) -> str:
        """Return a safe preview of the matched value that hides sensitive characters."""
        text = self.value
        if len(text) <= 4:
            return "*" * len(text)
        if self.entity_type == EntityType.EMAIL and "@" in text:
            local, domain = text.split("@", 1)
            local_preview = f"{local[0]}***" if local else "***"
            return f"{local_preview}@{domain}"
        return f"{text[:2]}{'*' * max(3, len(text) - 4)}{text[-2:]}"

    def to_dict(self, *, include_values: bool = False) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        payload: dict[str, Any] = {
            "entity_type": self.entity_type.value,
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "file_path": self.file_path,
            "line": self.line,
            "col": self.col,
            "start": self.start,
            "end": self.end,
            "preview": self.masked_value(),
            "confidence": round(self.confidence, 3),
        }
        if self.field_path is not None:
            payload["field_path"] = self.field_path
        if self.context_preview:
            payload["context"] = self.context_preview
        if include_values:
            payload["value"] = self.value
        return payload


@dataclass
class ScanSummary:
    """Aggregate statistics for a scan across one or more inputs."""

    files_scanned: int = 0
    files_with_findings: int = 0
    total_findings: int = 0
    by_entity: dict[str, int] = field(default_factory=dict)
    by_severity: dict[str, int] = field(default_factory=dict)


@dataclass
class ScanReport:
    """Complete result of a scan operation."""

    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    files_scanned: int = 0

    @property
    def summary(self) -> ScanSummary:
        by_entity: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        flagged_files: set[str] = set()
        for finding in self.findings:
            et = finding.entity_type.value
            sev = finding.severity.value
            by_entity[et] = by_entity.get(et, 0) + 1
            by_severity[sev] = by_severity.get(sev, 0) + 1
            flagged_files.add(finding.file_path)
        return ScanSummary(
            files_scanned=self.files_scanned,
            files_with_findings=len(flagged_files),
            total_findings=len(self.findings),
            by_entity=dict(sorted(by_entity.items())),
            by_severity=dict(sorted(by_severity.items())),
        )

    def exceeds_gate(
        self,
        *,
        fail_on: Severity = Severity.LOW,
        max_findings: int = 0,
    ) -> bool:
        """Return True if findings breach the configured CI gate threshold."""
        qualifying = [f for f in self.findings if f.severity.rank >= fail_on.rank]
        return len(qualifying) > max_findings


@dataclass
class RedactionResult:
    """Result of redacting text or a structured document."""

    redacted_text: str
    findings: list[Finding]
    replacements: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
