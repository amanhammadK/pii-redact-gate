"""pii-redact-gate: Deterministic PII & Safe-Harbor HIPAA scanner and redactor."""

from .allowlist import Allowlist
from .detectors import PROFILES, RULE_SPECS, Scanner, resolve_entities
from .formats import detect_format, discover_files, redact_content, scan_content, scan_paths
from .models import (
    EntityType,
    FileFormat,
    Finding,
    RedactionMode,
    RedactionResult,
    RuleSpec,
    ScanReport,
    ScanSummary,
    Severity,
)
from .redactor import Redactor, load_vault, mask_value, restore_text
from .reporters import format_json, format_report, format_sarif, format_text
from .validators import (
    is_valid_credit_card,
    is_valid_email,
    is_valid_iban,
    is_valid_ipv4,
    is_valid_ipv6,
    is_valid_luhn,
    is_valid_ssn,
)

__version__ = "0.1.0"

__all__ = [
    "Allowlist",
    "EntityType",
    "FileFormat",
    "Finding",
    "PROFILES",
    "RULE_SPECS",
    "RedactionMode",
    "RedactionResult",
    "Redactor",
    "RuleSpec",
    "ScanReport",
    "ScanSummary",
    "Scanner",
    "Severity",
    "__version__",
    "detect_format",
    "discover_files",
    "format_json",
    "format_report",
    "format_sarif",
    "format_text",
    "is_valid_credit_card",
    "is_valid_email",
    "is_valid_iban",
    "is_valid_ipv4",
    "is_valid_ipv6",
    "is_valid_luhn",
    "is_valid_ssn",
    "load_vault",
    "mask_value",
    "redact_content",
    "resolve_entities",
    "restore_text",
    "scan_content",
    "scan_paths",
]
