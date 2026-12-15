"""Deterministic PII, HIPAA Safe Harbor, and API secret detection engine."""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .allowlist import Allowlist
from .models import EntityType, Finding, RuleSpec, Severity
from .validators import (
    is_plausible_generic_secret,
    is_valid_calendar_date,
    is_valid_credit_card,
    is_valid_email,
    is_valid_iban,
    is_valid_ipv4,
    is_valid_ipv6,
    is_valid_mrn,
    is_valid_phone,
    is_valid_ssn,
)

# Built-in rule profiles mapping to active EntityType sets.
PROFILES: dict[str, frozenset[EntityType]] = {
    "all": frozenset(EntityType),
    "hipaa-safe-harbor": frozenset(
        {
            EntityType.EMAIL,
            EntityType.PHONE,
            EntityType.SSN,
            EntityType.IPV4,
            EntityType.IPV6,
            EntityType.MRN,
            EntityType.DOB,
            EntityType.CREDIT_CARD,
            EntityType.IBAN,
        }
    ),
    "pci": frozenset({EntityType.CREDIT_CARD, EntityType.IBAN}),
    "secrets": frozenset({EntityType.API_SECRET}),
}

RULE_SPECS: dict[EntityType, RuleSpec] = {
    EntityType.API_SECRET: RuleSpec(
        entity_type=EntityType.API_SECRET,
        rule_id="PRG001",
        severity=Severity.CRITICAL,
        priority=100,
        hipaa_category="Credentials / Security Keys",
        description=(
            "Cloud, VCS, LLM, payment API keys, private key headers, and high-entropy secrets"
        ),
        validation="Vendor prefix match or Shannon entropy >= 3.2 with multi-class check",
    ),
    EntityType.SSN: RuleSpec(
        entity_type=EntityType.SSN,
        rule_id="PRG002",
        severity=Severity.CRITICAL,
        priority=95,
        hipaa_category="HIPAA Safe Harbor #7 (Social Security Numbers)",
        description="US Social Security Numbers",
        validation="SSA area (not 000/666/900-999), group (!=00), and serial (!=0000) validation",
    ),
    EntityType.CREDIT_CARD: RuleSpec(
        entity_type=EntityType.CREDIT_CARD,
        rule_id="PRG003",
        severity=Severity.CRITICAL,
        priority=92,
        hipaa_category="HIPAA Safe Harbor #10 (Account Numbers) / PCI-DSS",
        description=(
            "Payment card primary account numbers (Visa, Mastercard, Amex, Discover, JCB, UnionPay)"
        ),
        validation="IIN/BIN prefix + length rules + Luhn mod-10 checksum",
    ),
    EntityType.IBAN: RuleSpec(
        entity_type=EntityType.IBAN,
        rule_id="PRG004",
        severity=Severity.HIGH,
        priority=90,
        hipaa_category="HIPAA Safe Harbor #10 (Account Numbers)",
        description="International Bank Account Numbers",
        validation="ISO 13616 country length map + mod-97 checksum",
    ),
    EntityType.MRN: RuleSpec(
        entity_type=EntityType.MRN,
        rule_id="PRG005",
        severity=Severity.HIGH,
        priority=85,
        hipaa_category="HIPAA Safe Harbor #8 (Medical Record Numbers)",
        description="Medical record numbers, chart numbers, and patient IDs",
        validation="Contextual clinical prefix + minimum 3-digit identifier check",
    ),
    EntityType.DOB: RuleSpec(
        entity_type=EntityType.DOB,
        rule_id="PRG006",
        severity=Severity.HIGH,
        priority=82,
        hipaa_category="HIPAA Safe Harbor #3 (Individual Dates: DOB, Admission, Discharge)",
        description="Contextual individual dates (date of birth, admission, discharge)",
        validation="Contextual date label + real calendar date validation",
    ),
    EntityType.EMAIL: RuleSpec(
        entity_type=EntityType.EMAIL,
        rule_id="PRG007",
        severity=Severity.MEDIUM,
        priority=80,
        hipaa_category="HIPAA Safe Harbor #6 (Electronic Mail Addresses)",
        description="Email addresses",
        validation="RFC local/domain boundary and alphabetic TLD validation",
    ),
    EntityType.PHONE: RuleSpec(
        entity_type=EntityType.PHONE,
        rule_id="PRG008",
        severity=Severity.MEDIUM,
        priority=70,
        hipaa_category="HIPAA Safe Harbor #4 (Telephone Numbers)",
        description="US/NANP and international telephone numbers",
        validation="10-15 digit bounds, date exclusion, and NANP area/exchange validation",
    ),
    EntityType.IPV6: RuleSpec(
        entity_type=EntityType.IPV6,
        rule_id="PRG009",
        severity=Severity.LOW,
        priority=65,
        hipaa_category="HIPAA Safe Harbor #15 (Internet Protocol Addresses)",
        description="IPv6 network addresses",
        validation="stdlib ipaddress.IPv6Address parsing + timestamp exclusion",
    ),
    EntityType.IPV4: RuleSpec(
        entity_type=EntityType.IPV4,
        rule_id="PRG010",
        severity=Severity.LOW,
        priority=60,
        hipaa_category="HIPAA Safe Harbor #15 (Internet Protocol Addresses)",
        description="IPv4 network addresses",
        validation="stdlib ipaddress.IPv4Address parsing + version prefix exclusion",
    ),
}


@dataclass(frozen=True)
class _PatternDetector:
    entity_type: EntityType
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None
    group: int = 0
    confidence: float = 0.95


_DATE_CORE = (
    r"(?:"
    r"\d{4}[-/]\d{1,2}[-/]\d{1,2}"
    r"|\d{1,2}[-/]\d{1,2}[-/]\d{4}"
    r"|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|"
    r"Dec(?:ember)?)\.?\s+\d{1,2},?\s+\d{4}"
    r"|\d{1,2}\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|"
    r"Dec(?:ember)?)\.?,?\s+\d{4}"
    r")"
)

_DETECTORS: tuple[_PatternDetector, ...] = (
    # API Secrets (known vendor prefixes)
    _PatternDetector(
        entity_type=EntityType.API_SECRET,
        pattern=re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        confidence=0.99,
    ),
    _PatternDetector(
        entity_type=EntityType.API_SECRET,
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
        confidence=0.99,
    ),
    _PatternDetector(
        entity_type=EntityType.API_SECRET,
        pattern=re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,82}\b"),
        confidence=0.99,
    ),
    _PatternDetector(
        entity_type=EntityType.API_SECRET,
        pattern=re.compile(r"\bsk-(?:proj-|ant-api\d{2}-)?[A-Za-z0-9_-]{20,}\b"),
        confidence=0.98,
    ),
    _PatternDetector(
        entity_type=EntityType.API_SECRET,
        pattern=re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
        confidence=0.98,
    ),
    _PatternDetector(
        entity_type=EntityType.API_SECRET,
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        confidence=0.98,
    ),
    _PatternDetector(
        entity_type=EntityType.API_SECRET,
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        confidence=0.98,
    ),
    _PatternDetector(
        entity_type=EntityType.API_SECRET,
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
        confidence=1.0,
    ),
    _PatternDetector(
        entity_type=EntityType.API_SECRET,
        pattern=re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
            r"client[_-]?secret|bearer)\s*[:=]\s*['\"]?([A-Za-z0-9/_+=.-]{16,})['\"]?"
        ),
        validator=is_plausible_generic_secret,
        group=1,
        confidence=0.88,
    ),
    # US SSN
    _PatternDetector(
        entity_type=EntityType.SSN,
        pattern=re.compile(r"(?<!\d)(\d{3})([- ])(\d{2})\2(\d{4})(?!\d)"),
        validator=is_valid_ssn,
        confidence=0.96,
    ),
    # Credit cards (Luhn + IIN validated)
    _PatternDetector(
        entity_type=EntityType.CREDIT_CARD,
        pattern=re.compile(r"(?<![\dA-Za-z])(?:\d(?:[ -]?\d){12,18})(?![\dA-Za-z])"),
        validator=is_valid_credit_card,
        confidence=0.99,
    ),
    # IBAN (ISO 13616 length + mod-97 validated)
    _PatternDetector(
        entity_type=EntityType.IBAN,
        pattern=re.compile(r"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]){11,30}\b"),
        validator=is_valid_iban,
        confidence=0.99,
    ),
    # Medical Record Numbers (prefixed token e.g. MRN-849201 or labeled "MRN: 849201")
    _PatternDetector(
        entity_type=EntityType.MRN,
        pattern=re.compile(r"\bMRN-[A-Z0-9]{4,14}\b"),
        validator=is_valid_mrn,
        confidence=0.96,
    ),
    _PatternDetector(
        entity_type=EntityType.MRN,
        pattern=re.compile(
            r"(?i)\b(?:MRN|Medical\s+Record(?:\s+Number|\s+No\.?|\s*#)?|"
            r"Patient[\s_-]*ID|Chart(?:\s+No\.?|\s*#))\s*[:=#]\s*([A-Z0-9][A-Z0-9-]{4,15})\b"
        ),
        validator=is_valid_mrn,
        group=1,
        confidence=0.92,
    ),
    # Contextual HIPAA dates (DOB, admission, discharge)
    _PatternDetector(
        entity_type=EntityType.DOB,
        pattern=re.compile(
            r"(?i)\b(?:DOB|D\.O\.B\.|Date\s+of\s+Birth|Birth\s*Date|Born(?:\s+on)?|"
            r"Admit(?:ted|sion)?\s+Date|Discharge(?:d)?\s+Date)\s*[:=-]?\s*"
            rf"({_DATE_CORE})\b"
        ),
        validator=is_valid_calendar_date,
        group=1,
        confidence=0.94,
    ),
    # Email addresses
    _PatternDetector(
        entity_type=EntityType.EMAIL,
        pattern=re.compile(
            r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@"
            r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?![A-Za-z0-9._%+-])"
        ),
        validator=is_valid_email,
        confidence=0.98,
    ),
    # Phone numbers (NANP and formatted international)
    _PatternDetector(
        entity_type=EntityType.PHONE,
        pattern=re.compile(
            r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?"
            r"(?:\(\d{2,4}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?!\d)"
        ),
        validator=is_valid_phone,
        confidence=0.90,
    ),
    _PatternDetector(
        entity_type=EntityType.PHONE,
        pattern=re.compile(
            r"(?<!\d)\+\d{1,3}[\s.-](?:\(\d{1,4}\)[\s.-]?|\d{1,4}[\s.-])"
            r"\d{2,4}[\s.-]\d{3,4}(?:[\s.-]\d{2,4})?(?!\d)"
        ),
        validator=is_valid_phone,
        confidence=0.90,
    ),
    # IPv6 (including IPv4-mapped IPv6)
    _PatternDetector(
        entity_type=EntityType.IPV6,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_:])"
            r"(?:(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
            r"(?:\.\d{1,3}\.\d{1,3}\.\d{1,3})?)"
            r"(?![A-Za-z0-9_:])"
        ),
        validator=is_valid_ipv6,
        confidence=0.95,
    ),
    # IPv4
    _PatternDetector(
        entity_type=EntityType.IPV4,
        pattern=re.compile(r"(?<![\dA-Za-z.])(?:\d{1,3}\.){3}\d{1,3}(?![\dA-Za-z.])"),
        validator=is_valid_ipv4,
        confidence=0.92,
    ),
)


def resolve_entities(
    *,
    profile: str = "all",
    only: Iterable[EntityType | str] | None = None,
    skip: Iterable[EntityType | str] | None = None,
) -> frozenset[EntityType]:
    """Compute the active EntityType set from profile, only, and skip filters."""
    profile_key = profile.lower()
    if profile_key not in PROFILES:
        valid = ", ".join(sorted(PROFILES))
        raise ValueError(f"Unknown profile '{profile}'. Expected one of: {valid}")
    active: set[EntityType] = set(PROFILES[profile_key])
    if only is not None:
        only_set = {_coerce_entity(item) for item in only}
        if only_set:
            active &= only_set
    if skip is not None:
        skip_set = {_coerce_entity(item) for item in skip}
        active -= skip_set
    return frozenset(active)


def _coerce_entity(item: EntityType | str) -> EntityType:
    if isinstance(item, EntityType):
        return item
    normalized = item.strip().upper().replace("-", "_")
    try:
        return EntityType(normalized)
    except ValueError as exc:
        valid = ", ".join(e.value for e in EntityType)
        raise ValueError(f"Unknown entity type '{item}'. Valid types: {valid}") from exc


_DOB_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "dob",
        "date_of_birth",
        "dateofbirth",
        "birth_date",
        "birthdate",
        "admission_date",
        "admit_date",
        "discharge_date",
    }
)
_MRN_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "mrn",
        "medical_record_number",
        "medical_record_no",
        "patient_id",
        "patientid",
        "chart_no",
        "chart_number",
    }
)
_SECRET_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "secret_key",
        "access_token",
        "auth_token",
        "client_secret",
        "private_key",
    }
)


def _extract_leaf_field(field_path: str | None) -> str:
    if not field_path:
        return ""
    leaf = field_path.rsplit(".", 1)[-1].split("[", 1)[0]
    return re.sub(r"[\s-]+", "_", leaf.strip().lower())


def _build_line_offsets(text: str) -> list[int]:
    offsets = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            offsets.append(idx + 1)
    return offsets


def _offset_to_line_col(offsets: list[int], pos: int, base_line: int = 1) -> tuple[int, int]:
    line_idx = bisect.bisect_right(offsets, pos) - 1
    line_no = base_line + line_idx
    col_no = (pos - offsets[line_idx]) + 1
    return line_no, col_no


def _make_context_preview(text: str, start: int, end: int, masked: str, radius: int = 24) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    prefix = text[left:start].replace("\n", " ").replace("\r", "")
    suffix = text[end:right].replace("\n", " ").replace("\r", "")
    lead = "..." if left > 0 else ""
    tail = "..." if right < len(text) else ""
    return f"{lead}{prefix}{masked}{suffix}{tail}".strip()


class Scanner:
    """Deterministic PII, HIPAA Safe Harbor, and secret scanner."""

    def __init__(
        self,
        *,
        entities: Iterable[EntityType | str] | None = None,
        profile: str = "all",
        only: Iterable[EntityType | str] | None = None,
        skip: Iterable[EntityType | str] | None = None,
        allowlist: Allowlist | None = None,
    ) -> None:
        if entities is not None:
            self.active_entities = frozenset(_coerce_entity(e) for e in entities)
        else:
            self.active_entities = resolve_entities(profile=profile, only=only, skip=skip)
        self.allowlist = allowlist or Allowlist()
        self._detectors = tuple(
            det for det in _DETECTORS if det.entity_type in self.active_entities
        )

    def scan_text(
        self,
        text: str,
        *,
        file_path: str = "<stdin>",
        field_path: str | None = None,
        base_line: int = 1,
    ) -> list[Finding]:
        """Scan a string and return non-overlapping, sorted, validated findings."""
        if not text or self.allowlist.is_field_allowed(field_path):
            return []

        raw_candidates: list[tuple[int, int, int, float, EntityType, str]] = []
        for det in self._detectors:
            spec = RULE_SPECS[det.entity_type]
            for match in det.pattern.finditer(text):
                value = match.group(det.group)
                start, end = match.span(det.group)
                if not value or start == end:
                    continue
                if det.validator is not None and not det.validator(value):
                    continue
                if self.allowlist.is_match_allowed(det.entity_type, value, field_path=field_path):
                    continue
                raw_candidates.append(
                    (start, end, spec.priority, det.confidence, det.entity_type, value)
                )

        # Structured field-name-aware detection for CSV columns and JSON keys
        leaf = _extract_leaf_field(field_path)
        if leaf:
            stripped = text.strip()
            if stripped:
                s_start = text.find(stripped)
                s_end = s_start + len(stripped)
                field_checks: tuple[
                    tuple[EntityType, frozenset[str], Callable[[str], bool]], ...
                ] = (
                    (EntityType.DOB, _DOB_FIELD_NAMES, is_valid_calendar_date),
                    (EntityType.MRN, _MRN_FIELD_NAMES, is_valid_mrn),
                    (EntityType.API_SECRET, _SECRET_FIELD_NAMES, is_plausible_generic_secret),
                )
                for entity_type, field_names, validator in field_checks:
                    if (
                        entity_type in self.active_entities
                        and leaf in field_names
                        and validator(stripped)
                        and not self.allowlist.is_match_allowed(
                            entity_type, stripped, field_path=field_path
                        )
                    ):
                        spec = RULE_SPECS[entity_type]
                        raw_candidates.append(
                            (s_start, s_end, spec.priority, 0.94, entity_type, stripped)
                        )

        if not raw_candidates:
            return []

        resolved = _resolve_overlaps(raw_candidates)
        line_offsets = _build_line_offsets(text)
        findings: list[Finding] = []
        for start, end, _priority, confidence, entity_type, value in resolved:
            spec = RULE_SPECS[entity_type]
            line_no, col_no = _offset_to_line_col(line_offsets, start, base_line=base_line)
            temp = Finding(
                entity_type=entity_type,
                rule_id=spec.rule_id,
                severity=spec.severity,
                value=value,
                start=start,
                end=end,
                line=line_no,
                col=col_no,
                file_path=file_path,
                field_path=field_path,
                confidence=confidence,
            )
            preview = _make_context_preview(text, start, end, temp.masked_value())
            findings.append(
                Finding(
                    entity_type=temp.entity_type,
                    rule_id=temp.rule_id,
                    severity=temp.severity,
                    value=temp.value,
                    start=temp.start,
                    end=temp.end,
                    line=temp.line,
                    col=temp.col,
                    file_path=temp.file_path,
                    field_path=temp.field_path,
                    context_preview=preview,
                    confidence=temp.confidence,
                )
            )
        return findings


def _resolve_overlaps(
    candidates: list[tuple[int, int, int, float, EntityType, str]],
) -> list[tuple[int, int, int, float, EntityType, str]]:
    """Select non-overlapping spans preferring higher priority, longer length, and earlier start."""
    ordered = sorted(
        candidates,
        key=lambda item: (-item[2], -(item[1] - item[0]), item[0], -item[3]),
    )
    accepted: list[tuple[int, int, int, float, EntityType, str]] = []
    for cand in ordered:
        c_start, c_end = cand[0], cand[1]
        overlaps = any(not (c_end <= a[0] or c_start >= a[1]) for a in accepted)
        if not overlaps:
            accepted.append(cand)
    accepted.sort(key=lambda item: (item[0], item[1]))
    return accepted
