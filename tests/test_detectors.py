"""Tests for Scanner detection rules, overlap resolution, profiles, and allowlists."""

from __future__ import annotations

from pii_redact_gate.allowlist import Allowlist
from pii_redact_gate.detectors import Scanner
from pii_redact_gate.models import EntityType


def test_scanner_detects_all_core_entity_types() -> None:
    sample = "\n".join(
        [
            "Patient email: alice.chen@clinic.org",
            "Callback phone: (415) 555-0192",
            "SSN: 123-45-6789",
            "Billing card: 4532-0151-1283-0366",
            "Wire IBAN: DE89 3704 0044 0532 0130 00",
            "Client IPv4: 10.24.88.14 and IPv6: 2001:db8::8a2e:370:7334",
            "Chart MRN: MRN-849201",
            "DOB: 1984-07-19",
            "AWS key: AKIAIOSFODNN7EXAMPLE",
        ]
    )
    findings = Scanner().scan_text(sample)
    detected_types = {f.entity_type for f in findings}
    assert detected_types == {
        EntityType.EMAIL,
        EntityType.PHONE,
        EntityType.SSN,
        EntityType.CREDIT_CARD,
        EntityType.IBAN,
        EntityType.IPV4,
        EntityType.IPV6,
        EntityType.MRN,
        EntityType.DOB,
        EntityType.API_SECRET,
    }


def test_scanner_avoids_common_false_positives() -> None:
    clean_doc = "\n".join(
        [
            "# Release Notes v1.2.3.4",
            "Logged at 12:34:56 UTC on build 2026-04-01.",
            "Order reference: 1234-5678-9012-3456 (not a valid Luhn/IIN card).",
            "Invalid SSN placeholder: 000-00-0000 and 666-12-3456.",
            "C++ namespace std::vector::iterator.",
            "Example config: api_key=your_api_key_placeholder",
            "Patient ID required before intake.",
        ]
    )
    findings = Scanner().scan_text(clean_doc)
    assert findings == []


def test_scanner_profile_and_entity_filters() -> None:
    text = "email: ops@hospital.org key: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    secrets_only = Scanner(profile="secrets").scan_text(text)
    assert [f.entity_type for f in secrets_only] == [EntityType.API_SECRET]

    hipaa_only = Scanner(profile="hipaa-safe-harbor").scan_text(text)
    assert [f.entity_type for f in hipaa_only] == [EntityType.EMAIL]

    skipped = Scanner(skip=["EMAIL"]).scan_text(text)
    assert [f.entity_type for f in skipped] == [EntityType.API_SECRET]


def test_allowlist_values_regex_cidr_and_fields() -> None:
    allowlist = Allowlist.from_dict(
        {
            "values": ["123-45-6789"],
            "regex": ["EMAIL:.*@example\\.org$"],
            "cidrs": ["192.0.2.0/24"],
            "fields": ["$.meta.audit_ip", "re:^test_"],
        }
    )
    scanner = Scanner(allowlist=allowlist)

    text = "Exempt: ops@example.org 123-45-6789 192.0.2.55 | Real: jane@hospital.net 198.51.100.7"
    findings = scanner.scan_text(text)
    assert [(f.entity_type, f.value) for f in findings] == [
        (EntityType.EMAIL, "jane@hospital.net"),
        (EntityType.IPV4, "198.51.100.7"),
    ]

    # Field exemption suppresses findings inside that structured path
    assert scanner.scan_text("198.51.100.7", field_path="$.meta.audit_ip") == []
    assert scanner.scan_text("jane@hospital.net", field_path="test_contact") == []


def test_structured_field_detection_for_dob_and_mrn() -> None:
    scanner = Scanner()
    dob_findings = scanner.scan_text("1978-11-04", field_path="$.patient.date_of_birth")
    assert len(dob_findings) == 1
    assert dob_findings[0].entity_type == EntityType.DOB
    assert dob_findings[0].value == "1978-11-04"

    mrn_findings = scanner.scan_text("8849201", field_path="mrn")
    assert len(mrn_findings) == 1
    assert mrn_findings[0].entity_type == EntityType.MRN
    assert mrn_findings[0].value == "8849201"
