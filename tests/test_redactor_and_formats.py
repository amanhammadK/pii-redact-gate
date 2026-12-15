"""Tests for redaction modes, vault restoration, and structured format handlers."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from pii_redact_gate.detectors import Scanner
from pii_redact_gate.formats import redact_content, scan_content
from pii_redact_gate.models import EntityType, FileFormat, RedactionMode
from pii_redact_gate.redactor import Redactor, load_vault, restore_text


def test_mask_mode_format_preserving() -> None:
    scanner = Scanner()
    redactor = Redactor(scanner, mode=RedactionMode.MASK, keep_last=4)
    text = "Card 4532-0151-1283-0366 SSN 123-45-6789 Email ada@clinic.org"
    res = redactor.redact_text(text)
    assert "****-****-****-0366" in res.redacted_text
    assert "***-**-6789" in res.redacted_text
    assert "***@******.org" in res.redacted_text
    assert "4532" not in res.redacted_text


def test_hash_mode_deterministic_hmac_sha256() -> None:
    text = "First: alice@clinic.org Second: bob@clinic.org Repeat: alice@clinic.org"
    r1 = Redactor(Scanner(), mode=RedactionMode.HASH, hmac_key="unit-test-secret").redact_text(text)
    r2 = Redactor(Scanner(), mode=RedactionMode.HASH, hmac_key="unit-test-secret").redact_text(text)
    r3 = Redactor(Scanner(), mode=RedactionMode.HASH, hmac_key="different-secret").redact_text(text)

    assert r1.redacted_text == r2.redacted_text
    assert r1.redacted_text != r3.redacted_text
    # Repeated email maps to the exact same pseudonym token
    tokens = [part for part in r1.redacted_text.split() if part.startswith("[EMAIL:h_")]
    assert len(tokens) == 3
    assert tokens[0] == tokens[2]
    assert tokens[0] != tokens[1]


def test_typed_tag_mode_and_reversible_vault_restore(tmp_path: Path) -> None:
    original = (
        "Contact dr.lee@clinic.org or (415) 555-0192. "
        "CC dr.lee@clinic.org on MRN-849201 (DOB: 1984-07-19)."
    )
    redactor = Redactor(Scanner(), mode=RedactionMode.TYPED_TAG)
    res = redactor.redact_text(original)
    assert "[EMAIL_1]" in res.redacted_text
    assert res.redacted_text.count("[EMAIL_1]") == 2
    assert "[PHONE_1]" in res.redacted_text
    assert "[MRN_1]" in res.redacted_text
    assert "[DOB_1]" in res.redacted_text
    assert "dr.lee@clinic.org" not in res.redacted_text

    vault_file = tmp_path / "vault.json"
    redactor.save_vault(vault_file)
    vault = load_vault(vault_file)
    restored, count = restore_text(res.redacted_text, vault)
    assert restored == original
    assert count == 5


def test_csv_format_scanning_and_redaction() -> None:
    csv_input = (
        "patient_id,dob,email,notes\n"
        'MRN-100234,1982-05-14,maya@hospital.org,"Called (212) 555-0144, stable"\n'
        'MRN-100235,1990-12-01,sam@hospital.org,"No PHI here"\n'
    )
    scanner = Scanner()
    findings, warnings = scan_content(
        csv_input, scanner, file_format=FileFormat.CSV, file_path="patients.csv"
    )
    assert warnings == []
    assert any(f.field_path == "patient_id" and f.entity_type == EntityType.MRN for f in findings)
    assert any(f.field_path == "dob" and f.entity_type == EntityType.DOB for f in findings)
    assert any(f.field_path == "notes" and f.entity_type == EntityType.PHONE for f in findings)

    redactor = Redactor(scanner, mode=RedactionMode.TYPED_TAG)
    res = redact_content(csv_input, redactor, file_format=FileFormat.CSV, file_path="patients.csv")
    rows = list(csv.reader(io.StringIO(res.redacted_text)))
    assert rows[0] == ["patient_id", "dob", "email", "notes"]
    assert rows[1] == ["[MRN_1]", "[DOB_1]", "[EMAIL_1]", "Called [PHONE_1], stable"]
    assert rows[2] == ["[MRN_2]", "[DOB_2]", "[EMAIL_2]", "No PHI here"]


def test_jsonl_format_nested_redaction_and_malformed_line_fallback() -> None:
    jsonl_input = (
        "\n".join(
            [
                json.dumps(
                    {
                        "id": 1,
                        "patient": {"mrn": "8849201", "dob": "1979-03-22"},
                        "messages": [{"role": "user", "content": "Email me at nurse@clinic.org"}],
                    }
                ),
                "{malformed json line with ssn 123-45-6789",
            ]
        )
        + "\n"
    )

    scanner = Scanner()
    findings, warnings = scan_content(
        jsonl_input, scanner, file_format=FileFormat.JSONL, file_path="corpus.jsonl"
    )
    assert len(warnings) == 1
    assert "malformed JSONL" in warnings[0]
    assert {f.entity_type for f in findings} == {
        EntityType.MRN,
        EntityType.DOB,
        EntityType.EMAIL,
        EntityType.SSN,
    }

    redactor = Redactor(scanner, mode=RedactionMode.TYPED_TAG)
    res = redact_content(
        jsonl_input, redactor, file_format=FileFormat.JSONL, file_path="corpus.jsonl"
    )
    lines = res.redacted_text.splitlines()
    parsed = json.loads(lines[0])
    assert parsed["id"] == 1
    assert parsed["patient"]["mrn"] == "[MRN_1]"
    assert parsed["patient"]["dob"] == "[DOB_1]"
    assert parsed["messages"][0]["content"] == "Email me at [EMAIL_1]"
    assert "[SSN_1]" in lines[1]
