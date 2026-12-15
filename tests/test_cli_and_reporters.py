"""Tests for reporters (text, JSON, SARIF) and CLI subcommands & exit codes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pii_redact_gate.cli import main


def test_cli_scan_exit_codes_and_json_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dirty = tmp_path / "notes.md"
    dirty.write_text("# Intake\nPatient SSN: 123-45-6789\n", encoding="utf-8")

    # Default fail-on low -> exit 1
    code = main(["scan", str(dirty), "--format", "json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["total_findings"] == 1
    assert payload["findings"][0]["entity_type"] == "SSN"
    assert "value" not in payload["findings"][0]
    assert payload["findings"][0]["preview"] != "123-45-6789"

    # --no-fail exits 0
    code_no_fail = main(["scan", str(dirty), "--no-fail", "--include-values", "--format", "json"])
    assert code_no_fail == 0
    payload2 = json.loads(capsys.readouterr().out)
    assert payload2["findings"][0]["value"] == "123-45-6789"


def test_cli_scan_clean_file_and_severity_threshold(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ip_only = tmp_path / "access.txt"
    ip_only.write_text("Origin host: 203.0.113.10\n", encoding="utf-8")

    # IPV4 is LOW severity -> passes when --fail-on high
    code = main(["scan", str(ip_only), "--fail-on", "high"])
    assert code == 0
    out = capsys.readouterr().out
    assert "IPV4" in out

    # Fails when --fail-on low
    code_low = main(["scan", str(ip_only), "--fail-on", "low"])
    assert code_low == 1
    capsys.readouterr()


def test_cli_scan_sarif_schema_structure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sample = tmp_path / "record.jsonl"
    sample.write_text(
        json.dumps({"note": "Wire to DE89 3704 0044 0532 0130 00"}) + "\n",
        encoding="utf-8",
    )
    sarif_out = tmp_path / "results.sarif"
    code = main(["scan", str(sample), "--format", "sarif", "--output", str(sarif_out)])
    assert code == 1
    capsys.readouterr()

    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "pii-redact-gate"
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "PRG004"
    assert run["results"][0]["properties"]["entity_type"] == "IBAN"


def test_cli_redact_and_restore_roundtrip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src_file = tmp_path / "clinic.md"
    original = "Patient MRN-441022 emailed care@metrohealth.org about DOB: 1991-08-03.\n"
    src_file.write_text(original, encoding="utf-8")

    redacted_file = tmp_path / "clinic.redacted.md"
    vault_file = tmp_path / "vault.json"
    restored_file = tmp_path / "clinic.restored.md"

    code = main(
        [
            "redact",
            str(src_file),
            "--mode",
            "typed-tag",
            "--output",
            str(redacted_file),
            "--vault-out",
            str(vault_file),
        ]
    )
    assert code == 0
    capsys.readouterr()

    redacted_text = redacted_file.read_text(encoding="utf-8")
    assert "care@metrohealth.org" not in redacted_text
    assert "[EMAIL_1]" in redacted_text
    assert vault_file.exists()

    # Re-scanning the redacted file should pass cleanly
    rescan_code = main(["scan", str(redacted_file)])
    assert rescan_code == 0
    capsys.readouterr()

    # Restoring via vault recovers original verbatim
    restore_code = main(
        ["restore", str(redacted_file), "--vault", str(vault_file), "--output", str(restored_file)]
    )
    assert restore_code == 0
    capsys.readouterr()
    assert restored_file.read_text(encoding="utf-8") == original


def test_cli_redact_directory_and_allowlist_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    in_dir = tmp_path / "corpus"
    out_dir = tmp_path / "clean"
    in_dir.mkdir()
    (in_dir / "a.txt").write_text("Exempt: ops@example.com Real: lead@real.org\n", encoding="utf-8")
    (in_dir / "b.csv").write_text("email,note\nlead@real.org,ok\n", encoding="utf-8")

    allow_file = tmp_path / "allow.json"
    allow_file.write_text(json.dumps({"values": ["ops@example.com"]}), encoding="utf-8")

    code = main(
        [
            "redact",
            str(in_dir),
            "--output",
            str(out_dir),
            "--mode",
            "hash",
            "--key",
            "corpus-key-123",
            "--allowlist",
            str(allow_file),
        ]
    )
    assert code == 0
    capsys.readouterr()

    a_out = (out_dir / "a.txt").read_text(encoding="utf-8")
    b_out = (out_dir / "b.csv").read_text(encoding="utf-8")
    assert "ops@example.com" in a_out
    assert "lead@real.org" not in a_out
    assert "lead@real.org" not in b_out
    # Consistent corpus-wide HMAC token across files
    token_a = a_out.strip().split()[-1]
    token_b = b_out.splitlines()[1].split(",")[0]
    assert token_a == token_b


def test_cli_rules_and_error_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["rules", "--profile", "hipaa-safe-harbor", "--format", "json"])
    assert code == 0
    rules = json.loads(capsys.readouterr().out)
    assert len(rules) == 9
    assert all(r["entity_type"] != "API_SECRET" for r in rules)

    # Missing file returns exit code 2
    err_code = main(["scan", "nonexistent_file_xyz_123.txt"])
    assert err_code == 2
    assert "Error:" in capsys.readouterr().err

    # Invalid --vault-out with --mode mask returns exit code 2
    err_vault = main(["redact", "-", "--mode", "mask", "--vault-out", "v.json"])
    assert err_vault == 2
    assert "typed-tag" in capsys.readouterr().err
