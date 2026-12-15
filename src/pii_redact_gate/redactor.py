"""Deterministic format-preserving, HMAC-SHA256 hashed, and reversible typed-tag redactor."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from pathlib import Path
from typing import Any

from .detectors import Scanner
from .models import EntityType, Finding, RedactionMode, RedactionResult

_TAG_PATTERN = re.compile(r"\[([A-Z0-9_]+)_(\d+)\]")


def mask_value(value: str, entity_type: EntityType, *, keep_last: int = 0) -> str:
    """Apply format-preserving masking that retains punctuation/structure while hiding PII."""
    if keep_last < 0:
        raise ValueError("keep_last must be >= 0")

    if entity_type == EntityType.EMAIL and "@" in value:
        local, domain = value.split("@", 1)
        masked_local = "*" * max(3, len(local))
        if "." in domain:
            host, tld = domain.rsplit(".", 1)
            masked_host = re.sub(r"[A-Za-z0-9]", "*", host)
            return f"{masked_local}@{masked_host}.{tld}"
        return f"{masked_local}@{re.sub(r'[A-Za-z0-9]', '*', domain)}"

    if entity_type == EntityType.API_SECRET:
        if value.startswith("-----BEGIN "):
            return "[REDACTED_PRIVATE_KEY]"
        if keep_last > 0 and len(value) > keep_last + 4:
            return f"{'*' * (len(value) - keep_last)}{value[-keep_last:]}"
        return "*" * min(len(value), 24)

    # For formatted identifiers (SSN, credit card, phone, IBAN, IP, MRN, DOB),
    # mask alphanumeric characters while keeping structural separators (-, ., :, /, space, parens).
    alnum_positions = [idx for idx, ch in enumerate(value) if ch.isalnum()]
    if not alnum_positions:
        return "*" * len(value)
    preserve_count = min(keep_last, max(0, len(alnum_positions) - 1))
    keep_indices = set(alnum_positions[-preserve_count:]) if preserve_count > 0 else set()
    chars = [
        ch if (not ch.isalnum() or idx in keep_indices) else "*" for idx, ch in enumerate(value)
    ]
    return "".join(chars)


class Redactor:
    """Stateful redactor supporting mask, HMAC-SHA256 hash, and reversible typed-tag modes."""

    def __init__(
        self,
        scanner: Scanner,
        *,
        mode: RedactionMode = RedactionMode.TYPED_TAG,
        hmac_key: str | bytes | None = None,
        hash_length: int = 12,
        keep_last: int = 0,
    ) -> None:
        if hash_length < 6 or hash_length > 64:
            raise ValueError("hash_length must be between 6 and 64")
        self.scanner = scanner
        self.mode = mode
        self.hash_length = hash_length
        self.keep_last = keep_last
        self._ephemeral_key_used = False

        if mode == RedactionMode.HASH:
            if hmac_key is None or hmac_key == "":
                self._hmac_key = secrets.token_bytes(32)
                self._ephemeral_key_used = True
            elif isinstance(hmac_key, str):
                self._hmac_key = hmac_key.encode("utf-8")
            else:
                self._hmac_key = bytes(hmac_key)
        else:
            self._hmac_key = b""

        # Maps (entity_type, original_value) -> replacement token for consistent corpus-wide tagging
        self._forward_map: dict[tuple[EntityType, str], str] = {}
        # Maps replacement token -> {"entity_type": ..., "value": ...} for reversible restore
        self._reverse_vault: dict[str, dict[str, str]] = {}
        self._counters: dict[EntityType, int] = {}

    @property
    def ephemeral_key_used(self) -> bool:
        """Return True if hash mode generated a per-session random HMAC key."""
        return self._ephemeral_key_used

    def replacement_for(self, finding: Finding) -> str:
        """Compute deterministic replacement token for a finding."""
        key = (finding.entity_type, finding.value)
        if self.mode == RedactionMode.MASK:
            return mask_value(finding.value, finding.entity_type, keep_last=self.keep_last)

        if self.mode == RedactionMode.HASH:
            if key not in self._forward_map:
                msg = f"{finding.entity_type.value}:{finding.value}".encode()
                digest = hmac.new(self._hmac_key, msg, hashlib.sha256).hexdigest()[
                    : self.hash_length
                ]
                token = f"[{finding.entity_type.value}:h_{digest}]"
                self._forward_map[key] = token
            return self._forward_map[key]

        # RedactionMode.TYPED_TAG
        if key not in self._forward_map:
            next_idx = self._counters.get(finding.entity_type, 0) + 1
            self._counters[finding.entity_type] = next_idx
            token = f"[{finding.entity_type.value}_{next_idx}]"
            self._forward_map[key] = token
            self._reverse_vault[token] = {
                "entity_type": finding.entity_type.value,
                "value": finding.value,
            }
        return self._forward_map[key]

    def redact_text(
        self,
        text: str,
        *,
        file_path: str = "<stdin>",
        field_path: str | None = None,
        base_line: int = 1,
    ) -> RedactionResult:
        """Scan and redact a string while preserving non-matched spans verbatim."""
        findings = self.scanner.scan_text(
            text,
            file_path=file_path,
            field_path=field_path,
            base_line=base_line,
        )
        if not findings:
            return RedactionResult(redacted_text=text, findings=[], replacements={})

        pieces: list[str] = []
        cursor = 0
        replacements: dict[str, str] = {}
        for finding in findings:
            pieces.append(text[cursor : finding.start])
            token = self.replacement_for(finding)
            pieces.append(token)
            replacements[token] = finding.value
            cursor = finding.end
        pieces.append(text[cursor:])
        return RedactionResult(
            redacted_text="".join(pieces),
            findings=findings,
            replacements=replacements,
        )

    def export_vault(self) -> dict[str, Any]:
        """Export reversible token-to-value mapping for typed-tag mode."""
        return {
            "schema_version": "1.0",
            "mode": self.mode.value,
            "entry_count": len(self._reverse_vault),
            "tokens": dict(self._reverse_vault),
        }

    def save_vault(self, path: str | Path) -> None:
        """Persist the reversible redaction vault as JSON."""
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(self.export_vault(), indent=2) + "\n", encoding="utf-8")


def load_vault(path: str | Path) -> dict[str, str]:
    """Load token -> original value mapping from a saved vault JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or "tokens" not in raw or not isinstance(raw["tokens"], dict):
        raise ValueError(f"Invalid vault file format: {path}")
    mapping: dict[str, str] = {}
    for token, entry in raw["tokens"].items():
        if isinstance(entry, dict) and isinstance(entry.get("value"), str):
            mapping[str(token)] = entry["value"]
        elif isinstance(entry, str):
            mapping[str(token)] = entry
    return mapping


def restore_text(text: str, vault: dict[str, str]) -> tuple[str, int]:
    """Restore typed-tag tokens in text using a vault mapping. Returns (restored_text, count)."""
    if not vault or not text:
        return text, 0
    restored_count = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal restored_count
        token = match.group(0)
        if token in vault:
            restored_count += 1
            return vault[token]
        return token

    restored = _TAG_PATTERN.sub(_replace, text)
    return restored, restored_count
