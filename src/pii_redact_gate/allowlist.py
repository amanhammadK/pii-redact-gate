"""Allowlist configuration and matching engine."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import EntityType


@dataclass(frozen=True)
class RegexAllowRule:
    """Compiled regular expression allowlist rule, optionally scoped to an entity type."""

    pattern: re.Pattern[str]
    entity_type: EntityType | None = None
    raw: str = ""


@dataclass
class Allowlist:
    """Collection of exact values, regexes, CIDR blocks, and field paths to exempt."""

    values: set[str] = field(default_factory=set)
    scoped_values: dict[EntityType, set[str]] = field(default_factory=dict)
    regex_rules: list[RegexAllowRule] = field(default_factory=list)
    cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)
    field_paths: set[str] = field(default_factory=set)
    field_regexes: list[re.Pattern[str]] = field(default_factory=list)

    def add_value(self, value: str, entity_type: EntityType | None = None) -> None:
        normalized = value.strip()
        if not normalized:
            return
        if entity_type is None:
            self.values.add(normalized)
        else:
            self.scoped_values.setdefault(entity_type, set()).add(normalized)

    def add_regex(self, pattern_str: str, entity_type: EntityType | None = None) -> None:
        if entity_type is None and ":" in pattern_str:
            prefix, rest = pattern_str.split(":", 1)
            if prefix.upper() in {e.value for e in EntityType}:
                entity_type = EntityType(prefix.upper())
                pattern_str = rest
        compiled = re.compile(pattern_str)
        self.regex_rules.append(
            RegexAllowRule(pattern=compiled, entity_type=entity_type, raw=pattern_str)
        )

    def add_cidr(self, cidr: str) -> None:
        self.cidrs.append(ipaddress.ip_network(cidr.strip(), strict=False))

    def add_field(self, field_spec: str) -> None:
        cleaned = field_spec.strip()
        if not cleaned:
            return
        if cleaned.startswith("re:"):
            self.field_regexes.append(re.compile(cleaned[3:]))
        else:
            self.field_paths.add(cleaned)

    def is_field_allowed(self, field_path: str | None) -> bool:
        """Return True if a structured CSV column or JSON path is exempt from scanning."""
        if not field_path:
            return False
        if field_path in self.field_paths:
            return True
        # Match bare column or leaf key names (e.g. "schema_version" vs "$.meta.schema_version")
        leaf = field_path.rsplit(".", 1)[-1].split("[", 1)[0]
        if leaf in self.field_paths:
            return True
        return any(rx.search(field_path) for rx in self.field_regexes)

    def is_match_allowed(
        self,
        entity_type: EntityType,
        value: str,
        field_path: str | None = None,
    ) -> bool:
        """Return True if a detected candidate should be suppressed by the allowlist."""
        if self.is_field_allowed(field_path):
            return True
        if value in self.values:
            return True
        if entity_type in self.scoped_values and value in self.scoped_values[entity_type]:
            return True
        for rule in self.regex_rules:
            if (
                rule.entity_type is None or rule.entity_type == entity_type
            ) and rule.pattern.search(value):
                return True
        if entity_type in (EntityType.IPV4, EntityType.IPV6) and self.cidrs:
            try:
                addr = ipaddress.ip_address(value)
            except ValueError:
                return False
            for net in self.cidrs:
                if addr.version == net.version and addr in net:
                    return True
        return False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Allowlist:
        """Build an Allowlist from a parsed JSON configuration dictionary."""
        allowlist = cls()
        for val in data.get("values", []):
            if isinstance(val, str):
                allowlist.add_value(val)
        for entity_key, vals in data.get("entity_values", {}).items():
            et = EntityType(entity_key.upper())
            for val in vals:
                allowlist.add_value(str(val), entity_type=et)
        for raw_rx in data.get("regex", []):
            if isinstance(raw_rx, str):
                allowlist.add_regex(raw_rx)
            elif isinstance(raw_rx, dict):
                et_name = raw_rx.get("entity_type")
                et = EntityType(et_name.upper()) if et_name else None
                allowlist.add_regex(str(raw_rx["pattern"]), entity_type=et)
        for cidr in data.get("cidrs", []):
            allowlist.add_cidr(str(cidr))
        for field_spec in data.get("fields", []):
            allowlist.add_field(str(field_spec))
        return allowlist

    @classmethod
    def from_file(cls, path: str | Path) -> Allowlist:
        """Load an Allowlist from a JSON file."""
        content = Path(path).read_text(encoding="utf-8")
        data = json.loads(content)
        if not isinstance(data, dict):
            raise ValueError(f"Allowlist file must contain a JSON object: {path}")
        return cls.from_dict(data)

    def merge(self, other: Allowlist) -> Allowlist:
        """Return a new Allowlist combining rules from self and other."""
        merged = Allowlist(
            values=set(self.values) | set(other.values),
            scoped_values={k: set(v) for k, v in self.scoped_values.items()},
            regex_rules=list(self.regex_rules) + list(other.regex_rules),
            cidrs=list(self.cidrs) + list(other.cidrs),
            field_paths=set(self.field_paths) | set(other.field_paths),
            field_regexes=list(self.field_regexes) + list(other.field_regexes),
        )
        for et, vals in other.scoped_values.items():
            merged.scoped_values.setdefault(et, set()).update(vals)
        return merged
