"""Format-aware scanning and redaction for TXT, Markdown, CSV/TSV, JSONL, and JSON."""

from __future__ import annotations

import csv
import fnmatch
import io
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .detectors import Scanner
from .models import FileFormat, Finding, RedactionResult, ScanReport
from .redactor import Redactor

SUPPORTED_EXTENSIONS: dict[str, FileFormat] = {
    ".txt": FileFormat.TEXT,
    ".log": FileFormat.TEXT,
    ".md": FileFormat.MARKDOWN,
    ".markdown": FileFormat.MARKDOWN,
    ".csv": FileFormat.CSV,
    ".tsv": FileFormat.TSV,
    ".jsonl": FileFormat.JSONL,
    ".ndjson": FileFormat.JSONL,
    ".json": FileFormat.JSON,
}

DEFAULT_EXCLUDES: tuple[str, ...] = (
    ".git",
    ".git/*",
    "__pycache__",
    "__pycache__/*",
    ".venv",
    ".venv/*",
    "node_modules",
    "node_modules/*",
)


def detect_format(path: str | Path, explicit_format: str | None = None) -> FileFormat:
    """Resolve FileFormat from explicit override or file extension."""
    if explicit_format:
        normalized = explicit_format.strip().lower()
        mapping = {
            "txt": FileFormat.TEXT,
            "text": FileFormat.TEXT,
            "md": FileFormat.MARKDOWN,
            "markdown": FileFormat.MARKDOWN,
            "csv": FileFormat.CSV,
            "tsv": FileFormat.TSV,
            "jsonl": FileFormat.JSONL,
            "ndjson": FileFormat.JSONL,
            "json": FileFormat.JSON,
        }
        if normalized not in mapping:
            raise ValueError(f"Unsupported format: {explicit_format}")
        return mapping[normalized]

    suffix = Path(path).suffix.lower()
    return SUPPORTED_EXTENSIONS.get(suffix, FileFormat.TEXT)


def discover_files(
    paths: Iterable[str | Path],
    *,
    excludes: Iterable[str] = (),
    extensions: set[str] | None = None,
) -> list[Path]:
    """Expand file and directory paths into a sorted deterministic list of files to process."""
    exclude_patterns = tuple(DEFAULT_EXCLUDES) + tuple(excludes)
    allowed_exts = (
        {ext.lower() if ext.startswith(".") else f".{ext.lower()}" for ext in extensions}
        if extensions
        else set(SUPPORTED_EXTENSIONS)
    )

    discovered: list[Path] = []
    seen: set[Path] = set()
    for raw in paths:
        target = Path(raw)
        if not target.exists():
            raise FileNotFoundError(f"Path not found: {target}")
        if target.is_file():
            resolved = target.resolve()
            if resolved not in seen:
                seen.add(resolved)
                discovered.append(target)
        elif target.is_dir():
            for child in sorted(target.rglob("*")):
                if not child.is_file():
                    continue
                rel_posix = child.relative_to(target).as_posix()
                if _is_excluded(rel_posix, child.parts, exclude_patterns):
                    continue
                if child.suffix.lower() not in allowed_exts:
                    continue
                resolved = child.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    discovered.append(child)
    return discovered


def _is_excluded(rel_posix: str, parts: tuple[str, ...], patterns: tuple[str, ...]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(rel_posix, pat) or any(fnmatch.fnmatch(part, pat) for part in parts):
            return True
    return False


def scan_content(
    content: str,
    scanner: Scanner,
    *,
    file_format: FileFormat,
    file_path: str = "<stdin>",
) -> tuple[list[Finding], list[str]]:
    """Scan text content according to its file format, returning (findings, warnings)."""
    if file_format in (FileFormat.TEXT, FileFormat.MARKDOWN):
        return scanner.scan_text(content, file_path=file_path), []
    if file_format in (FileFormat.CSV, FileFormat.TSV):
        delimiter = "\t" if file_format == FileFormat.TSV else ","
        return _scan_csv(content, scanner, file_path=file_path, delimiter=delimiter)
    if file_format == FileFormat.JSONL:
        return _scan_jsonl(content, scanner, file_path=file_path)
    if file_format == FileFormat.JSON:
        return _scan_json(content, scanner, file_path=file_path)
    return scanner.scan_text(content, file_path=file_path), []


def redact_content(
    content: str,
    redactor: Redactor,
    *,
    file_format: FileFormat,
    file_path: str = "<stdin>",
) -> RedactionResult:
    """Redact content while preserving structure for TXT, Markdown, CSV/TSV, JSONL, and JSON."""
    if file_format in (FileFormat.TEXT, FileFormat.MARKDOWN):
        return redactor.redact_text(content, file_path=file_path)
    if file_format in (FileFormat.CSV, FileFormat.TSV):
        delimiter = "\t" if file_format == FileFormat.TSV else ","
        return _redact_csv(content, redactor, file_path=file_path, delimiter=delimiter)
    if file_format == FileFormat.JSONL:
        return _redact_jsonl(content, redactor, file_path=file_path)
    if file_format == FileFormat.JSON:
        return _redact_json(content, redactor, file_path=file_path)
    return redactor.redact_text(content, file_path=file_path)


def scan_paths(
    paths: Iterable[str | Path],
    scanner: Scanner,
    *,
    explicit_format: str | None = None,
    excludes: Iterable[str] = (),
) -> ScanReport:
    """Scan files or directories and return an aggregated ScanReport."""
    files = discover_files(paths, excludes=excludes)
    report = ScanReport()
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            report.warnings.append(f"Skipped non-UTF-8 file: {path}")
            continue
        fmt = detect_format(path, explicit_format=explicit_format)
        findings, warnings = scan_content(text, scanner, file_format=fmt, file_path=str(path))
        report.findings.extend(findings)
        report.warnings.extend(warnings)
        report.files_scanned += 1
    return report


def _scan_csv(
    content: str,
    scanner: Scanner,
    *,
    file_path: str,
    delimiter: str,
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    warnings: list[str] = []
    reader = csv.reader(io.StringIO(content, newline=""), delimiter=delimiter)
    rows = list(reader)
    if not rows:
        return findings, warnings

    headers = rows[0]
    for row_idx, row in enumerate(rows[1:], start=2):
        for col_idx, cell in enumerate(row):
            if not cell:
                continue
            col_name = (
                headers[col_idx].strip()
                if col_idx < len(headers) and headers[col_idx].strip()
                else f"col_{col_idx + 1}"
            )
            cell_findings = scanner.scan_text(
                cell,
                file_path=file_path,
                field_path=col_name,
                base_line=row_idx,
            )
            findings.extend(cell_findings)
    return findings, warnings


def _redact_csv(
    content: str,
    redactor: Redactor,
    *,
    file_path: str,
    delimiter: str,
) -> RedactionResult:
    reader = csv.reader(io.StringIO(content, newline=""), delimiter=delimiter)
    rows = list(reader)
    if not rows:
        return RedactionResult(redacted_text=content, findings=[])

    headers = rows[0]
    output = io.StringIO()
    lineterminator = "\r\n" if "\r\n" in content else "\n"
    writer = csv.writer(output, delimiter=delimiter, lineterminator=lineterminator)
    writer.writerow(headers)

    all_findings: list[Finding] = []
    all_replacements: dict[str, str] = {}
    for row_idx, row in enumerate(rows[1:], start=2):
        new_row: list[str] = []
        for col_idx, cell in enumerate(row):
            col_name = (
                headers[col_idx].strip()
                if col_idx < len(headers) and headers[col_idx].strip()
                else f"col_{col_idx + 1}"
            )
            res = redactor.redact_text(
                cell,
                file_path=file_path,
                field_path=col_name,
                base_line=row_idx,
            )
            new_row.append(res.redacted_text)
            all_findings.extend(res.findings)
            all_replacements.update(res.replacements)
        writer.writerow(new_row)

    return RedactionResult(
        redacted_text=output.getvalue(),
        findings=all_findings,
        replacements=all_replacements,
    )


def _walk_json_scan(
    node: Any,
    scanner: Scanner,
    *,
    file_path: str,
    json_path: str,
    line_no: int,
    findings: list[Finding],
) -> None:
    if isinstance(node, str):
        findings.extend(
            scanner.scan_text(
                node,
                file_path=file_path,
                field_path=json_path,
                base_line=line_no,
            )
        )
    elif isinstance(node, dict):
        for key, value in node.items():
            child_path = f"{json_path}.{key}"
            _walk_json_scan(
                value,
                scanner,
                file_path=file_path,
                json_path=child_path,
                line_no=line_no,
                findings=findings,
            )
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            child_path = f"{json_path}[{idx}]"
            _walk_json_scan(
                item,
                scanner,
                file_path=file_path,
                json_path=child_path,
                line_no=line_no,
                findings=findings,
            )


def _walk_json_redact(
    node: Any,
    redactor: Redactor,
    *,
    file_path: str,
    json_path: str,
    line_no: int,
    findings: list[Finding],
    replacements: dict[str, str],
) -> Any:
    if isinstance(node, str):
        res = redactor.redact_text(
            node,
            file_path=file_path,
            field_path=json_path,
            base_line=line_no,
        )
        findings.extend(res.findings)
        replacements.update(res.replacements)
        return res.redacted_text
    if isinstance(node, dict):
        return {
            key: _walk_json_redact(
                value,
                redactor,
                file_path=file_path,
                json_path=f"{json_path}.{key}",
                line_no=line_no,
                findings=findings,
                replacements=replacements,
            )
            for key, value in node.items()
        }
    if isinstance(node, list):
        return [
            _walk_json_redact(
                item,
                redactor,
                file_path=file_path,
                json_path=f"{json_path}[{idx}]",
                line_no=line_no,
                findings=findings,
                replacements=replacements,
            )
            for idx, item in enumerate(node)
        ]
    return node


def _scan_jsonl(
    content: str,
    scanner: Scanner,
    *,
    file_path: str,
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    warnings: list[str] = []
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            warnings.append(
                f"{file_path}:{line_no}: malformed JSONL ({exc.msg}); scanned as raw text"
            )
            findings.extend(scanner.scan_text(raw_line, file_path=file_path, base_line=line_no))
            continue
        _walk_json_scan(
            obj,
            scanner,
            file_path=file_path,
            json_path="$",
            line_no=line_no,
            findings=findings,
        )
    return findings, warnings


def _redact_jsonl(
    content: str,
    redactor: Redactor,
    *,
    file_path: str,
) -> RedactionResult:
    findings: list[Finding] = []
    replacements: dict[str, str] = {}
    warnings: list[str] = []
    out_lines: list[str] = []
    ends_with_newline = content.endswith("\n")

    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            out_lines.append(raw_line)
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            warnings.append(
                f"{file_path}:{line_no}: malformed JSONL ({exc.msg}); redacted as raw text"
            )
            res = redactor.redact_text(raw_line, file_path=file_path, base_line=line_no)
            findings.extend(res.findings)
            replacements.update(res.replacements)
            out_lines.append(res.redacted_text)
            continue
        redacted_obj = _walk_json_redact(
            obj,
            redactor,
            file_path=file_path,
            json_path="$",
            line_no=line_no,
            findings=findings,
            replacements=replacements,
        )
        out_lines.append(json.dumps(redacted_obj, ensure_ascii=False))

    joined = "\n".join(out_lines)
    if ends_with_newline:
        joined += "\n"
    return RedactionResult(
        redacted_text=joined,
        findings=findings,
        replacements=replacements,
        warnings=warnings,
    )


def _scan_json(
    content: str,
    scanner: Scanner,
    *,
    file_path: str,
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    warnings: list[str] = []
    try:
        obj = json.loads(content)
    except json.JSONDecodeError as exc:
        warnings.append(f"{file_path}: malformed JSON ({exc.msg}); scanned as raw text")
        return scanner.scan_text(content, file_path=file_path), warnings
    _walk_json_scan(
        obj,
        scanner,
        file_path=file_path,
        json_path="$",
        line_no=1,
        findings=findings,
    )
    return findings, warnings


def _redact_json(
    content: str,
    redactor: Redactor,
    *,
    file_path: str,
) -> RedactionResult:
    findings: list[Finding] = []
    replacements: dict[str, str] = {}
    warnings: list[str] = []
    try:
        obj = json.loads(content)
    except json.JSONDecodeError as exc:
        warnings.append(f"{file_path}: malformed JSON ({exc.msg}); redacted as raw text")
        res = redactor.redact_text(content, file_path=file_path)
        res.warnings.extend(warnings)
        return res
    redacted_obj = _walk_json_redact(
        obj,
        redactor,
        file_path=file_path,
        json_path="$",
        line_no=1,
        findings=findings,
        replacements=replacements,
    )
    rendered = json.dumps(redacted_obj, indent=2, ensure_ascii=False)
    if content.endswith("\n"):
        rendered += "\n"
    return RedactionResult(
        redacted_text=rendered,
        findings=findings,
        replacements=replacements,
        warnings=warnings,
    )
