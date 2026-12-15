"""Command-line interface for pii-redact-gate."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .allowlist import Allowlist
from .detectors import PROFILES, RULE_SPECS, Scanner, resolve_entities
from .formats import detect_format, discover_files, redact_content, scan_content, scan_paths
from .models import RedactionMode, ScanReport, Severity
from .redactor import Redactor, load_vault, restore_text
from .reporters import format_report


def _build_allowlist(args: argparse.Namespace) -> Allowlist:
    allowlist = Allowlist()
    if getattr(args, "allowlist", None):
        allowlist = allowlist.merge(Allowlist.from_file(args.allowlist))
    for value in getattr(args, "allow_value", None) or ():
        allowlist.add_value(value)
    for pattern in getattr(args, "allow_regex", None) or ():
        allowlist.add_regex(pattern)
    for cidr in getattr(args, "allow_cidr", None) or ():
        allowlist.add_cidr(cidr)
    for field_spec in getattr(args, "allow_field", None) or ():
        allowlist.add_field(field_spec)
    return allowlist


def _split_csv_arg(items: list[str] | None) -> list[str] | None:
    if not items:
        return None
    out: list[str] = []
    for item in items:
        for part in item.split(","):
            cleaned = part.strip()
            if cleaned:
                out.append(cleaned)
    return out or None


def _add_filter_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILES),
        default="all",
        help="Detection rule profile (default: all).",
    )
    parser.add_argument(
        "--only",
        action="append",
        help="Restrict detection to comma-separated entity types (e.g. EMAIL,SSN,CREDIT_CARD).",
    )
    parser.add_argument(
        "--skip",
        action="append",
        help="Exclude comma-separated entity types from detection.",
    )
    parser.add_argument(
        "--allowlist",
        metavar="FILE",
        help="Path to JSON allowlist configuration file.",
    )
    parser.add_argument(
        "--allow-value",
        action="append",
        default=[],
        help="Exempt an exact string value from detection (repeatable).",
    )
    parser.add_argument(
        "--allow-regex",
        action="append",
        default=[],
        help="Exempt values matching regex; optionally prefix with ENTITY:regex (repeatable).",
    )
    parser.add_argument(
        "--allow-cidr",
        action="append",
        default=[],
        help="Exempt IPv4/IPv6 addresses within CIDR range (repeatable).",
    )
    parser.add_argument(
        "--allow-field",
        action="append",
        default=[],
        help="Exempt a CSV column name, JSON path, or re:pattern field (repeatable).",
    )
    parser.add_argument(
        "--input-format",
        choices=["txt", "md", "csv", "tsv", "jsonl", "json"],
        default=None,
        help="Override auto-detected input format (useful with stdin '-').",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob pattern to exclude when scanning directories (repeatable).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pii-redact-gate",
        description=(
            "Deterministic PII & Safe-Harbor HIPAA scanner and reversible/"
            "format-preserving redactor for JSONL, CSV, and Markdown corpora."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # scan subcommand
    scan_p = subparsers.add_parser(
        "scan",
        help="Scan files, directories, or stdin ('-') for PII, HIPAA identifiers, and secrets.",
    )
    scan_p.add_argument(
        "paths",
        nargs="+",
        help="Files, directories, or '-' for stdin.",
    )
    scan_p.add_argument(
        "-f",
        "--format",
        dest="report_format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output report format (default: text).",
    )
    scan_p.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Write scan report to a file instead of stdout.",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default=Severity.LOW.value,
        help="Minimum severity that triggers non-zero CI exit code 1 (default: low).",
    )
    scan_p.add_argument(
        "--max-findings",
        type=int,
        default=0,
        help="Maximum allowed qualifying findings before failing the CI gate (default: 0).",
    )
    scan_p.add_argument(
        "--no-fail",
        action="store_true",
        help="Always exit 0 even when findings are detected.",
    )
    scan_p.add_argument(
        "--include-values",
        action="store_true",
        help="Include raw unmasked matched values in the report (disabled by default).",
    )
    _add_filter_args(scan_p)

    # redact subcommand
    redact_p = subparsers.add_parser(
        "redact",
        help="Redact PII and secrets from a file, directory, or stdin ('-').",
    )
    redact_p.add_argument(
        "target",
        help="Input file, directory, or '-' for stdin.",
    )
    redact_p.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        help="Output file (for file/stdin input) or output directory (for directory input).",
    )
    redact_p.add_argument(
        "--in-place",
        action="store_true",
        help="Overwrite input file(s) in place.",
    )
    redact_p.add_argument(
        "-m",
        "--mode",
        choices=[m.value for m in RedactionMode],
        default=RedactionMode.TYPED_TAG.value,
        help="Redaction strategy: mask, hash (HMAC-SHA256), or typed-tag (default: typed-tag).",
    )
    redact_p.add_argument(
        "--key",
        default=None,
        help=(
            "HMAC secret key for --mode hash (defaults to PII_REDACT_GATE_KEY env var, "
            "or an ephemeral per-run random key if unset)."
        ),
    )
    redact_p.add_argument(
        "--hash-length",
        type=int,
        default=12,
        help="Hex digest length for --mode hash (6-64, default: 12).",
    )
    redact_p.add_argument(
        "--keep-last",
        type=int,
        default=0,
        help="Number of trailing alphanumeric chars to keep in --mode mask (default: 0).",
    )
    redact_p.add_argument(
        "--vault-out",
        metavar="FILE",
        help="Export reversible token-to-value JSON vault (requires --mode typed-tag).",
    )
    redact_p.add_argument(
        "--summary-stderr",
        action="store_true",
        help="Print a concise redaction summary to stderr.",
    )
    _add_filter_args(redact_p)

    # restore subcommand
    restore_p = subparsers.add_parser(
        "restore",
        help="Restore typed-tag placeholders back to original values using a vault JSON file.",
    )
    restore_p.add_argument(
        "target",
        help="Redacted file or '-' for stdin.",
    )
    restore_p.add_argument(
        "--vault",
        required=True,
        metavar="FILE",
        help="Path to the JSON vault file created by `redact --mode typed-tag --vault-out`.",
    )
    restore_p.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Output file (defaults to stdout).",
    )
    restore_p.add_argument(
        "--in-place",
        action="store_true",
        help="Overwrite the input file in place.",
    )

    # rules subcommand
    rules_p = subparsers.add_parser(
        "rules",
        help="List built-in PII, HIPAA Safe Harbor, and secret detection rules.",
    )
    rules_p.add_argument(
        "--profile",
        choices=sorted(PROFILES),
        default="all",
        help="Filter rules by profile (default: all).",
    )
    rules_p.add_argument(
        "-f",
        "--format",
        dest="report_format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text).",
    )

    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    allowlist = _build_allowlist(args)
    scanner = Scanner(
        profile=args.profile,
        only=_split_csv_arg(args.only),
        skip=_split_csv_arg(args.skip),
        allowlist=allowlist,
    )

    if args.paths == ["-"]:
        content = sys.stdin.read()
        fmt = detect_format("<stdin>", explicit_format=args.input_format)
        findings, warnings = scan_content(content, scanner, file_format=fmt, file_path="<stdin>")
        report = ScanReport(findings=findings, warnings=warnings, files_scanned=1)
    else:
        if "-" in args.paths:
            raise ValueError("Cannot mix '-' (stdin) with filesystem paths.")
        report = scan_paths(
            args.paths,
            scanner,
            explicit_format=args.input_format,
            excludes=args.exclude,
        )

    rendered = format_report(
        report,
        output_format=args.report_format,
        include_values=args.include_values,
    )
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if args.no_fail:
        return 0
    fail_severity = Severity(args.fail_on)
    if report.exceeds_gate(fail_on=fail_severity, max_findings=args.max_findings):
        return 1
    return 0


def _cmd_redact(args: argparse.Namespace) -> int:
    if args.in_place and args.output:
        raise ValueError("Cannot specify both --in-place and --output.")
    mode = RedactionMode(args.mode)
    if args.vault_out and mode != RedactionMode.TYPED_TAG:
        raise ValueError("--vault-out is only supported with --mode typed-tag.")

    allowlist = _build_allowlist(args)
    scanner = Scanner(
        profile=args.profile,
        only=_split_csv_arg(args.only),
        skip=_split_csv_arg(args.skip),
        allowlist=allowlist,
    )
    hmac_key = args.key if args.key is not None else os.environ.get("PII_REDACT_GATE_KEY")
    redactor = Redactor(
        scanner,
        mode=mode,
        hmac_key=hmac_key,
        hash_length=args.hash_length,
        keep_last=args.keep_last,
    )
    if mode == RedactionMode.HASH and redactor.ephemeral_key_used:
        sys.stderr.write(
            "Note: no --key or PII_REDACT_GATE_KEY provided; using ephemeral per-run HMAC key.\n"
        )

    total_findings = 0
    files_processed = 0

    if args.target == "-":
        if args.in_place:
            raise ValueError("Cannot use --in-place with stdin '-'.")
        content = sys.stdin.read()
        fmt = detect_format("<stdin>", explicit_format=args.input_format)
        result = redact_content(content, redactor, file_format=fmt, file_path="<stdin>")
        total_findings += len(result.findings)
        files_processed = 1
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(result.redacted_text, encoding="utf-8")
        else:
            sys.stdout.write(result.redacted_text)
        for warning in result.warnings:
            sys.stderr.write(f"Warning: {warning}\n")
    else:
        target_path = Path(args.target)
        if not target_path.exists():
            raise FileNotFoundError(f"Path not found: {target_path}")
        if target_path.is_file():
            content = target_path.read_text(encoding="utf-8")
            fmt = detect_format(target_path, explicit_format=args.input_format)
            result = redact_content(content, redactor, file_format=fmt, file_path=str(target_path))
            total_findings += len(result.findings)
            files_processed = 1
            if args.in_place:
                target_path.write_text(result.redacted_text, encoding="utf-8")
            elif args.output:
                out_path = Path(args.output)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(result.redacted_text, encoding="utf-8")
            else:
                sys.stdout.write(result.redacted_text)
            for warning in result.warnings:
                sys.stderr.write(f"Warning: {warning}\n")
        else:
            if not args.in_place and not args.output:
                raise ValueError(
                    "Directory redaction requires either --output <DIR> or --in-place."
                )
            files = discover_files([target_path], excludes=args.exclude)
            out_root = Path(args.output) if args.output else None
            for file_path in files:
                try:
                    content = file_path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    sys.stderr.write(f"Warning: skipped non-UTF-8 file {file_path}\n")
                    continue
                fmt = detect_format(file_path, explicit_format=args.input_format)
                result = redact_content(
                    content, redactor, file_format=fmt, file_path=str(file_path)
                )
                total_findings += len(result.findings)
                files_processed += 1
                if args.in_place:
                    dest = file_path
                else:
                    assert out_root is not None
                    dest = out_root / file_path.relative_to(target_path)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(result.redacted_text, encoding="utf-8")
                for warning in result.warnings:
                    sys.stderr.write(f"Warning: {warning}\n")

    if args.vault_out:
        redactor.save_vault(args.vault_out)

    if args.summary_stderr or (args.output and args.target != "-") or args.in_place:
        sys.stderr.write(
            f"Redacted {total_findings} finding(s) across {files_processed} file(s) "
            f"(mode={mode.value}).\n"
        )
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    if args.in_place and args.output:
        raise ValueError("Cannot specify both --in-place and --output.")
    vault = load_vault(args.vault)

    if args.target == "-":
        if args.in_place:
            raise ValueError("Cannot use --in-place with stdin '-'.")
        content = sys.stdin.read()
        restored, count = restore_text(content, vault)
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(restored, encoding="utf-8")
        else:
            sys.stdout.write(restored)
    else:
        target_path = Path(args.target)
        if not target_path.is_file():
            raise FileNotFoundError(f"File not found: {target_path}")
        content = target_path.read_text(encoding="utf-8")
        restored, count = restore_text(content, vault)
        if args.in_place:
            target_path.write_text(restored, encoding="utf-8")
        elif args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(restored, encoding="utf-8")
        else:
            sys.stdout.write(restored)

    if args.output or args.in_place:
        sys.stderr.write(f"Restored {count} placeholder(s).\n")
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    active = resolve_entities(profile=args.profile)
    specs = [RULE_SPECS[et] for et in sorted(active, key=lambda e: RULE_SPECS[e].rule_id)]
    if args.report_format == "json":
        payload = [
            {
                "rule_id": s.rule_id,
                "entity_type": s.entity_type.value,
                "severity": s.severity.value,
                "hipaa_category": s.hipaa_category,
                "description": s.description,
                "validation": s.validation,
            }
            for s in specs
        ]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        header = f"{'ID':7s} {'ENTITY':12s} {'SEVERITY':9s} {'HIPAA / CATEGORY'}"
        sys.stdout.write(header + "\n")
        sys.stdout.write("-" * 78 + "\n")
        for s in specs:
            sys.stdout.write(
                f"{s.rule_id:7s} {s.entity_type.value:12s} "
                f"{s.severity.value.upper():9s} {s.hipaa_category}\n"
            )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "redact":
            return _cmd_redact(args)
        if args.command == "restore":
            return _cmd_restore(args)
        if args.command == "rules":
            return _cmd_rules(args)
        parser.error(f"Unknown command: {args.command}")
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
