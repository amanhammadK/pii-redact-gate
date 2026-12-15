# pii-redact-gate

Deterministic PII & Safe-Harbor HIPAA scanner and reversible/format-preserving redactor for JSONL, CSV, and Markdown corpora.

Zero third-party runtime dependencies (Python 3.10+ standard library only). Designed as a fast, auditable privacy gate for LLM training datasets, clinical/support exports, application logs, and CI pipelines.

## Architecture

```text
  TXT / Markdown / CSV / TSV / JSONL / JSON (or stdin)
                         |
                         v
            +-------------------------+
            |  Format-Aware Reader    |  (preserves CSV columns, JSON paths, line/col)
            +-------------------------+
                         |
                         v
            +-------------------------+
            |  Deterministic Scanner  |  (regex + Luhn / ISO 13616 / SSA / ipaddress / entropy)
            |  + Allowlist & Overlap  |  (exact values, regexes, CIDRs, field exemptions)
            +-------------------------+
                   /           \
                  v             v
       +------------------+   +---------------------------+
       |   Scan & Gate    |   |        Redactor           |
       |  text / JSON /   |   |  mask | hash | typed-tag  |
       |   SARIF 2.1.0    |   |  (+ vault.json -> restore)|
       |  CI exit 0 / 1   |   +---------------------------+
       +------------------+
```

## Capabilities

- **Validated detectors (low false positives):**
  - `EMAIL`: RFC boundary and alphabetic TLD validation.
  - `PHONE`: NANP and international formatted numbers with date and invalid exchange rejection.
  - `SSN`: US Social Security Numbers validated against SSA area (`000`, `666`, `900-999`), group, and serial rules.
  - `CREDIT_CARD`: Visa, Mastercard, Amex, Discover, Diners, JCB, and UnionPay validated with IIN/BIN prefix rules and Luhn mod-10 checksum.
  - `IBAN`: ISO 13616 per-country length checks and mod-97 checksum validation.
  - `IPV4` and `IPV6`: Validated via `ipaddress` with version-tag (`v1.2.3.4`) and timestamp (`12:34:56`) exclusion.
  - `MRN`: Medical record numbers, chart numbers, and structured `mrn`/`patient_id` fields.
  - `DOB`: Contextual HIPAA Safe Harbor individual dates (DOB, admission, discharge) and structured date columns with real calendar validation.
  - `API_SECRET`: AWS, GitHub, OpenAI/Anthropic/Stripe, Slack, Google API keys, PEM private key headers, and high-entropy generic secret assignments.
- **Format-aware processing:** Scans and rewrites TXT, Markdown, CSV/TSV (cell-by-cell with column paths), JSONL/NDJSON (recursive JSON traversal with graceful fallback on malformed lines), and JSON without breaking file structure.
- **Three redaction strategies:**
  - `mask`: Format-preserving masking retaining separators (e.g., `****-****-****-0366` with `--keep-last 4`, or `***-**-****` with default `--keep-last 0`).
  - `hash`: Deterministic HMAC-SHA256 pseudonymization (`[EMAIL:h_4e1a9b0c7d2f]`) consistent across an entire directory/corpus when keyed via `--key` or `PII_REDACT_GATE_KEY`.
  - `typed-tag`: Numbered typed placeholders (`[EMAIL_1]`, `[MRN_1]`) with optional `--vault-out vault.json` export and exact `restore` reversal.
- **CI exit gate & reporting:** Outputs plain `text`, structured `json`, or GitHub Code Scanning `sarif` (v2.1.0). Masks matched values by default so CI logs do not leak sensitive data.

## Installation

```bash
pip install git+https://github.com/amanhammadK/pii-redact-gate.git
```

For local development:

```bash
git clone https://github.com/amanhammadK/pii-redact-gate.git
cd pii-redact-gate
pip install -e ".[dev]"
```

## Quick Start

### 1. Scan a corpus as a CI gate

```bash
pii-redact-gate scan ./dataset --profile hipaa-safe-harbor --fail-on medium
```

Sample output:

```text
[CRITICAL] PRG002 SSN         dataset/intake.jsonl:1:1 ($.patient.ssn) -> 12*******89
[HIGH    ] PRG005 MRN         dataset/intake.jsonl:1:1 ($.patient.mrn) -> MR******01
[HIGH    ] PRG006 DOB         dataset/intake.jsonl:1:1 ($.patient.dob) -> 19******19
[MEDIUM  ] PRG007 EMAIL       dataset/intake.jsonl:1:1 ($.patient.email) -> a***@clinic.org

Summary: 4 finding(s) across 1/3 file(s).
By entity: DOB=1, EMAIL=1, MRN=1, SSN=1
By severity: critical=1, high=2, medium=1
```

Exit codes for `scan`:
- `0`: Clean, or findings below `--fail-on` / within `--max-findings` (or `--no-fail` set).
- `1`: Findings exceeded the configured CI gate threshold.
- `2`: Usage, I/O, or configuration error.

### 2. Generate a SARIF report for GitHub Code Scanning

```bash
pii-redact-gate scan ./docs ./exports --format sarif --output pii-report.sarif
```

### 3. Redact with reversible typed tags and restore later

```bash
# Redact JSONL dataset and save reversible mapping vault
pii-redact-gate redact raw_notes.jsonl \
  --mode typed-tag \
  --output clean_notes.jsonl \
  --vault-out vault.json

# Restore original identifiers from the vault when authorized
pii-redact-gate restore clean_notes.jsonl \
  --vault vault.json \
  --output restored_notes.jsonl
```

### 4. Deterministic HMAC-SHA256 pseudonymization across a directory

```bash
pii-redact-gate redact ./exports \
  --output ./pseudonymized \
  --mode hash \
  --key "$PII_REDACT_GATE_KEY"
```

### 5. Format-preserving masking via stdin/stdout

```bash
echo "Card 4532-0151-1283-0366 for dr.patel@clinic.org" | \
  pii-redact-gate redact - --mode mask --keep-last 4
```

Output:

```text
Card ****-****-****-0366 for ********@******.org
```

## Allowlist Configuration

Pass `--allowlist allowlist.json` or inline `--allow-value`, `--allow-regex`, `--allow-cidr`, and `--allow-field` flags:

```json
{
  "values": ["support@example.com"],
  "entity_values": {
    "SSN": ["123-45-6789"]
  },
  "regex": [
    "EMAIL:.*@example\\.(com|org)$"
  ],
  "cidrs": [
    "127.0.0.0/8",
    "192.0.2.0/24"
  ],
  "fields": [
    "$.metadata.schema_version",
    "record_hash",
    "re:^synthetic_"
  ]
}
```

## CLI Reference

| Subcommand | Description | Key Flags |
| --- | --- | --- |
| `scan <paths...>` | Scan files, directories, or `-` (stdin) and enforce CI thresholds | `--format text\|json\|sarif`, `--output`, `--profile`, `--only`, `--skip`, `--fail-on`, `--max-findings`, `--no-fail`, `--include-values`, `--allowlist`, `--allow-value`, `--allow-regex`, `--allow-cidr`, `--allow-field` |
| `redact <target>` | Redact a file, directory, or `-` (stdin) preserving file structure | `--mode mask\|hash\|typed-tag`, `--output`, `--in-place`, `--key`, `--hash-length`, `--keep-last`, `--vault-out`, `--profile`, `--only`, `--skip`, `--allowlist` |
| `restore <target>` | Restore `[ENTITY_N]` placeholders back to original values | `--vault <vault.json>`, `--output`, `--in-place` |
| `rules` | Print built-in rules, severities, validators, and HIPAA categories | `--profile all\|hipaa-safe-harbor\|pci\|secrets`, `--format text\|json` |

## Python API

```python
from pii_redact_gate import Allowlist, RedactionMode, Redactor, Scanner, restore_text

allowlist = Allowlist.from_dict({"cidrs": ["192.0.2.0/24"]})
scanner = Scanner(profile="hipaa-safe-harbor", allowlist=allowlist)
redactor = Redactor(scanner, mode=RedactionMode.TYPED_TAG)

result = redactor.redact_text("Patient MRN-849201 email: ada@clinic.org")
print(result.redacted_text)
# Patient [MRN_1] email: [EMAIL_1]

vault = {k: v["value"] for k, v in redactor.export_vault()["tokens"].items()}
restored, _ = restore_text(result.redacted_text, vault)
assert restored == "Patient MRN-849201 email: ada@clinic.org"
```

## Development & Testing

```bash
ruff format src tests
ruff check src tests
pytest -q
python -m pii_redact_gate --help
```

## License

MIT License. See [LICENSE](LICENSE).
