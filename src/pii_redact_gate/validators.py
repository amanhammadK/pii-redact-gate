"""Deterministic algorithmic validators to eliminate false-positive PII matches."""

from __future__ import annotations

import ipaddress
import math
import re
from datetime import date

# ISO 13616 official IBAN lengths by two-letter country code.
IBAN_COUNTRY_LENGTHS: dict[str, int] = {
    "AD": 24,
    "AE": 23,
    "AL": 28,
    "AT": 20,
    "AZ": 28,
    "BA": 20,
    "BE": 16,
    "BG": 22,
    "BH": 22,
    "BR": 29,
    "BY": 28,
    "CH": 21,
    "CR": 22,
    "CY": 28,
    "CZ": 24,
    "DE": 22,
    "DK": 18,
    "DO": 28,
    "EE": 20,
    "EG": 29,
    "ES": 24,
    "FI": 18,
    "FO": 18,
    "FR": 27,
    "GB": 22,
    "GE": 22,
    "GI": 23,
    "GL": 18,
    "GR": 27,
    "GT": 28,
    "HR": 21,
    "HU": 28,
    "IE": 22,
    "IL": 23,
    "IQ": 23,
    "IS": 26,
    "IT": 27,
    "JO": 30,
    "KW": 30,
    "KZ": 20,
    "LB": 28,
    "LC": 32,
    "LI": 21,
    "LT": 20,
    "LU": 20,
    "LV": 21,
    "LY": 25,
    "MC": 27,
    "MD": 24,
    "ME": 22,
    "MK": 19,
    "MR": 27,
    "MT": 31,
    "MU": 30,
    "NL": 18,
    "NO": 15,
    "PK": 24,
    "PL": 28,
    "PS": 29,
    "PT": 25,
    "QA": 29,
    "RO": 24,
    "RS": 22,
    "SA": 24,
    "SC": 31,
    "SE": 24,
    "SI": 19,
    "SK": 24,
    "SM": 27,
    "ST": 25,
    "SV": 28,
    "TL": 23,
    "TN": 24,
    "TR": 26,
    "UA": 29,
    "VA": 22,
    "VG": 24,
    "XK": 20,
}

_MONTH_NAMES: dict[str, int] = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}


def is_valid_luhn(digits: str) -> bool:
    """Return True if the digit string satisfies the Luhn (mod 10) checksum."""
    if not digits or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _has_known_card_iin(digits: str) -> bool:
    """Validate Issuer Identification Number (IIN/BIN) prefix and length rules."""
    length = len(digits)
    if digits.startswith("4") and length in (13, 16, 19):
        return True  # Visa
    if length == 16:
        prefix2 = int(digits[:2])
        prefix4 = int(digits[:4])
        if 51 <= prefix2 <= 55 or 2221 <= prefix4 <= 2720:
            return True  # Mastercard
        if digits.startswith("6011") or digits.startswith("65") or 644 <= int(digits[:3]) <= 649:
            return True  # Discover
        if 3528 <= prefix4 <= 3589:
            return True  # JCB
    if length == 15 and digits[:2] in ("34", "37"):
        return True  # American Express
    if length == 14 and (300 <= int(digits[:3]) <= 305 or digits[:2] in ("36", "38")):
        return True  # Diners Club
    return bool(16 <= length <= 19 and digits.startswith("62"))  # UnionPay


def is_valid_credit_card(candidate: str) -> bool:
    """Validate credit card formatting, IIN prefix, and Luhn checksum."""
    separators = {ch for ch in candidate if ch in (" ", "-")}
    if len(separators) > 1:
        return False
    digits = re.sub(r"[\s-]", "", candidate)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    if not _has_known_card_iin(digits):
        return False
    return is_valid_luhn(digits)


def is_valid_ssn(candidate: str) -> bool:
    """Validate US SSN against SSA area, group, and serial rules."""
    digits = re.sub(r"[\s-]", "", candidate)
    if len(digits) != 9 or not digits.isdigit():
        return False
    area = int(digits[:3])
    group = int(digits[3:5])
    serial = int(digits[5:])
    if area == 0 or area == 666 or area >= 900:
        return False
    if group == 0 or serial == 0:
        return False
    return len(set(digits)) > 1


def is_valid_iban(candidate: str) -> bool:
    """Validate IBAN using ISO 13616 country length and mod-97 checksum."""
    compact = re.sub(r"[\s-]", "", candidate).upper()
    if len(compact) < 15 or len(compact) > 34:
        return False
    country = compact[:2]
    expected_len = IBAN_COUNTRY_LENGTHS.get(country)
    if expected_len is None or len(compact) != expected_len:
        return False
    if not compact[2:4].isdigit() or not compact[4:].isalnum():
        return False
    rearranged = compact[4:] + compact[:4]
    remainder = 0
    for ch in rearranged:
        if ch.isdigit():
            remainder = (remainder * 10 + (ord(ch) - 48)) % 97
        else:
            val = ord(ch) - 55  # A=10 .. Z=35
            remainder = (remainder * 100 + val) % 97
    return remainder == 1


def is_valid_email(candidate: str) -> bool:
    """Validate email syntax beyond basic regex matching."""
    if "@" not in candidate or candidate.count("@") != 1:
        return False
    local, domain = candidate.split("@", 1)
    if not local or not domain or len(local) > 64 or len(domain) > 253:
        return False
    if local.startswith(".") or local.endswith(".") or ".." in local or ".." in domain:
        return False
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if not tld.isalpha() or not (2 <= len(tld) <= 24):
        return False
    return all(label and not label.startswith("-") and not label.endswith("-") for label in labels)


def is_valid_ipv4(candidate: str) -> bool:
    """Validate IPv4 address via stdlib ipaddress."""
    parts = candidate.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part.startswith("0")):
            return False
    try:
        ipaddress.IPv4Address(candidate)
    except ValueError:
        return False
    return True


def is_valid_ipv6(candidate: str) -> bool:
    """Validate IPv6 address while rejecting bare colons and timestamps."""
    if len(candidate) < 3 or candidate.count(":") < 2:
        return False
    if candidate in ("::", ":::"):
        return False
    if not any(ch in "0123456789abcdefABCDEF" for ch in candidate):
        return False
    try:
        ipaddress.IPv6Address(candidate)
    except ValueError:
        return False
    return True


def is_valid_phone(candidate: str) -> bool:
    """Validate phone number digit counts and basic NANP/E.164 sanity."""
    digits = re.sub(r"\D", "", candidate)
    if not (10 <= len(digits) <= 15):
        return False
    if len(set(digits)) == 1:
        return False
    # Reject ISO-like dates such as 2024-01-15 misread as digits
    if re.fullmatch(r"\d{4}[-/.]\d{2}[-/.]\d{2}", candidate.strip()):
        return False
    # NANP area code and exchange cannot start with 0 or 1
    if (
        len(digits) == 10
        and not candidate.strip().startswith("+")
        and (digits[0] in ("0", "1") or digits[3] in ("0", "1"))
    ):
        return False
    return not (
        len(digits) == 11
        and digits.startswith("1")
        and (digits[1] in ("0", "1") or digits[4] in ("0", "1"))
    )


def is_valid_mrn(candidate: str) -> bool:
    """Validate medical record identifier tokens to avoid ordinary words."""
    compact = candidate.strip()
    if len(compact) < 5 or len(compact) > 20:
        return False
    digit_count = sum(ch.isdigit() for ch in compact)
    return digit_count >= 3


def is_valid_calendar_date(candidate: str) -> bool:
    """Validate ISO, US/EU numeric, and named-month dates."""
    text = candidate.strip()
    # YYYY-MM-DD or YYYY/MM/DD
    iso_match = re.fullmatch(r"(\d{4})[-/](\d{1,2})[-/](\d{1,2})", text)
    if iso_match:
        year, month, day = map(int, iso_match.groups())
        return _check_date(year, month, day)

    # MM/DD/YYYY or DD/MM/YYYY or MM-DD-YYYY
    slash_match = re.fullmatch(r"(\d{1,2})[-/](\d{1,2})[-/](\d{4})", text)
    if slash_match:
        first, second, year = map(int, slash_match.groups())
        return _check_date(year, first, second) or _check_date(year, second, first)

    # Month DD, YYYY
    named_us = re.fullmatch(r"([A-Za-z]{3,9})\.?\s+(\d{1,2}),?\s+(\d{4})", text)
    if named_us:
        month_name, day_s, year_s = named_us.groups()
        month = _MONTH_NAMES.get(month_name.lower())
        if month is None:
            return False
        return _check_date(int(year_s), month, int(day_s))

    # DD Month YYYY
    named_eu = re.fullmatch(r"(\d{1,2})\s+([A-Za-z]{3,9})\.?,?\s+(\d{4})", text)
    if named_eu:
        day_s, month_name, year_s = named_eu.groups()
        month = _MONTH_NAMES.get(month_name.lower())
        if month is None:
            return False
        return _check_date(int(year_s), month, int(day_s))

    return False


def _check_date(year: int, month: int, day: int) -> bool:
    if not (1900 <= year <= 2099):
        return False
    try:
        date(year, month, day)
    except ValueError:
        return False
    return True


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_plausible_generic_secret(candidate: str) -> bool:
    """Check entropy and character diversity for generic assigned API secrets."""
    cleaned = candidate.strip()
    if len(cleaned) < 16:
        return False
    lower = cleaned.lower()
    placeholder_tokens = (
        "example",
        "placeholder",
        "changeme",
        "your_",
        "replace_",
        "dummy",
        "sample",
        "test_key",
        "redacted",
    )
    if any(token in lower for token in placeholder_tokens):
        return False
    if len(set(cleaned)) < 6:
        return False
    classes = sum(
        [
            any(ch.islower() for ch in cleaned),
            any(ch.isupper() for ch in cleaned),
            any(ch.isdigit() for ch in cleaned),
            any(not ch.isalnum() for ch in cleaned),
        ]
    )
    if classes < 2:
        return False
    return shannon_entropy(cleaned) >= 3.2
