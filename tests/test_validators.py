"""Tests for algorithmic validators and false-positive rejection."""

from __future__ import annotations

import pytest

from pii_redact_gate.validators import (
    is_plausible_generic_secret,
    is_valid_calendar_date,
    is_valid_credit_card,
    is_valid_email,
    is_valid_iban,
    is_valid_ipv4,
    is_valid_ipv6,
    is_valid_luhn,
    is_valid_phone,
    is_valid_ssn,
)


@pytest.mark.parametrize(
    "card",
    [
        "4532-0151-1283-0366",  # Visa
        "5425 2334 3010 9903",  # Mastercard
        "378282246310005",  # Amex
        "6011-1111-1111-1117",  # Discover
    ],
)
def test_credit_card_valid_luhn_and_iin(card: str) -> None:
    assert is_valid_credit_card(card) is True


@pytest.mark.parametrize(
    "invalid_card",
    [
        "4532-0151-1283-0367",  # Fails Luhn check digit
        "9999-9999-9999-9999",  # Invalid IIN + identical digits
        "1234-5678-9012-3456",  # Invalid IIN prefix
        "4532-0151 1283-0366",  # Mixed separators
        "4111-1111-111",  # Too short
    ],
)
def test_credit_card_rejects_false_positives(invalid_card: str) -> None:
    assert is_valid_credit_card(invalid_card) is False


def test_luhn_edge_cases() -> None:
    assert is_valid_luhn("79927398713") is True
    assert is_valid_luhn("79927398714") is False
    assert is_valid_luhn("") is False
    assert is_valid_luhn("abc") is False


@pytest.mark.parametrize(
    "ssn,expected",
    [
        ("123-45-6789", True),
        ("456 78 9012", True),
        ("000-45-6789", False),  # Area 000 invalid
        ("666-45-6789", False),  # Area 666 invalid
        ("901-45-6789", False),  # Area 900+ invalid
        ("123-00-6789", False),  # Group 00 invalid
        ("123-45-0000", False),  # Serial 0000 invalid
    ],
)
def test_ssn_ssa_validation(ssn: str, expected: bool) -> None:
    assert is_valid_ssn(ssn) is expected


@pytest.mark.parametrize(
    "iban,expected",
    [
        ("DE89 3704 0044 0532 0130 00", True),
        ("GB29 NWBK 6016 1331 9268 19", True),
        ("DE89 3704 0044 0532 0130 01", False),  # Wrong mod-97 checksum
        ("DE89 3704 0044 0532", False),  # Wrong length for DE
        ("ZZ89 3704 0044 0532 0130 00", False),  # Unknown country
    ],
)
def test_iban_iso_13616_validation(iban: str, expected: bool) -> None:
    assert is_valid_iban(iban) is expected


def test_ipv4_and_ipv6_validation() -> None:
    assert is_valid_ipv4("192.168.1.42") is True
    assert is_valid_ipv4("256.1.1.1") is False
    assert is_valid_ipv4("01.02.03.04") is False

    assert is_valid_ipv6("2001:0db8:85a3:0000:0000:8a2e:0370:7334") is True
    assert is_valid_ipv6("fe80::1ff:fe23:4567:890a") is True
    assert is_valid_ipv6("::ffff:192.0.2.128") is True
    assert is_valid_ipv6("12:34:56") is False
    assert is_valid_ipv6("::") is False


def test_email_phone_date_and_secret_validators() -> None:
    assert is_valid_email("dr.patel+cardio@metro-hospital.org") is True
    assert is_valid_email("broken..dot@example.com") is False
    assert is_valid_email("user@1.2") is False

    assert is_valid_phone("(415) 555-0192") is True
    assert is_valid_phone("+44 20 7946 0958") is True
    assert is_valid_phone("2024-01-15") is False
    assert is_valid_phone("000-000-0000") is False

    assert is_valid_calendar_date("1984-07-19") is True
    assert is_valid_calendar_date("02/29/2020") is True
    assert is_valid_calendar_date("02/29/2021") is False
    assert is_valid_calendar_date("1984-13-45") is False
    assert is_valid_calendar_date("July 19, 1984") is True

    assert is_plausible_generic_secret("Ab9$kL2mNpQ8rStUvWxYz456") is True
    assert is_plausible_generic_secret("your_api_key_placeholder") is False
    assert is_plausible_generic_secret("aaaaaaaaaaaaaaaaaaaa") is False
