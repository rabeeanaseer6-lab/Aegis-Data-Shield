"""
tests.test_scanner
===================
Unit tests for the PIIScanner detection engine.
Run with: pytest tests/test_scanner.py -v
"""

from __future__ import annotations

import pytest
from aegis.scanner.pii_scanner import PIIScanner, PIIMatch
from aegis.utils.config import AegisConfig


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def scanner() -> PIIScanner:
    """Scanner with spaCy disabled for deterministic unit tests."""
    cfg = AegisConfig(enable_spacy=False)
    return PIIScanner(config=cfg)


# ---------------------------------------------------------------------------
# EMAIL
# ---------------------------------------------------------------------------
class TestEmailDetection:

    def test_simple_email(self, scanner):
        matches = scanner.scan("Contact alice@example.com for details.")
        assert any(m.pii_type == "EMAIL" and m.value == "alice@example.com" for m in matches)

    def test_email_with_plus(self, scanner):
        matches = scanner.scan("Send to user+tag@sub.domain.org")
        assert any(m.pii_type == "EMAIL" for m in matches)

    def test_no_false_positive_at_sign(self, scanner):
        matches = scanner.scan("Follow us @twitter #social")
        email_matches = [m for m in matches if m.pii_type == "EMAIL"]
        assert len(email_matches) == 0

    def test_multiple_emails(self, scanner):
        text = "alice@a.com and bob@b.org are both attending."
        matches = [m for m in scanner.scan(text) if m.pii_type == "EMAIL"]
        assert len(matches) == 2


# ---------------------------------------------------------------------------
# PHONE
# ---------------------------------------------------------------------------
class TestPhoneDetection:

    def test_us_phone_dashes(self, scanner):
        matches = scanner.scan("Call me at 800-555-0199.")
        assert any(m.pii_type == "PHONE" for m in matches)

    def test_us_phone_dots(self, scanner):
        matches = scanner.scan("Reach us: 212.555.0100")
        assert any(m.pii_type == "PHONE" for m in matches)

    def test_international_phone(self, scanner):
        matches = scanner.scan("Office: +1 (415) 555-2671")
        assert any(m.pii_type == "PHONE" for m in matches)

    def test_no_false_positive_partial_number(self, scanner):
        """A 4-digit number should NOT match."""
        matches = scanner.scan("Room 1234 is booked.")
        phone_matches = [m for m in matches if m.pii_type == "PHONE"]
        assert len(phone_matches) == 0


# ---------------------------------------------------------------------------
# CREDIT CARD
# ---------------------------------------------------------------------------
class TestCreditCardDetection:

    def test_visa(self, scanner):
        # Valid Luhn number
        matches = scanner.scan("Visa: 4111 1111 1111 1111")
        assert any(m.pii_type == "CREDIT_CARD" for m in matches)

    def test_mastercard(self, scanner):
        matches = scanner.scan("MC: 5500 0000 0000 0004")
        assert any(m.pii_type == "CREDIT_CARD" for m in matches)

    def test_amex(self, scanner):
        matches = scanner.scan("AmEx: 3714 496353 98431")
        assert any(m.pii_type == "CREDIT_CARD" for m in matches)

    def test_invalid_luhn_rejected(self, scanner):
        """A Visa-formatted number that fails Luhn should be ignored."""
        matches = scanner.scan("Bad card: 4111 1111 1111 1112")
        cc_matches = [m for m in matches if m.pii_type == "CREDIT_CARD"]
        assert len(cc_matches) == 0


# ---------------------------------------------------------------------------
# SSN
# ---------------------------------------------------------------------------
class TestSSNDetection:

    def test_ssn_with_dashes(self, scanner):
        matches = scanner.scan("SSN: 123-45-6789")
        assert any(m.pii_type == "SSN" for m in matches)

    def test_ssn_compact(self, scanner):
        matches = scanner.scan("Record 123456789 found.")
        assert any(m.pii_type == "SSN" for m in matches)


# ---------------------------------------------------------------------------
# IP ADDRESS
# ---------------------------------------------------------------------------
class TestIPDetection:

    def test_valid_ipv4(self, scanner):
        matches = scanner.scan("Server at 192.168.1.100")
        assert any(m.pii_type == "IP_ADDRESS" for m in matches)

    def test_invalid_ip_range(self, scanner):
        matches = scanner.scan("Value: 999.999.999.999")
        ip_matches = [m for m in matches if m.pii_type == "IP_ADDRESS"]
        assert len(ip_matches) == 0


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------
class TestDeduplication:

    def test_no_duplicate_matches(self, scanner):
        text = "Email: alice@example.com, Phone: 800-555-0199"
        matches = scanner.scan(text)
        # Check no two matches cover the exact same span
        spans = [(m.start, m.end) for m in matches]
        assert len(spans) == len(set(spans))


# ---------------------------------------------------------------------------
# Line numbers
# ---------------------------------------------------------------------------
class TestLineNumbers:

    def test_line_number_annotation(self, scanner):
        text = "Line 1\nLine 2: alice@example.com\nLine 3"
        matches = scanner.scan(text)
        email_match = next(m for m in matches if m.pii_type == "EMAIL")
        assert email_match.line_number == 2


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------
class TestEdgeCases:

    def test_empty_string(self, scanner):
        assert scanner.scan("") == []

    def test_whitespace_only(self, scanner):
        assert scanner.scan("   \n\t  ") == []

    def test_clean_text(self, scanner):
        assert scanner.scan("The quick brown fox jumps over the lazy dog.") == []

    def test_mixed_pii(self, scanner):
        text = (
            "Name: Alice, Email: alice@example.com, "
            "Phone: 415-555-0132, CC: 4111 1111 1111 1111"
        )
        matches = scanner.scan(text)
        types_found = {m.pii_type for m in matches}
        assert "EMAIL" in types_found
        assert "PHONE" in types_found
        assert "CREDIT_CARD" in types_found
