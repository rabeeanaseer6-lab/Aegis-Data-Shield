"""
tests.test_redactor
====================
Unit tests for the PIIRedactor masking engine.
Run with: pytest tests/test_redactor.py -v
"""

from __future__ import annotations

import re
import pytest
from aegis.redactor.pii_redactor import PIIRedactor, RedactionStrategy, RedactionResult
from aegis.scanner.pii_scanner   import PIIScanner
from aegis.utils.config          import AegisConfig


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def scanner() -> PIIScanner:
    cfg = AegisConfig(enable_spacy=False)
    return PIIScanner(config=cfg)


@pytest.fixture(scope="module")
def redactor_token() -> PIIRedactor:
    return PIIRedactor(strategy=RedactionStrategy.TOKEN)


@pytest.fixture(scope="module")
def redactor_mask() -> PIIRedactor:
    return PIIRedactor(strategy=RedactionStrategy.MASK)


@pytest.fixture(scope="module")
def redactor_hash() -> PIIRedactor:
    return PIIRedactor(strategy=RedactionStrategy.HASH)


@pytest.fixture(scope="module")
def redactor_partial() -> PIIRedactor:
    return PIIRedactor(strategy=RedactionStrategy.PARTIAL)


# ---------------------------------------------------------------------------
# Token strategy
# ---------------------------------------------------------------------------
class TestTokenStrategy:

    def test_email_replaced(self, scanner, redactor_token):
        text    = "Email: alice@example.com"
        matches = scanner.scan(text)
        result  = redactor_token.redact(text, matches)
        assert "alice@example.com" not in result.redacted_text
        assert "[REDACTED-EMAIL]" in result.redacted_text

    def test_phone_replaced(self, scanner, redactor_token):
        text    = "Phone: 800-555-0199"
        matches = scanner.scan(text)
        result  = redactor_token.redact(text, matches)
        assert "[REDACTED-PHONE]" in result.redacted_text

    def test_credit_card_replaced(self, scanner, redactor_token):
        text    = "Card: 4111 1111 1111 1111"
        matches = scanner.scan(text)
        result  = redactor_token.redact(text, matches)
        assert "[REDACTED-CC]" in result.redacted_text
        assert "4111" not in result.redacted_text

    def test_original_text_preserved(self, scanner, redactor_token):
        """Ensure the original text object is not mutated."""
        text     = "Email: alice@example.com"
        original = text
        matches  = scanner.scan(text)
        result   = redactor_token.redact(text, matches)
        assert result.original_text == original

    def test_no_pii_unchanged(self, scanner, redactor_token):
        text    = "The quick brown fox."
        matches = scanner.scan(text)
        result  = redactor_token.redact(text, matches)
        assert result.redacted_text == text
        assert result.total_redactions == 0
        assert not result.was_modified


# ---------------------------------------------------------------------------
# Mask strategy
# ---------------------------------------------------------------------------
class TestMaskStrategy:

    def test_length_preserved(self, scanner, redactor_mask):
        text    = "alice@example.com"
        matches = scanner.scan(text)
        result  = redactor_mask.redact(text, matches)
        # redacted text should be all asterisks of same length
        assert result.redacted_text == "*" * len(text)

    def test_no_original_chars(self, scanner, redactor_mask):
        text    = "CC: 4111 1111 1111 1111"
        matches = scanner.scan(text)
        result  = redactor_mask.redact(text, matches)
        assert "4111" not in result.redacted_text


# ---------------------------------------------------------------------------
# Hash strategy
# ---------------------------------------------------------------------------
class TestHashStrategy:

    def test_hash_format(self, scanner, redactor_hash):
        text    = "alice@example.com"
        matches = scanner.scan(text)
        result  = redactor_hash.redact(text, matches)
        assert re.search(r"\[SHA:[0-9a-f]{8}\]", result.redacted_text)

    def test_same_value_same_hash(self, scanner, redactor_hash):
        """Identical PII values must produce identical hashes (pseudonymisation)."""
        text1 = "alice@example.com"
        text2 = "alice@example.com"
        m1    = scanner.scan(text1)
        m2    = scanner.scan(text2)
        r1    = redactor_hash.redact(text1, m1).redacted_text
        r2    = redactor_hash.redact(text2, m2).redacted_text
        assert r1 == r2


# ---------------------------------------------------------------------------
# Partial strategy
# ---------------------------------------------------------------------------
class TestPartialStrategy:

    def test_first_and_last_char_preserved(self, scanner, redactor_partial):
        text    = "alice@example.com"
        matches = scanner.scan(text)
        result  = redactor_partial.redact(text, matches)
        assert result.redacted_text.startswith("a")
        assert result.redacted_text.endswith("m")

    def test_middle_masked(self, scanner, redactor_partial):
        text    = "alice@example.com"
        matches = scanner.scan(text)
        result  = redactor_partial.redact(text, matches)
        assert "***" in result.redacted_text


# ---------------------------------------------------------------------------
# Audit trail
# ---------------------------------------------------------------------------
class TestAuditTrail:

    def test_change_records_created(self, scanner, redactor_token):
        text    = "alice@example.com | 800-555-0199"
        matches = scanner.scan(text)
        result  = redactor_token.redact(text, matches)
        assert len(result.changes) >= 2

    def test_stats_counted(self, scanner, redactor_token):
        text    = "a@b.com and c@d.com"
        matches = scanner.scan(text)
        result  = redactor_token.redact(text, matches)
        assert result.stats.get("EMAIL", 0) == 2

    def test_total_redactions_correct(self, scanner, redactor_token):
        text    = "Email: a@b.com  Phone: 800-555-0199  CC: 4111 1111 1111 1111"
        matches = scanner.scan(text)
        result  = redactor_token.redact(text, matches)
        assert result.total_redactions == len(result.changes)
