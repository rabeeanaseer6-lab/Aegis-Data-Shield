"""aegis.scanner – PII detection layer (regex + spaCy NER)."""

from aegis.scanner.pii_scanner import PIIScanner, PIIMatch

__all__ = ["PIIScanner", "PIIMatch"]
