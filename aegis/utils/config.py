"""
aegis.utils.config
==================
Centralised, type-safe configuration for the Aegis-Data-Shield engine.
All tuneable knobs live here so the rest of the codebase stays clean.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Tuple


# ---------------------------------------------------------------------------
# Redaction tokens  –  what replaces the detected PII in the output file
# ---------------------------------------------------------------------------
REDACTION_TOKENS: Dict[str, str] = {
    "EMAIL":          "[REDACTED-EMAIL]",
    "PHONE":          "[REDACTED-PHONE]",
    "CREDIT_CARD":    "[REDACTED-CC]",
    "SSN":            "[REDACTED-SSN]",
    "IP_ADDRESS":     "[REDACTED-IP]",
    "DATE_OF_BIRTH":  "[REDACTED-DOB]",
    "PERSON":         "[REDACTED-PERSON]",
    "ORG":            "[REDACTED-ORG]",
    "GPE":            "[REDACTED-LOCATION]",
}


# ---------------------------------------------------------------------------
# Regex patterns  –  compiled once at import time for maximum throughput
# ---------------------------------------------------------------------------
import re

REGEX_PATTERNS: Dict[str, re.Pattern] = {
    # RFC-5322-aligned email pattern
    "EMAIL": re.compile(
        r"(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b"
    ),
    # International-friendly phone numbers (E.164, US, UK, dotted, dashed, spaced)
    "PHONE": re.compile(
        r"(?<!\d)"
        r"(\+?1[\s.\-]?)?"
        r"\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}"
        r"(?!\d)"
    ),
    # Major card networks  (Visa / MC / Amex / Discover) with optional separators
    "CREDIT_CARD": re.compile(
        r"(?<!\d)"
        r"(?:"
        r"4[0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}"  # Visa 16-digit
        r"|(?:5[1-5][0-9]{2}|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720)"
        r"[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}"            # MasterCard
        r"|3[47][0-9]{2}[\s\-]?[0-9]{6}[\s\-]?[0-9]{5}"             # Amex 15-digit
        r"|6(?:011|5[0-9]{2})[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}"  # Discover
        r")"
        r"(?!\d)"
    ),
    # US Social Security Numbers  (XXX-XX-XXXX or XXXXXXXXX)
    "SSN": re.compile(
        r"(?<!\d)"
        r"(?!000|666|9\d{2})\d{3}"
        r"[\s\-]?"
        r"(?!00)\d{2}"
        r"[\s\-]?"
        r"(?!0000)\d{4}"
        r"(?!\d)"
    ),
    # IPv4 addresses
    "IP_ADDRESS": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    ),
    # Common date-of-birth formats  (MM/DD/YYYY, DD-MM-YYYY, YYYY-MM-DD, etc.)
    "DATE_OF_BIRTH": re.compile(
        r"\b(?:"
        r"\d{1,2}[/\-\.]\d{1,2}[/\-\.]\d{2,4}"   # 01/01/1990
        r"|\d{4}[/\-\.]\d{1,2}[/\-\.]\d{1,2}"     # 1990-01-01
        r")\b"
    ),
}


# ---------------------------------------------------------------------------
# spaCy configuration
# ---------------------------------------------------------------------------
# Named-entity labels that spaCy should treat as PII
SPACY_PII_LABELS: Tuple[str, ...] = ("PERSON", "ORG", "GPE")

# Preferred spaCy model  –  falls back to smaller 'en_core_web_sm' if missing
SPACY_MODEL_PREFERRED = "en_core_web_lg"
SPACY_MODEL_FALLBACK  = "en_core_web_sm"


# ---------------------------------------------------------------------------
# File-handler configuration
# ---------------------------------------------------------------------------
SUPPORTED_EXTENSIONS: Tuple[str, ...] = (
    ".txt", ".log", ".csv", ".json", ".xml",
    ".html", ".htm", ".md", ".yaml", ".yml",
    ".py", ".js", ".ts", ".sql",
)

# Maximum individual file size to process (bytes). Default → 50 MB
MAX_FILE_SIZE_BYTES: int = int(os.getenv("AEGIS_MAX_FILE_SIZE", 50 * 1024 * 1024))

# Encoding detection order
ENCODING_CASCADE: Tuple[str, ...] = ("utf-8", "latin-1", "cp1252")


# ---------------------------------------------------------------------------
# Report / logging configuration
# ---------------------------------------------------------------------------
BASE_DIR    = Path(__file__).resolve().parent.parent.parent
LOG_DIR     = BASE_DIR / "logs"
REPORT_DIR  = BASE_DIR / "reports"

LOG_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE    = LOG_DIR    / "aegis.log"
REPORT_FILE = REPORT_DIR / "scan_report.json"

LOG_LEVEL: str = os.getenv("AEGIS_LOG_LEVEL", "INFO").upper()


# ---------------------------------------------------------------------------
# Dataclass: runtime configuration override (used by CLI / programmatic API)
# ---------------------------------------------------------------------------
@dataclass
class AegisConfig:
    """
    Immutable runtime configuration object.
    Pass an instance to any top-level component to override defaults.
    """
    redaction_tokens:    Dict[str, str]       = field(default_factory=lambda: dict(REDACTION_TOKENS))
    spacy_model:         str                  = SPACY_MODEL_PREFERRED
    pii_labels:          Tuple[str, ...]      = field(default_factory=lambda: SPACY_PII_LABELS)
    supported_extensions:Tuple[str, ...]      = field(default_factory=lambda: SUPPORTED_EXTENSIONS)
    max_file_size:       int                  = MAX_FILE_SIZE_BYTES
    log_level:           str                  = LOG_LEVEL
    dry_run:             bool                 = False   # scan only – no writes
    backup_originals:    bool                 = True    # keep .bak copies
    enable_spacy:        bool                 = True    # NER on top of regex
    report_path:         Path                 = REPORT_FILE

    def __post_init__(self) -> None:
        # Normalise log level
        self.log_level = self.log_level.upper()
