"""
aegis.scanner.pii_scanner
=========================
Core detection engine that combines two complementary strategies:

1. **Regex layer**  –  Deterministic, high-speed detection of structured PII
   (emails, phone numbers, credit-card numbers, SSNs, IPs, dates of birth).

2. **spaCy NER layer**  –  Probabilistic Named-Entity Recognition for
   unstructured PII: PERSON names, ORGanisations, and Geo-Political Entities
   (GPE / locations).

Both layers are unified into a single ``List[PIIMatch]`` result that
downstream components (redactor, reporter) consume.

Design goals
------------
* Single Responsibility – scanning only; no file I/O, no redaction.
* Stateless scan()  –  the same scanner instance can be reused across threads.
* Graceful degradation  –  if spaCy is unavailable the scanner still works via
  regex, logging a one-time warning.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

from aegis.utils.config import (
    AegisConfig,
    REGEX_PATTERNS,
    SPACY_MODEL_FALLBACK,
    SPACY_MODEL_PREFERRED,
    SPACY_PII_LABELS,
)
from aegis.utils.logger import get_logger

log = get_logger(__name__)


# ---------------------------------------------------------------------------
# Data-transfer object
# ---------------------------------------------------------------------------
@dataclass(frozen=True, order=True)
class PIIMatch:
    """
    Represents a single PII detection hit.

    Attributes
    ----------
    pii_type:
        Category label, e.g. ``"EMAIL"``, ``"PERSON"``, ``"CREDIT_CARD"``.
    value:
        The exact text fragment that was detected.
    start:
        Character offset of the match start within the scanned text.
    end:
        Character offset of the match end (exclusive).
    source:
        ``"regex"`` or ``"spacy"`` – which detection layer found this match.
    confidence:
        Float 0–1.  Regex matches are deterministic → 1.0.
        spaCy matches carry the entity score when available.
    line_number:
        1-based line number within the original text (populated when available).
    """
    pii_type:    str
    value:       str
    start:       int
    end:         int
    source:      str   = "regex"
    confidence:  float = 1.0
    line_number: int   = 0

    def __str__(self) -> str:
        loc = f"line {self.line_number}, " if self.line_number else ""
        return (
            f"[{self.pii_type}] '{self.value}' "
            f"({loc}chars {self.start}-{self.end}, "
            f"source={self.source}, conf={self.confidence:.2f})"
        )


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------
class PIIScanner:
    """
    Two-pass PII scanner: regex (fast, deterministic) + spaCy NER (deep, semantic).

    Parameters
    ----------
    config:
        Optional :class:`~aegis.utils.config.AegisConfig` instance. Defaults are
        used when *None* is passed.

    Example
    -------
    >>> scanner = PIIScanner()
    >>> matches = scanner.scan("Contact alice@example.com or +1-800-555-0199")
    >>> for m in matches:
    ...     print(m)
    """

    def __init__(self, config: Optional[AegisConfig] = None) -> None:
        self._cfg = config or AegisConfig()
        self._nlp = None          # spaCy model – lazy-loaded
        self._spacy_available = False
        self._patterns: dict[str, re.Pattern] = REGEX_PATTERNS

        if self._cfg.enable_spacy:
            self._load_spacy()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def scan(self, text: str) -> List[PIIMatch]:
        """
        Scan *text* and return every detected PII match.

        The list is deduplicated (overlapping spans are resolved in favour of
        the higher-confidence source) and sorted by character offset.

        Parameters
        ----------
        text:
            Plain-text string to analyse.

        Returns
        -------
        List[PIIMatch]
            Deduplicated, offset-sorted list of PII detections.
        """
        if not text or not text.strip():
            return []

        # Build a fast line-start lookup table for line-number annotation
        line_map = self._build_line_map(text)

        regex_matches = self._run_regex_pass(text, line_map)
        spacy_matches = self._run_spacy_pass(text, line_map) if self._spacy_available else []

        all_matches   = regex_matches + spacy_matches
        deduplicated  = self._deduplicate(all_matches)

        log.debug("Scan complete – %d unique PII matches found.", len(deduplicated))
        return deduplicated

    def scan_lines(self, lines: List[str]) -> List[PIIMatch]:
        """
        Convenience wrapper: scan a list of text lines.
        Joins them with newlines so character offsets remain correct.
        """
        return self.scan("\n".join(lines))

    @property
    def spacy_loaded(self) -> bool:
        """``True`` if the spaCy model was loaded successfully."""
        return self._spacy_available

    # ------------------------------------------------------------------
    # Regex pass
    # ------------------------------------------------------------------
    def _run_regex_pass(
        self,
        text: str,
        line_map: List[int],
    ) -> List[PIIMatch]:
        """Apply every compiled regex pattern to *text*."""
        matches: List[PIIMatch] = []

        for pii_type, pattern in self._patterns.items():
            for m in pattern.finditer(text):
                value = m.group().strip()
                if not value:
                    continue

                # Extra validation for credit-card numbers (Luhn check)
                if pii_type == "CREDIT_CARD" and not self._luhn_check(value):
                    continue

                matches.append(
                    PIIMatch(
                        pii_type=pii_type,
                        value=value,
                        start=m.start(),
                        end=m.end(),
                        source="regex",
                        confidence=1.0,
                        line_number=self._char_to_line(m.start(), line_map),
                    )
                )

        return matches

    # ------------------------------------------------------------------
    # spaCy NER pass
    # ------------------------------------------------------------------
    def _run_spacy_pass(
        self,
        text: str,
        line_map: List[int],
    ) -> List[PIIMatch]:
        """Run spaCy NER and return matches for configured entity labels."""
        matches: List[PIIMatch] = []

        try:
            doc = self._nlp(text)
        except Exception as exc:  # noqa: BLE001
            log.warning("spaCy inference failed: %s", exc)
            return matches

        for ent in doc.ents:
            if ent.label_ not in self._cfg.pii_labels:
                continue

            value = ent.text.strip()
            if not value:
                continue

            # spaCy gives token-level start_char / end_char
            confidence = float(getattr(ent, "_.score", 0.85))
            matches.append(
                PIIMatch(
                    pii_type=ent.label_,
                    value=value,
                    start=ent.start_char,
                    end=ent.end_char,
                    source="spacy",
                    confidence=confidence,
                    line_number=self._char_to_line(ent.start_char, line_map),
                )
            )

        return matches

    # ------------------------------------------------------------------
    # spaCy loader
    # ------------------------------------------------------------------
    def _load_spacy(self) -> None:
        """
        Attempt to load the preferred spaCy model, falling back to the
        smaller model if the large one is not installed.
        Silently disables NER if neither model is available.
        """
        import importlib

        try:
            import spacy  # noqa: F401
        except ImportError:
            log.warning(
                "spaCy is not installed. NER disabled – install with: "
                "pip install spacy && python -m spacy download en_core_web_lg"
            )
            return

        for model_name in (SPACY_MODEL_PREFERRED, SPACY_MODEL_FALLBACK):
            try:
                import spacy as _spacy
                self._nlp = _spacy.load(model_name)
                self._spacy_available = True
                log.info("spaCy model loaded: %s", model_name)
                return
            except OSError:
                log.debug("spaCy model '%s' not found – trying fallback.", model_name)

        log.warning(
            "No spaCy model found. NER disabled.\n"
            "Install one with:\n"
            "  python -m spacy download en_core_web_lg\n"
            "  python -m spacy download en_core_web_sm"
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _build_line_map(text: str) -> List[int]:
        """
        Return a list where index *i* is the character offset at which
        line *i+1* begins.  Used for O(log n) line-number lookups.
        """
        offsets = [0]
        for i, ch in enumerate(text):
            if ch == "\n":
                offsets.append(i + 1)
        return offsets

    @staticmethod
    def _char_to_line(offset: int, line_map: List[int]) -> int:
        """Convert a character offset to a 1-based line number."""
        import bisect
        return bisect.bisect_right(line_map, offset)

    @staticmethod
    def _luhn_check(card_number: str) -> bool:
        """
        Luhn algorithm validation for credit-card numbers.
        Strips all non-digit characters before checking.
        """
        digits = [int(d) for d in re.sub(r"\D", "", card_number)]
        if len(digits) < 13 or len(digits) > 19:
            return False
        # Double every second digit from the right
        for i in range(len(digits) - 2, -1, -2):
            digits[i] *= 2
            if digits[i] > 9:
                digits[i] -= 9
        return sum(digits) % 10 == 0

    @staticmethod
    def _deduplicate(matches: List[PIIMatch]) -> List[PIIMatch]:
        """
        Remove overlapping matches, keeping the higher-confidence one.
        Also removes exact-duplicate (start, end, pii_type) tuples.
        """
        if not matches:
            return []

        # Sort by start offset, then by descending confidence
        sorted_matches = sorted(matches, key=lambda m: (m.start, -m.confidence))

        result: List[PIIMatch] = []
        last_end = -1

        for m in sorted_matches:
            # Skip if this span is entirely covered by the previous match
            if m.start < last_end:
                continue
            result.append(m)
            last_end = m.end

        return result
