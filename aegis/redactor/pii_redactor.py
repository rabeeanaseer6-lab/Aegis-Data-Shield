"""
aegis.redactor.pii_redactor
============================
Masking engine – takes raw text plus a list of :class:`~aegis.scanner.PIIMatch`
objects and returns redacted text along with a structured audit result.

Redaction strategies
--------------------
``"token"``    – Replace match with a typed token, e.g. ``[REDACTED-EMAIL]``.
``"hash"``     – Replace match with a truncated SHA-256 hex digest so that
                 identical PII always maps to the same anonymised label,
                 useful for pseudonymisation.
``"mask"``     – Replace all characters with ``*``, preserving length for
                 forensic formatting audits.
``"partial"``  – Show first/last char and mask the middle (e.g. ``a****m``),
                 useful for low-sensitivity reporting.

Design goals
------------
* Immutable input – the original text string is never mutated.
* Audit trail – every replacement is recorded in ``RedactionResult.changes``.
* O(n) replacement – done in a single left-to-right pass to avoid cascading
  offset errors when matches overlap.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Dict, List, Optional

from aegis.scanner.pii_scanner import PIIMatch
from aegis.utils.config import AegisConfig, REDACTION_TOKENS
from aegis.utils.logger import get_logger

log = get_logger(__name__)


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------
class RedactionStrategy(str, Enum):
    """Available text-replacement strategies."""
    TOKEN   = "token"    # [REDACTED-EMAIL]
    HASH    = "hash"     # [SHA:3a7f…]
    MASK    = "mask"     # ****
    PARTIAL = "partial"  # a****m


# ---------------------------------------------------------------------------
# Result data-transfer object
# ---------------------------------------------------------------------------
@dataclass
class RedactionChange:
    """A single substitution record in the audit trail."""
    pii_type:     str
    original:     str
    replacement:  str
    start:        int
    end:          int
    source:       str
    line_number:  int

    def summary(self) -> str:
        return (
            f"  Line {self.line_number:>4} | {self.pii_type:<16} | "
            f"'{self.original}' → '{self.replacement}'"
        )


@dataclass
class RedactionResult:
    """
    Encapsulates the full output of a single redaction pass.

    Attributes
    ----------
    redacted_text:
        The processed text with all PII replaced.
    original_text:
        The unmodified source text.
    changes:
        Ordered list of every substitution performed.
    stats:
        Aggregated count of each PII type encountered.
    """
    redacted_text: str
    original_text: str
    changes:       List[RedactionChange]    = field(default_factory=list)
    stats:         Dict[str, int]           = field(default_factory=dict)

    @property
    def total_redactions(self) -> int:
        return len(self.changes)

    @property
    def was_modified(self) -> bool:
        return self.redacted_text != self.original_text

    def print_summary(self) -> None:
        """Pretty-print a human-readable redaction summary to stdout."""
        print("\n" + "═" * 60)
        print("  🛡  AEGIS REDACTION REPORT")
        print("═" * 60)
        if not self.changes:
            print("  ✅  No PII detected – file is clean.")
        else:
            print(f"  ⚠️   {self.total_redactions} PII instance(s) redacted.\n")
            print(f"  {'TYPE':<16} {'COUNT':>6}")
            print("  " + "-" * 24)
            for pii_type, count in sorted(self.stats.items()):
                print(f"  {pii_type:<16} {count:>6}")
            print("\n  Changes (by line):")
            for ch in self.changes:
                print(ch.summary())
        print("═" * 60 + "\n")


# ---------------------------------------------------------------------------
# Redactor
# ---------------------------------------------------------------------------
class PIIRedactor:
    """
    Stateless PII masking engine.

    Parameters
    ----------
    config:
        Runtime configuration.  Pass ``None`` to use the library defaults.
    strategy:
        One of ``"token"``, ``"hash"``, ``"mask"``, or ``"partial"``.
        Defaults to ``"token"``.

    Example
    -------
    >>> from aegis.scanner import PIIScanner
    >>> from aegis.redactor import PIIRedactor
    >>>
    >>> scanner  = PIIScanner()
    >>> redactor = PIIRedactor()
    >>>
    >>> text     = "Email me at alice@example.com – card: 4111 1111 1111 1111"
    >>> matches  = scanner.scan(text)
    >>> result   = redactor.redact(text, matches)
    >>> print(result.redacted_text)
    Email me at [REDACTED-EMAIL] – card: [REDACTED-CC]
    """

    def __init__(
        self,
        config:   Optional[AegisConfig]      = None,
        strategy: RedactionStrategy | str    = RedactionStrategy.TOKEN,
    ) -> None:
        self._cfg      = config or AegisConfig()
        self._strategy = RedactionStrategy(strategy)
        self._tokens   = self._cfg.redaction_tokens

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def redact(
        self,
        text:    str,
        matches: List[PIIMatch],
    ) -> RedactionResult:
        """
        Replace every detected PII span in *text*.

        Parameters
        ----------
        text:
            The original text (not mutated).
        matches:
            Detections returned by :meth:`PIIScanner.scan`.

        Returns
        -------
        RedactionResult
            Redacted text + full audit trail.
        """
        if not matches:
            return RedactionResult(
                redacted_text=text,
                original_text=text,
            )

        # Sort matches by start offset to process left → right
        sorted_matches = sorted(matches, key=lambda m: m.start)

        buffer:  list[str]            = []
        changes: list[RedactionChange] = []
        stats:   Dict[str, int]        = {}
        cursor:  int                   = 0

        for match in sorted_matches:
            # Guard: skip if a previous (longer) match already consumed this span
            if match.start < cursor:
                log.debug("Skipping overlapping match: %s", match)
                continue

            # Copy un-matched text verbatim
            buffer.append(text[cursor : match.start])

            # Build replacement token
            replacement = self._build_replacement(match)

            buffer.append(replacement)
            cursor = match.end

            changes.append(
                RedactionChange(
                    pii_type=match.pii_type,
                    original=match.value,
                    replacement=replacement,
                    start=match.start,
                    end=match.end,
                    source=match.source,
                    line_number=match.line_number,
                )
            )
            stats[match.pii_type] = stats.get(match.pii_type, 0) + 1
            log.debug("Redacted [%s] '%s' → '%s'", match.pii_type, match.value, replacement)

        # Append any trailing text after the last match
        buffer.append(text[cursor:])

        redacted_text = "".join(buffer)
        log.info(
            "Redaction complete – %d substitution(s) across %d PII type(s).",
            len(changes),
            len(stats),
        )
        return RedactionResult(
            redacted_text=redacted_text,
            original_text=text,
            changes=changes,
            stats=stats,
        )

    def redact_text(self, text: str, scanner: object = None) -> RedactionResult:
        """
        Convenience method: scan **and** redact in one call.

        Parameters
        ----------
        text:
            Raw input text.
        scanner:
            A :class:`~aegis.scanner.PIIScanner` instance.  If *None* a new
            scanner is created with the current config.
        """
        if scanner is None:
            from aegis.scanner.pii_scanner import PIIScanner
            scanner = PIIScanner(self._cfg)

        matches = scanner.scan(text)
        return self.redact(text, matches)

    # ------------------------------------------------------------------
    # Strategy dispatch
    # ------------------------------------------------------------------
    def _build_replacement(self, match: PIIMatch) -> str:
        """Return the replacement string for *match* based on strategy."""
        dispatch = {
            RedactionStrategy.TOKEN:   self._strategy_token,
            RedactionStrategy.HASH:    self._strategy_hash,
            RedactionStrategy.MASK:    self._strategy_mask,
            RedactionStrategy.PARTIAL: self._strategy_partial,
        }
        return dispatch[self._strategy](match)

    def _strategy_token(self, match: PIIMatch) -> str:
        """e.g.  alice@example.com  →  [REDACTED-EMAIL]"""
        return self._tokens.get(match.pii_type, f"[REDACTED-{match.pii_type}]")

    def _strategy_hash(self, match: PIIMatch) -> str:
        """e.g.  alice@example.com  →  [SHA:3a7f9b2c]"""
        digest = hashlib.sha256(match.value.encode()).hexdigest()[:8]
        return f"[SHA:{digest}]"

    @staticmethod
    def _strategy_mask(match: PIIMatch) -> str:
        """e.g.  alice@example.com  →  ******************"""
        return "*" * len(match.value)

    @staticmethod
    def _strategy_partial(match: PIIMatch) -> str:
        """
        e.g.  alice@example.com  →  a***************m
        Preserves first and last character with asterisks in between.
        """
        val = match.value
        if len(val) <= 2:
            return "*" * len(val)
        return val[0] + "*" * (len(val) - 2) + val[-1]
