"""
aegis.utils.reporter
=====================
JSON + plain-text scan-report generator.

A ``ScanReport`` is built incrementally as files are processed and
serialised to disk when :meth:`save` is called.

Schema (JSON)
-------------
{
  "aegis_version": "1.0.0",
  "generated_at":  "2024-01-01T12:00:00Z",
  "summary": {
    "total_files_scanned": 10,
    "files_with_pii":      3,
    "total_pii_instances": 17,
    "pii_breakdown":       {"EMAIL": 5, "PHONE": 8, "CREDIT_CARD": 4}
  },
  "files": [
    {
      "path":          "/data/report.txt",
      "scanned_at":    "2024-01-01T12:00:01Z",
      "pii_found":     true,
      "pii_count":     6,
      "pii_breakdown": {"EMAIL": 2, "PHONE": 4},
      "output_path":   "/data/report_redacted.txt"
    },
    ...
  ]
}
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from aegis.utils.logger import get_logger

log = get_logger(__name__)

_VERSION = "1.0.0"


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------
@dataclass
class FileReport:
    """Per-file result block within the master report."""
    path:          str
    scanned_at:    str
    pii_found:     bool
    pii_count:     int
    pii_breakdown: Dict[str, int]
    output_path:   Optional[str]  = None
    error:         Optional[str]  = None


@dataclass
class ScanReport:
    """
    Mutable report object – add results incrementally, then call :meth:`save`.
    """
    generated_at: str              = field(default_factory=lambda: _now())
    files:        List[FileReport] = field(default_factory=list)

    # ------------------------------------------------------------------
    # Mutations
    # ------------------------------------------------------------------
    def add_file(
        self,
        path:          str,
        pii_breakdown: Dict[str, int],
        output_path:   Optional[str]  = None,
        error:         Optional[str]  = None,
    ) -> None:
        """Append a per-file result to the report."""
        total = sum(pii_breakdown.values())
        self.files.append(
            FileReport(
                path=path,
                scanned_at=_now(),
                pii_found=total > 0,
                pii_count=total,
                pii_breakdown=pii_breakdown,
                output_path=output_path,
                error=error,
            )
        )

    # ------------------------------------------------------------------
    # Computed summary
    # ------------------------------------------------------------------
    @property
    def total_files(self) -> int:
        return len(self.files)

    @property
    def files_with_pii(self) -> int:
        return sum(1 for f in self.files if f.pii_found)

    @property
    def total_pii(self) -> int:
        return sum(f.pii_count for f in self.files)

    @property
    def pii_breakdown(self) -> Dict[str, int]:
        totals: Dict[str, int] = {}
        for f in self.files:
            for pii_type, count in f.pii_breakdown.items():
                totals[pii_type] = totals.get(pii_type, 0) + count
        return totals

    # ------------------------------------------------------------------
    # Serialisation
    # ------------------------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "aegis_version": _VERSION,
            "generated_at":  self.generated_at,
            "summary": {
                "total_files_scanned": self.total_files,
                "files_with_pii":      self.files_with_pii,
                "total_pii_instances": self.total_pii,
                "pii_breakdown":       self.pii_breakdown,
            },
            "files": [asdict(f) for f in self.files],
        }

    def save(self, path: Optional[str | Path] = None) -> Path:
        """Serialise the report to *path* (JSON).  Returns the written path."""
        from aegis.utils.config import REPORT_FILE
        output = Path(path) if path else REPORT_FILE
        output.parent.mkdir(parents=True, exist_ok=True)

        with output.open("w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2, default=str)

        log.info("Report saved: %s", output)
        return output

    def print_summary(self) -> None:
        """Print a colourful ASCII summary table to stdout."""
        print("\n" + "═" * 62)
        print("  🛡  AEGIS-DATA-SHIELD  |  SCAN REPORT SUMMARY")
        print("═" * 62)
        print(f"  Generated    : {self.generated_at}")
        print(f"  Files scanned: {self.total_files}")
        print(f"  Files w/ PII : {self.files_with_pii}")
        print(f"  Total PII    : {self.total_pii}")
        if self.pii_breakdown:
            print("\n  Breakdown:")
            print(f"  {'TYPE':<16} {'COUNT':>6}")
            print("  " + "-" * 24)
            for pii_type, count in sorted(self.pii_breakdown.items()):
                print(f"  {pii_type:<16} {count:>6}")
        print("═" * 62 + "\n")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
