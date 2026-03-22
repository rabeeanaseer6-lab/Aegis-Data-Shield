"""
aegis.file_handler.file_writer
================================
Atomic, backup-aware file writer used by the redaction pipeline.

Write modes
-----------
``"overwrite"``   –  Replace the original file in-place (backup preserved
                     if ``config.backup_originals`` is ``True``).
``"new_file"``    –  Write to a sibling file with a ``_redacted`` suffix
                     so the original is untouched.
``"dry_run"``     –  Do not write anything; return the redacted text for
                     inspection.

Atomicity
---------
Writes are routed through a temporary file in the same directory then renamed
(``os.replace``).  This prevents a half-written output file if the process is
interrupted mid-write.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from enum import Enum
from pathlib import Path
from typing import Optional

from aegis.utils.config import AegisConfig
from aegis.utils.logger import get_logger

log = get_logger(__name__)


class WriteMode(str, Enum):
    OVERWRITE = "overwrite"
    NEW_FILE  = "new_file"
    DRY_RUN   = "dry_run"


class FileWriteError(OSError):
    """Raised when the file cannot be written."""


class FileWriter:
    """
    Atomic, backup-aware writer for redacted file output.

    Parameters
    ----------
    config:
        Runtime configuration (controls backup behaviour).
    mode:
        One of ``"overwrite"``, ``"new_file"``, or ``"dry_run"``.

    Example
    -------
    >>> writer = FileWriter(mode="new_file")
    >>> out_path = writer.write("/tmp/report.txt", redacted_content)
    >>> print(out_path)
    /tmp/report_redacted.txt
    """

    def __init__(
        self,
        config: Optional[AegisConfig] = None,
        mode:   WriteMode | str       = WriteMode.OVERWRITE,
    ) -> None:
        self._cfg  = config or AegisConfig()
        self._mode = WriteMode(mode)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def write(self, original_path: str | Path, content: str) -> Optional[Path]:
        """
        Persist *content* according to the configured write mode.

        Parameters
        ----------
        original_path:
            Path to the file that was scanned (used to derive output path).
        content:
            The redacted text to write.

        Returns
        -------
        Optional[Path]
            The path where the redacted content was written, or ``None`` in
            dry-run mode.

        Raises
        ------
        FileWriteError
            On any I/O failure during the write.
        """
        original = Path(original_path).resolve()

        if self._mode == WriteMode.DRY_RUN or self._cfg.dry_run:
            log.info("[DRY-RUN] Would write redacted content to: %s", original)
            return None

        if self._mode == WriteMode.NEW_FILE:
            return self._write_new_file(original, content)

        # Default: overwrite in-place
        return self._write_overwrite(original, content)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------
    def _write_overwrite(self, original: Path, content: str) -> Path:
        """
        Optionally back-up the original, then atomically overwrite it.
        """
        if self._cfg.backup_originals:
            self._create_backup(original)

        self._atomic_write(original, content)
        log.info("Overwrote file with redacted content: %s", original)
        return original

    def _write_new_file(self, original: Path, content: str) -> Path:
        """
        Write to ``<stem>_redacted<suffix>`` in the same directory.
        """
        output_path = original.parent / (
            original.stem + "_redacted" + original.suffix
        )
        self._atomic_write(output_path, content)
        log.info("Redacted copy written: %s", output_path)
        return output_path

    def _atomic_write(self, target: Path, content: str) -> None:
        """
        Write *content* to a temp file in the same directory, then rename.
        Guarantees atomicity on POSIX systems.
        """
        try:
            target.parent.mkdir(parents=True, exist_ok=True)

            # fd is an integer file descriptor; we manage it manually for atomicity
            fd, tmp_path = tempfile.mkstemp(
                dir=target.parent,
                prefix=".aegis_tmp_",
                suffix=target.suffix,
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(content)
                os.replace(tmp_path, target)   # atomic rename
            except Exception:
                # Clean up temp file on error
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
        except OSError as exc:
            raise FileWriteError(f"Failed to write '{target}': {exc}") from exc

    @staticmethod
    def _create_backup(source: Path) -> Path:
        """
        Copy *source* to ``<source>.bak``, overwriting any previous backup.
        """
        backup_path = source.with_suffix(source.suffix + ".bak")
        shutil.copy2(source, backup_path)
        log.info("Backup created: %s", backup_path)
        return backup_path
