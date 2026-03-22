"""
aegis.file_handler.file_reader
================================
Robust, multi-encoding file reader with extension whitelisting,
size-guard, and binary-content detection.

Supported formats
-----------------
Plain-text variants: .txt, .log, .md, .py, .js, .ts, .sql,
                     .csv, .json, .xml, .html, .htm,
                     .yaml, .yml

Design goals
------------
* Raises structured exceptions – never swallows errors silently.
* Encoding cascade  –  try UTF-8 → Latin-1 → CP1252 before giving up.
* Binary-safety check  –  skips non-text files gracefully.
* Zero external dependencies for reading (stdlib only).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from aegis.utils.config import (
    AegisConfig,
    ENCODING_CASCADE,
    MAX_FILE_SIZE_BYTES,
    SUPPORTED_EXTENSIONS,
)
from aegis.utils.logger import get_logger

log = get_logger(__name__)


# ---------------------------------------------------------------------------
# Custom exceptions
# ---------------------------------------------------------------------------
class FileReadError(OSError):
    """Raised when a file cannot be read for any reason."""


class FileTooLargeError(FileReadError):
    """Raised when a file exceeds the configured size limit."""


class UnsupportedFileTypeError(FileReadError):
    """Raised when a file extension is not in the whitelist."""


# ---------------------------------------------------------------------------
# FileReader
# ---------------------------------------------------------------------------
class FileReader:
    """
    Safe, whitelist-guarded file reader.

    Parameters
    ----------
    config:
        Runtime configuration.  Pass ``None`` for library defaults.

    Example
    -------
    >>> reader = FileReader()
    >>> content = reader.read("/path/to/report.txt")
    >>> print(content[:100])
    """

    def __init__(self, config: Optional[AegisConfig] = None) -> None:
        self._cfg        = config or AegisConfig()
        self._extensions = set(self._cfg.supported_extensions)
        self._max_size   = self._cfg.max_file_size

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def read(self, path: str | Path) -> str:
        """
        Read and return the text content of *path*.

        Parameters
        ----------
        path:
            Absolute or relative path to the target file.

        Returns
        -------
        str
            Full text content of the file.

        Raises
        ------
        FileNotFoundError
            If the path does not exist.
        UnsupportedFileTypeError
            If the file extension is not whitelisted.
        FileTooLargeError
            If the file exceeds :attr:`max_file_size`.
        FileReadError
            For any other I/O error.
        """
        file_path = Path(path).resolve()
        self._validate(file_path)

        content = self._read_with_encoding_cascade(file_path)
        log.info("Read file: %s (%d chars)", file_path, len(content))
        return content

    def is_supported(self, path: str | Path) -> bool:
        """Return ``True`` if the file extension is in the whitelist."""
        return Path(path).suffix.lower() in self._extensions

    @property
    def max_file_size(self) -> int:
        """Maximum allowed file size in bytes."""
        return self._max_size

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------
    def _validate(self, path: Path) -> None:
        """Run all pre-read checks and raise descriptive errors."""
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")

        if not path.is_file():
            raise FileReadError(f"Path is not a regular file: {path}")

        suffix = path.suffix.lower()
        if suffix not in self._extensions:
            raise UnsupportedFileTypeError(
                f"Extension '{suffix}' is not supported.  "
                f"Supported: {sorted(self._extensions)}"
            )

        file_size = os.path.getsize(path)
        if file_size > self._max_size:
            raise FileTooLargeError(
                f"File size {file_size:,} bytes exceeds the "
                f"{self._max_size:,}-byte limit: {path}"
            )

        if self._is_binary(path):
            raise FileReadError(
                f"File appears to be binary, not plain text: {path}"
            )

    def _read_with_encoding_cascade(self, path: Path) -> str:
        """Try encodings in order; return the first successful decode."""
        last_error: Optional[Exception] = None

        for encoding in ENCODING_CASCADE:
            try:
                return path.read_text(encoding=encoding)
            except (UnicodeDecodeError, LookupError) as exc:
                last_error = exc
                log.debug("Encoding '%s' failed for %s – trying next.", encoding, path.name)

        raise FileReadError(
            f"Could not decode '{path.name}' with any known encoding "
            f"({', '.join(ENCODING_CASCADE)}).  Last error: {last_error}"
        )

    @staticmethod
    def _is_binary(path: Path, sample_bytes: int = 1024) -> bool:
        """
        Heuristic binary check: read the first *sample_bytes* and look for
        null bytes or a high ratio of non-printable characters.
        """
        try:
            raw = path.read_bytes()[:sample_bytes]
        except OSError:
            return False

        if b"\x00" in raw:
            return True

        # If > 30 % of bytes are outside printable ASCII range → treat as binary
        non_printable = sum(1 for b in raw if b < 0x09 or (0x0E <= b <= 0x1F) or b >= 0x80)
        return (non_printable / max(len(raw), 1)) > 0.30
