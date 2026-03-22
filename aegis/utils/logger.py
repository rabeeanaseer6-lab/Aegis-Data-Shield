"""
aegis.utils.logger
==================
Structured, colour-coded logging for the entire Aegis-Data-Shield suite.
Uses Python's stdlib ``logging`` – zero extra runtime dependencies.

Features
--------
* Rotating file handler  →  logs never grow unbounded.
* Colour-coded console formatter (ANSI).
* Single ``get_logger()`` factory used by every module.
"""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional

from aegis.utils.config import LOG_FILE, LOG_LEVEL


# ---------------------------------------------------------------------------
# ANSI colour palette
# ---------------------------------------------------------------------------
_RESET  = "\033[0m"
_BOLD   = "\033[1m"
_COLOURS = {
    "DEBUG":    "\033[36m",   # Cyan
    "INFO":     "\033[32m",   # Green
    "WARNING":  "\033[33m",   # Yellow
    "ERROR":    "\033[31m",   # Red
    "CRITICAL": "\033[35m",   # Magenta
}


class _ColourFormatter(logging.Formatter):
    """Apply ANSI colour codes to console log records."""

    FMT = "{colour}{bold}[{level:<8}]{reset} {asctime} | {name} | {message}"

    def format(self, record: logging.LogRecord) -> str:  # noqa: A003
        colour = _COLOURS.get(record.levelname, "")
        record.colour = colour
        record.bold   = _BOLD
        record.reset  = _RESET
        record.level  = record.levelname

        formatter = logging.Formatter(
            fmt=self.FMT.format(
                colour=colour,
                bold=_BOLD,
                level="{levelname}",
                reset=_RESET,
                asctime="{asctime}",
                name="{name}",
                message="{message}",
            ),
            datefmt="%Y-%m-%d %H:%M:%S",
            style="{",
        )
        return formatter.format(record)


class _PlainFormatter(logging.Formatter):
    """Plain-text formatter for the rotating log file."""

    def __init__(self) -> None:
        super().__init__(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )


# ---------------------------------------------------------------------------
# Internal registry – one logger instance per name
# ---------------------------------------------------------------------------
_REGISTRY: dict[str, logging.Logger] = {}


def get_logger(
    name: str,
    level: Optional[str] = None,
    log_file: Optional[Path] = None,
) -> logging.Logger:
    """
    Return a fully configured :class:`logging.Logger`.

    Parameters
    ----------
    name:
        Module name (pass ``__name__`` from the calling module).
    level:
        Override the default log level from *config*.
    log_file:
        Override the default rotating log-file path.

    Returns
    -------
    logging.Logger
        Thread-safe, idempotent logger instance.
    """
    if name in _REGISTRY:
        return _REGISTRY[name]

    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, (level or LOG_LEVEL).upper(), logging.INFO))
    logger.propagate = False  # avoid double-logging when root logger is configured

    # ---- Console handler ------------------------------------------------
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(_ColourFormatter())
    logger.addHandler(console_handler)

    # ---- Rotating file handler  (5 MB × 3 backups) ----------------------
    file_path = log_file or LOG_FILE
    file_path.parent.mkdir(parents=True, exist_ok=True)

    file_handler = RotatingFileHandler(
        filename=file_path,
        maxBytes=5 * 1024 * 1024,  # 5 MB
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setFormatter(_PlainFormatter())
    logger.addHandler(file_handler)

    _REGISTRY[name] = logger
    return logger
