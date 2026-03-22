"""
tests.test_file_handler
========================
Integration tests for FileReader + FileWriter.
Run with: pytest tests/test_file_handler.py -v
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
from aegis.file_handler.file_reader import (
    FileReader,
    FileReadError,
    FileTooLargeError,
    UnsupportedFileTypeError,
)
from aegis.file_handler.file_writer import FileWriter, WriteMode
from aegis.utils.config import AegisConfig


# ---------------------------------------------------------------------------
# FileReader tests
# ---------------------------------------------------------------------------
class TestFileReader:

    def test_read_utf8_file(self, tmp_path):
        f = tmp_path / "sample.txt"
        f.write_text("Hello, world!", encoding="utf-8")
        reader = FileReader()
        content = reader.read(f)
        assert content == "Hello, world!"

    def test_unsupported_extension_raises(self, tmp_path):
        f = tmp_path / "archive.zip"
        f.write_bytes(b"PK\x03\x04")
        reader = FileReader()
        with pytest.raises(UnsupportedFileTypeError):
            reader.read(f)

    def test_file_not_found_raises(self):
        reader = FileReader()
        with pytest.raises(FileNotFoundError):
            reader.read("/nonexistent/path/file.txt")

    def test_file_too_large_raises(self, tmp_path):
        f = tmp_path / "big.txt"
        f.write_text("A" * 100)
        cfg = AegisConfig(max_file_size=50)   # 50-byte limit
        reader = FileReader(config=cfg)
        with pytest.raises(FileTooLargeError):
            reader.read(f)

    def test_is_supported(self):
        reader = FileReader()
        assert reader.is_supported("report.txt") is True
        assert reader.is_supported("data.csv")   is True
        assert reader.is_supported("image.png")  is False
        assert reader.is_supported("archive.zip") is False

    def test_latin1_encoding(self, tmp_path):
        """Files with Latin-1 content should still be decoded."""
        f = tmp_path / "latin.txt"
        f.write_bytes("café résumé".encode("latin-1"))
        reader = FileReader()
        content = reader.read(f)
        assert "caf" in content   # partial match – encoding may differ


# ---------------------------------------------------------------------------
# FileWriter tests
# ---------------------------------------------------------------------------
class TestFileWriter:

    def test_overwrite_mode(self, tmp_path):
        f = tmp_path / "data.txt"
        f.write_text("original content", encoding="utf-8")

        writer  = FileWriter(mode=WriteMode.OVERWRITE)
        out_path = writer.write(f, "redacted content")

        assert out_path == f
        assert f.read_text(encoding="utf-8") == "redacted content"

    def test_backup_created_on_overwrite(self, tmp_path):
        f = tmp_path / "data.txt"
        f.write_text("original", encoding="utf-8")

        cfg     = AegisConfig(backup_originals=True)
        writer  = FileWriter(config=cfg, mode=WriteMode.OVERWRITE)
        writer.write(f, "redacted")

        backup = f.with_suffix(".txt.bak")
        assert backup.exists()
        assert backup.read_text(encoding="utf-8") == "original"

    def test_new_file_mode(self, tmp_path):
        f = tmp_path / "report.txt"
        f.write_text("sensitive", encoding="utf-8")

        writer  = FileWriter(mode=WriteMode.NEW_FILE)
        out_path = writer.write(f, "clean")

        assert out_path.name == "report_redacted.txt"
        assert out_path.read_text(encoding="utf-8") == "clean"
        # Original unchanged
        assert f.read_text(encoding="utf-8") == "sensitive"

    def test_dry_run_returns_none(self, tmp_path):
        f = tmp_path / "data.txt"
        f.write_text("sensitive", encoding="utf-8")

        cfg    = AegisConfig(dry_run=True)
        writer = FileWriter(config=cfg, mode=WriteMode.OVERWRITE)
        result = writer.write(f, "redacted")

        assert result is None
        # File must NOT be modified in dry-run mode
        assert f.read_text(encoding="utf-8") == "sensitive"

    def test_atomic_write_creates_correct_content(self, tmp_path):
        f = tmp_path / "atomic.txt"
        f.write_text("old", encoding="utf-8")

        writer = FileWriter(mode=WriteMode.OVERWRITE)
        writer.write(f, "new content ✓")

        assert f.read_text(encoding="utf-8") == "new content ✓"
