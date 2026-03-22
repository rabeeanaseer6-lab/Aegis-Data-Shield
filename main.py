#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║            🛡  AEGIS-DATA-SHIELD  v1.0.0                        ║
║          Professional PII Redaction Engine                       ║
╚══════════════════════════════════════════════════════════════════╝

CLI entry point.  Run with --help for full usage.

Modes
-----
  scan      –  Scan file(s) / directory and report PII without redacting.
  redact    –  Scan + redact file(s) / directory.
  monitor   –  Watch a directory in real time (watchdog).

Examples
--------
  # Scan a single file
  python main.py scan sample_data/test_document.txt

  # Redact a directory recursively (backup originals, write new files)
  python main.py redact sample_data/ --recursive --mode new_file

  # Real-time folder monitoring
  python main.py monitor sample_data/ --recursive

  # Dry-run (no writes, just show what would be redacted)
  python main.py redact sample_data/ --dry-run
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List

# ---------------------------------------------------------------------------
# Ensure project root is on sys.path when run directly
# ---------------------------------------------------------------------------
sys.path.insert(0, str(Path(__file__).resolve().parent))

from aegis.file_handler.file_reader import FileReader, FileReadError, UnsupportedFileTypeError
from aegis.file_handler.file_writer import FileWriter, WriteMode
from aegis.redactor.pii_redactor    import PIIRedactor, RedactionStrategy
from aegis.scanner.pii_scanner      import PIIScanner
from aegis.utils.config             import AegisConfig, SUPPORTED_EXTENSIONS
from aegis.utils.logger             import get_logger
from aegis.utils.reporter           import ScanReport

log = get_logger(__name__)


# ============================================================================
# Pipeline helpers
# ============================================================================

def _collect_files(target: Path, recursive: bool, reader: FileReader) -> List[Path]:
    """Return all supported files under *target*."""
    if target.is_file():
        return [target] if reader.is_supported(target) else []

    glob_fn = target.rglob if recursive else target.glob
    return [
        p for p in glob_fn("*")
        if p.is_file() and reader.is_supported(p)
    ]


def _run_scan(
    target:    Path,
    recursive: bool,
    cfg:       AegisConfig,
) -> ScanReport:
    """Scan-only pipeline (no writes)."""
    scanner = PIIScanner(cfg)
    reader  = FileReader(cfg)
    report  = ScanReport()

    files = _collect_files(target, recursive, reader)
    if not files:
        print("  No supported files found.")
        return report

    for path in files:
        try:
            content = reader.read(path)
            matches = scanner.scan(content)
            breakdown = {}
            for m in matches:
                breakdown[m.pii_type] = breakdown.get(m.pii_type, 0) + 1

            report.add_file(str(path), breakdown)

            if matches:
                print(f"\n  ⚠️   {path.name}  →  {len(matches)} PII match(es)")
                for m in matches:
                    print(f"       {m}")
            else:
                print(f"  ✅  {path.name}  →  Clean")

        except (FileReadError, UnsupportedFileTypeError) as exc:
            log.warning("Skipping '%s': %s", path, exc)
            report.add_file(str(path), {}, error=str(exc))

    return report


def _run_redact(
    target:    Path,
    recursive: bool,
    mode:      str,
    strategy:  str,
    cfg:       AegisConfig,
) -> ScanReport:
    """Full scan + redact pipeline."""
    scanner  = PIIScanner(cfg)
    redactor = PIIRedactor(cfg, strategy=strategy)
    reader   = FileReader(cfg)
    writer   = FileWriter(cfg, mode=mode)
    report   = ScanReport()

    files = _collect_files(target, recursive, reader)
    if not files:
        print("  No supported files found.")
        return report

    for path in files:
        try:
            content = reader.read(path)
            matches = scanner.scan(content)

            if not matches:
                print(f"  ✅  {path.name}  →  Clean (no changes)")
                report.add_file(str(path), {})
                continue

            result      = redactor.redact(content, matches)
            output_path = writer.write(path, result.redacted_text)

            print(
                f"  🛡  {path.name}  →  "
                f"{result.total_redactions} item(s) redacted"
                + (f"  →  {output_path.name}" if output_path else " [dry-run]")
            )
            report.add_file(str(path), result.stats, output_path=str(output_path))

        except (FileReadError, UnsupportedFileTypeError) as exc:
            log.warning("Skipping '%s': %s", path, exc)
            report.add_file(str(path), {}, error=str(exc))

    return report


# ============================================================================
# CLI argument parser
# ============================================================================

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="🛡  Aegis-Data-Shield  |  Professional PII Redaction Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # ---- scan ---------------------------------------------------------------
    scan_p = sub.add_parser("scan", help="Scan for PII without modifying files")
    scan_p.add_argument("target", type=Path, help="File or directory to scan")
    scan_p.add_argument("-r", "--recursive", action="store_true", default=True,
                        help="Scan sub-directories (default: true)")
    scan_p.add_argument("--no-spacy", action="store_true",
                        help="Disable spaCy NER (regex only)")
    scan_p.add_argument("--report", type=Path, default=None,
                        help="Write JSON report to this path")

    # ---- redact -------------------------------------------------------------
    red_p = sub.add_parser("redact", help="Scan and redact PII from files")
    red_p.add_argument("target", type=Path, help="File or directory to redact")
    red_p.add_argument("-r", "--recursive", action="store_true", default=True)
    red_p.add_argument(
        "--mode", choices=["overwrite", "new_file", "dry_run"],
        default="new_file",
        help="Write mode (default: new_file)",
    )
    red_p.add_argument(
        "--strategy", choices=["token", "hash", "mask", "partial"],
        default="token",
        help="Redaction strategy (default: token)",
    )
    red_p.add_argument("--no-backup", action="store_true",
                       help="Skip .bak backups when overwriting")
    red_p.add_argument("--no-spacy", action="store_true",
                       help="Disable spaCy NER")
    red_p.add_argument("--dry-run", action="store_true",
                       help="Preview redactions without writing files")
    red_p.add_argument("--report", type=Path, default=None,
                       help="Write JSON report to this path")

    # ---- monitor ------------------------------------------------------------
    mon_p = sub.add_parser("monitor", help="Real-time folder monitoring")
    mon_p.add_argument("watch_dir", type=Path, help="Directory to watch")
    mon_p.add_argument("-r", "--recursive", action="store_true", default=True)
    mon_p.add_argument(
        "--mode", choices=["overwrite", "new_file", "dry_run"],
        default="overwrite",
    )
    mon_p.add_argument("--workers", type=int, default=4,
                       help="Pipeline worker threads (default: 4)")

    return parser


# ============================================================================
# Main
# ============================================================================

def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args   = parser.parse_args(argv)

    _print_banner()

    # ------------------------------------------------------------------
    # Build config
    # ------------------------------------------------------------------
    cfg_kwargs: dict = {}
    if hasattr(args, "no_spacy") and args.no_spacy:
        cfg_kwargs["enable_spacy"] = False
    if hasattr(args, "no_backup") and args.no_backup:
        cfg_kwargs["backup_originals"] = False
    if hasattr(args, "dry_run") and args.dry_run:
        cfg_kwargs["dry_run"] = True

    cfg = AegisConfig(**cfg_kwargs)

    # ------------------------------------------------------------------
    # Dispatch command
    # ------------------------------------------------------------------
    if args.command == "scan":
        target = Path(args.target).resolve()
        if not target.exists():
            print(f"  ❌  Path not found: {target}")
            return 1

        print(f"  Scanning: {target}\n")
        report = _run_scan(target, args.recursive, cfg)
        report.print_summary()

        if args.report:
            report.save(args.report)
            print(f"  📄  Report saved: {args.report}")

    elif args.command == "redact":
        target = Path(args.target).resolve()
        if not target.exists():
            print(f"  ❌  Path not found: {target}")
            return 1

        print(f"  Redacting: {target}\n")
        report = _run_redact(
            target,
            recursive=args.recursive,
            mode=args.mode,
            strategy=args.strategy,
            cfg=cfg,
        )
        report.print_summary()

        if args.report:
            report.save(args.report)
            print(f"  📄  Report saved: {args.report}")

    elif args.command == "monitor":
        watch_dir = Path(args.watch_dir).resolve()
        if not watch_dir.is_dir():
            print(f"  ❌  Directory not found: {watch_dir}")
            return 1

        try:
            from aegis.monitor.folder_monitor import FolderMonitor
        except ImportError as exc:
            print(f"  ❌  {exc}")
            return 1

        monitor = FolderMonitor(
            watch_dir=watch_dir,
            config=cfg,
            write_mode=args.mode,
            recursive=args.recursive,
            max_workers=args.workers,
        )
        monitor.start()  # blocks until Ctrl-C

    return 0


def _print_banner() -> None:
    print(
        "\n"
        "  ╔══════════════════════════════════════════════════════╗\n"
        "  ║        🛡  AEGIS-DATA-SHIELD  v1.0.0                ║\n"
        "  ║       Professional PII Redaction Engine             ║\n"
        "  ╚══════════════════════════════════════════════════════╝\n"
    )


if __name__ == "__main__":
    sys.exit(main())
