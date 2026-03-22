"""
aegis.monitor.folder_monitor
==============================
Real-time directory surveillance using the ``watchdog`` library.

When a new or modified file is detected in the watched directory the full
Aegis pipeline (read → scan → redact → write) is triggered automatically.

Architecture
------------
``FolderMonitor``           – Public facade; owns the watchdog ``Observer``.
``_AegisEventHandler``      – ``watchdog.FileSystemEventHandler`` subclass;
                              dispatches events to the pipeline.
``_PipelineRunner``         – Thread-safe pipeline executor; each file is
                              processed in an isolated thread from a pool so
                              one slow file cannot block the monitor.

Usage
-----
>>> monitor = FolderMonitor("/data/inbox")
>>> monitor.start()         # blocks; Ctrl-C to stop
# or non-blocking:
>>> monitor.start_async()
>>> ...
>>> monitor.stop()
"""

from __future__ import annotations

import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Optional

try:
    from watchdog.events import FileSystemEvent, FileSystemEventHandler
    from watchdog.observers import Observer
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False
    # Provide dummy base class so the module can still be imported
    class FileSystemEventHandler:  # type: ignore[no-redef]
        pass

from aegis.file_handler.file_reader import FileReader, FileReadError
from aegis.file_handler.file_writer import FileWriter, WriteMode
from aegis.redactor.pii_redactor    import PIIRedactor
from aegis.scanner.pii_scanner      import PIIScanner
from aegis.utils.config             import AegisConfig
from aegis.utils.logger             import get_logger

log = get_logger(__name__)


# ---------------------------------------------------------------------------
# Event handler
# ---------------------------------------------------------------------------
class _AegisEventHandler(FileSystemEventHandler):
    """
    Watchdog event handler that feeds new/modified files into the Aegis pipeline.
    """

    def __init__(
        self,
        runner:       "_PipelineRunner",
        reader:       FileReader,
    ) -> None:
        super().__init__()
        self._runner = runner
        self._reader = reader
        # Track in-flight files to prevent double-processing rapid events
        self._in_progress: set[str] = set()
        self._lock = threading.Lock()

    # watchdog dispatches to on_created / on_modified
    def on_created(self, event: "FileSystemEvent") -> None:  # type: ignore[override]
        if not event.is_directory:
            self._enqueue(event.src_path)

    def on_modified(self, event: "FileSystemEvent") -> None:  # type: ignore[override]
        if not event.is_directory:
            self._enqueue(event.src_path)

    def _enqueue(self, path: str) -> None:
        """Guard against duplicate events then hand off to the pipeline."""
        if not self._reader.is_supported(path):
            log.debug("Skipping unsupported file: %s", path)
            return

        with self._lock:
            if path in self._in_progress:
                log.debug("Already processing: %s – skipped.", path)
                return
            self._in_progress.add(path)

        def _done_callback(fut: object) -> None:
            with self._lock:
                self._in_progress.discard(path)

        future = self._runner.submit(path)
        if hasattr(future, "add_done_callback"):
            future.add_done_callback(_done_callback)


# ---------------------------------------------------------------------------
# Pipeline runner
# ---------------------------------------------------------------------------
class _PipelineRunner:
    """
    Thread-pool-backed pipeline executor.

    Each call to :meth:`submit` spins up a worker from the pool, runs
    read → scan → redact → write, and returns a ``Future``.
    """

    def __init__(
        self,
        scanner:    PIIScanner,
        redactor:   PIIRedactor,
        reader:     FileReader,
        writer:     FileWriter,
        on_redacted: Optional[Callable[[str, int], None]] = None,
        max_workers: int = 4,
    ) -> None:
        self._scanner     = scanner
        self._redactor    = redactor
        self._reader      = reader
        self._writer      = writer
        self._on_redacted = on_redacted
        self._pool        = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="aegis")

    def submit(self, path: str):  # noqa: ANN201
        """Submit a file for async processing; return a concurrent Future."""
        return self._pool.submit(self._process, path)

    def shutdown(self, wait: bool = True) -> None:
        self._pool.shutdown(wait=wait)

    def _process(self, path: str) -> None:
        """Full redaction pipeline for a single file (runs in a worker thread)."""
        log.info("▶  Processing: %s", path)
        try:
            # 1 – read
            content = self._reader.read(path)

            # 2 – scan
            matches = self._scanner.scan(content)

            if not matches:
                log.info("✅ Clean file (no PII): %s", path)
                return

            log.warning("⚠️  %d PII match(es) detected in: %s", len(matches), path)

            # 3 – redact
            result = self._redactor.redact(content, matches)

            # 4 – write
            output_path = self._writer.write(path, result.redacted_text)

            # 5 – optional user callback
            if self._on_redacted:
                self._on_redacted(str(output_path or path), result.total_redactions)

            log.info(
                "🛡  Redacted %d item(s) → %s",
                result.total_redactions,
                output_path or path,
            )

        except FileReadError as exc:
            log.error("Read error for '%s': %s", path, exc)
        except Exception as exc:  # noqa: BLE001
            log.exception("Unexpected error processing '%s': %s", path, exc)


# ---------------------------------------------------------------------------
# Public facade
# ---------------------------------------------------------------------------
class FolderMonitor:
    """
    Real-time folder monitor that triggers the Aegis redaction pipeline on
    file creation / modification events.

    Parameters
    ----------
    watch_dir:
        Directory to surveil (recursive by default).
    config:
        Runtime configuration.
    write_mode:
        How redacted files are persisted (``"overwrite"`` | ``"new_file"``
        | ``"dry_run"``).
    recursive:
        Watch sub-directories as well.  Default ``True``.
    max_workers:
        Worker threads in the pipeline pool.
    on_redacted:
        Optional callback ``(output_path: str, count: int) → None`` invoked
        after each successful redaction.

    Raises
    ------
    ImportError
        If ``watchdog`` is not installed.
    NotADirectoryError
        If *watch_dir* does not exist or is not a directory.

    Example
    -------
    >>> def alert(path, count):
    ...     print(f"Redacted {count} item(s) in {path}")
    >>>
    >>> monitor = FolderMonitor("/data/inbox", on_redacted=alert)
    >>> monitor.start()   # blocks – press Ctrl-C to stop
    """

    def __init__(
        self,
        watch_dir:   str | Path,
        config:      Optional[AegisConfig]              = None,
        write_mode:  str                                = WriteMode.OVERWRITE,
        recursive:   bool                               = True,
        max_workers: int                                = 4,
        on_redacted: Optional[Callable[[str, int], None]] = None,
    ) -> None:
        if not WATCHDOG_AVAILABLE:
            raise ImportError(
                "watchdog is required for FolderMonitor. "
                "Install it with: pip install watchdog"
            )

        self._watch_dir = Path(watch_dir).resolve()
        if not self._watch_dir.is_dir():
            raise NotADirectoryError(
                f"Watch directory does not exist: {self._watch_dir}"
            )

        self._cfg       = config or AegisConfig()
        self._recursive = recursive

        # Build pipeline components
        scanner  = PIIScanner(self._cfg)
        redactor = PIIRedactor(self._cfg)
        reader   = FileReader(self._cfg)
        writer   = FileWriter(self._cfg, mode=write_mode)

        self._runner = _PipelineRunner(
            scanner=scanner,
            redactor=redactor,
            reader=reader,
            writer=writer,
            on_redacted=on_redacted,
            max_workers=max_workers,
        )
        self._handler  = _AegisEventHandler(self._runner, reader)
        self._observer = Observer()
        self._observer.schedule(
            self._handler,
            str(self._watch_dir),
            recursive=self._recursive,
        )

    # ------------------------------------------------------------------
    # Public control methods
    # ------------------------------------------------------------------
    def start(self) -> None:
        """
        Start monitoring and **block** until Ctrl-C or SIGTERM.
        Registers signal handlers for clean shutdown.
        """
        self._register_signals()
        self._observer.start()
        log.info(
            "🔍 Aegis Monitor started – watching: %s (recursive=%s)",
            self._watch_dir,
            self._recursive,
        )
        print(f"\n  🛡  Aegis-Data-Shield  |  Monitoring: {self._watch_dir}")
        print("  Press Ctrl-C to stop.\n")
        try:
            while self._observer.is_alive():
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop()

    def start_async(self) -> None:
        """Start monitoring in the background (non-blocking)."""
        self._observer.start()
        log.info(
            "🔍 Aegis Monitor started (async) – watching: %s",
            self._watch_dir,
        )

    def stop(self) -> None:
        """Gracefully shut down the observer and drain the thread pool."""
        log.info("Stopping Aegis Monitor…")
        self._observer.stop()
        self._observer.join(timeout=10)
        self._runner.shutdown(wait=True)
        log.info("Aegis Monitor stopped.")

    @property
    def is_running(self) -> bool:
        """``True`` if the watchdog observer is alive."""
        return self._observer.is_alive()

    @property
    def watch_directory(self) -> Path:
        return self._watch_dir

    # ------------------------------------------------------------------
    # Signal handling
    # ------------------------------------------------------------------
    def _register_signals(self) -> None:
        """Intercept SIGTERM / SIGINT for clean shutdown."""
        def _handler(signum: int, frame: object) -> None:
            log.info("Received signal %d – shutting down.", signum)
            self.stop()
            sys.exit(0)

        signal.signal(signal.SIGINT,  _handler)
        signal.signal(signal.SIGTERM, _handler)
