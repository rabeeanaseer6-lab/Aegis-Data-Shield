"""
Aegis-Data-Shield
=================
A professional-grade PII Redaction Engine for scanning and masking
Personally Identifiable Information from local files and directories.

Author:  Aegis Security Team
License: MIT
Version: 1.0.0
"""

__version__ = "1.0.0"
__author__  = "Aegis Security Team"
__license__ = "MIT"

from aegis.scanner.pii_scanner      import PIIScanner
from aegis.redactor.pii_redactor    import PIIRedactor
from aegis.file_handler.file_reader import FileReader
from aegis.file_handler.file_writer import FileWriter
from aegis.monitor.folder_monitor   import FolderMonitor

__all__ = [
    "PIIScanner",
    "PIIRedactor",
    "FileReader",
    "FileWriter",
    "FolderMonitor",
]
