"""pony — Zero-dependency prompt-injection scanner for docs, HTML, and URLs."""

from .models import Finding, Report, Severity
from .scanner import sanitize_text, scan_file, scan_path, scan_text, scan_url

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "Finding",
    "Report",
    "Severity",
    "sanitize_text",
    "scan_file",
    "scan_path",
    "scan_text",
    "scan_url",
]
