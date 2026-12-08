"""nox-shield — local, offline, defensive security audit for Python code.

No cloud, no API key, no code leaves the machine. A second pass
validator discards likely false positives, and nothing is auto-fixed:
a human approves every change.
"""
from .scanner import RULES, Finding, scan_file, scan_path
from .validator import validate
from .report import to_json, to_markdown

__version__ = "0.1.0"
__all__ = ["RULES", "Finding", "scan_file", "scan_path", "validate", "to_json", "to_markdown", "__version__"]
