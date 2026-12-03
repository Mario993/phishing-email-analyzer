"""phish_analyzer: triage suspicious e-mails and pull out IOCs."""
from .parser import parse_bytes, parse_file
from .report import analyze

__all__ = ["parse_bytes", "parse_file", "analyze"]
__version__ = "1.0.0"
