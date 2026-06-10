"""File-level privacy scanning helpers."""

from pathlib import Path
from typing import Dict, Any

from src.tools.privacy_scanner import detect_sensitive_info
from src.tools.sanitizer import sanitize_text


MAX_FILE_SIZE = 1024 * 1024


def scan_file(file_path: str) -> Dict[str, Any]:
    """Read, scan, and sanitize a local text file within the configured size limit."""
    path = Path(file_path).expanduser().resolve()

    if not path.exists():
        return {
            "success": False,
            "error": f"File does not exist: {path}",
        }

    if not path.is_file():
        return {
            "success": False,
            "error": f"Not a file: {path}",
        }

    if path.stat().st_size > MAX_FILE_SIZE:
        return {
            "success": False,
            "error": "File is too large. Limit is 1MB.",
        }

    text = path.read_text(encoding="utf-8", errors="replace")
    scan_result = detect_sensitive_info(text)
    sanitized_result = sanitize_text(text, scan_result["findings"])

    return {
        "success": True,
        "file_path": str(path),
        "file_suffix": path.suffix,
        "risk_level": scan_result["risk_level"],
        "findings": scan_result["findings"],
        "finding_count": scan_result["finding_count"],
        "sanitized_text": sanitized_result["sanitized_text"],
        "redaction_summary": sanitized_result["redaction_summary"],
    }
