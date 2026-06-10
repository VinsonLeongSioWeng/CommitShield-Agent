"""Pattern-based sensitive information detection for text and Git diffs."""

import ipaddress
import re
from typing import Dict, List, Any

SEVERITY_SCORE = {
    "low": 1,
    "medium": 2,
    "high": 3,
}

DOCUMENTATION_IP_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]

PATTERNS = [
    {
        "type": "AUTH_HEADER",
        "regex": r"(?i)\bAuthorization\s*:\s*(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+",
        "severity": "high",
        "redaction": "[REDACTED_AUTH_HEADER]",
    },
    {
        "type": "DATABASE_URL",
        "regex": r"(?i)\b(?:mysql|postgresql|postgres|mongodb|redis)://[^\s'\"`]+",
        "severity": "high",
        "redaction": "[REDACTED_DATABASE_URL]",
    },
    {
        "type": "OPENAI_TOKEN",
        "regex": r"\bsk-[A-Za-z0-9_-]{20,}\b",
        "severity": "high",
        "redaction": "[REDACTED_TOKEN]",
    },
    {
        "type": "GITHUB_TOKEN",
        "regex": r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b",
        "severity": "high",
        "redaction": "[REDACTED_TOKEN]",
    },
    {
        "type": "JWT_TOKEN",
        "regex": r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
        "severity": "high",
        "redaction": "[REDACTED_JWT]",
    },
    {
        "type": "PASSWORD",
        "regex": r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*['\"]?[^'\"\s]+",
        "severity": "high",
        "redaction": "[REDACTED_PASSWORD]",
    },
    {
        "type": "SECRET_KEY",
        "regex": r"(?i)\b(?:secret|secret_key|api_key|access_key|token)\s*[:=]\s*['\"]?[^'\"\s]+",
        "severity": "high",
        "redaction": "[REDACTED_SECRET]",
    },
    {
        "type": "EMAIL",
        "regex": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "severity": "medium",
        "redaction": "[REDACTED_EMAIL]",
    },
    {
        "type": "IP_ADDRESS",
        "regex": r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
        "severity": "medium",
        "redaction": "[REDACTED_IP]",
    },
    {
        "type": "WINDOWS_LOCAL_PATH",
        "regex": r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\?)+",
        "severity": "medium",
        "redaction": "[REDACTED_LOCAL_PATH]",
    },
    {
        "type": "UNIX_LOCAL_PATH",
        "regex": r"(?<!\w)/(?:home|Users|var|etc|tmp|mnt|opt)/[^\s'\"`]+",
        "severity": "medium",
        "redaction": "[REDACTED_LOCAL_PATH]",
    },
    {
        "type": "ENV_FILE_REFERENCE",
        "regex": r"(?i)(^|[\/\\\s])\.env(\.|$|[\/\\\s])?",
        "severity": "high",
        "redaction": "[REDACTED_ENV_FILE]",
    },
]


def mask_preview(value: str) -> str:
    """Return a short masked preview that is useful in reports without exposing secrets."""
    value = value.strip()
    if len(value) <= 8:
        return "***"
    return value[:4] + "***" + value[-4:]


def _is_documentation_ip(value: str) -> bool:
    """Return whether an IP address belongs to RFC 5737 documentation ranges."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False

    return any(ip in network for network in DOCUMENTATION_IP_NETWORKS)


def _should_ignore_finding(finding_type: str, raw_value: str) -> bool:
    """Filter out scanner matches that are known to be safe examples."""
    if finding_type == "IP_ADDRESS" and _is_documentation_ip(raw_value):
        return True

    return False


def _dedupe_overlaps(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Keep the highest-priority non-overlapping findings for stable redaction."""
    sorted_findings = sorted(
        findings,
        key=lambda item: (
            item["start"],
            -SEVERITY_SCORE.get(item["severity"], 0),
            -(item["end"] - item["start"]),
        ),
    )

    selected = []
    occupied = []

    for finding in sorted_findings:
        start = finding["start"]
        end = finding["end"]
        overlaps = any(not (end <= a or start >= b) for a, b in occupied)

        if not overlaps:
            selected.append(finding)
            occupied.append((start, end))

    return sorted(selected, key=lambda item: item["start"])


def detect_sensitive_info(text: str) -> Dict[str, Any]:
    """Detect supported sensitive-data patterns and return findings with risk metadata."""
    findings = []

    for pattern in PATTERNS:
        for match in re.finditer(pattern["regex"], text):
            raw_value = match.group(0)

            if _should_ignore_finding(pattern["type"], raw_value):
                continue

            findings.append(
                {
                    "type": pattern["type"],
                    "value_preview": mask_preview(raw_value),
                    "start": match.start(),
                    "end": match.end(),
                    "severity": pattern["severity"],
                    "redaction": pattern["redaction"],
                }
            )

    findings = _dedupe_overlaps(findings)

    max_score = 0
    for item in findings:
        max_score = max(max_score, SEVERITY_SCORE[item["severity"]])

    if max_score >= 3:
        risk_level = "high"
    elif max_score == 2:
        risk_level = "medium"
    elif max_score == 1:
        risk_level = "low"
    else:
        risk_level = "low"

    return {
        "findings": findings,
        "finding_count": len(findings),
        "risk_level": risk_level,
    }
