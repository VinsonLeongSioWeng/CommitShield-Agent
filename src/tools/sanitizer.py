from collections import Counter
from typing import Dict, Any, List, Optional

from src.tools.privacy_scanner import detect_sensitive_info


def sanitize_text(text: str, findings: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    if findings is None:
        scan_result = detect_sensitive_info(text)
        findings = scan_result["findings"]
        risk_level = scan_result["risk_level"]
    else:
        risk_level = "low"

    sanitized = text

    for item in sorted(findings, key=lambda x: x["start"], reverse=True):
        sanitized = sanitized[: item["start"]] + item["redaction"] + sanitized[item["end"] :]

    summary = Counter(item["type"] for item in findings)

    return {
        "sanitized_text": sanitized,
        "redaction_summary": dict(summary),
        "risk_level": risk_level,
        "finding_count": len(findings),
    }
