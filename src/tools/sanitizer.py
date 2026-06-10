from collections import Counter
from typing import Dict, Any, List, Optional

from src.tools.privacy_scanner import detect_sensitive_info


SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
}


def _calculate_risk_level(findings: List[Dict[str, Any]]) -> str:
    if not findings:
        return "low"

    max_score = max(SEVERITY_RANK.get(item.get("severity", "low"), 1) for item in findings)

    if max_score >= 3:
        return "high"
    if max_score == 2:
        return "medium"
    return "low"


def sanitize_text(text: str, findings: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    if findings is None:
        scan_result = detect_sensitive_info(text)
        findings = scan_result["findings"]
        risk_level = scan_result["risk_level"]
    else:
        risk_level = _calculate_risk_level(findings)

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