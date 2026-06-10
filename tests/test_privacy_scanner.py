from src.tools.privacy_scanner import detect_sensitive_info
from src.tools.sanitizer import sanitize_text


def test_detect_email_and_token():
    text = "email=user@example.com token=sk-test-abcdefghijklmnopqrstuvwxyz123456"
    result = detect_sensitive_info(text)

    types = {item["type"] for item in result["findings"]}

    assert "EMAIL" in types
    assert result["risk_level"] == "high"


def test_sanitize_email():
    text = "Contact me at user@example.com"
    scan = detect_sensitive_info(text)
    sanitized = sanitize_text(text, scan["findings"])

    assert "[REDACTED_EMAIL]" in sanitized["sanitized_text"]
    assert "user@example.com" not in sanitized["sanitized_text"]
