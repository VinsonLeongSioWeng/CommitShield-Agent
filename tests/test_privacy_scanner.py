"""Regression tests for privacy scanning and redaction behavior."""

from src.tools.privacy_scanner import detect_sensitive_info
from src.tools.sanitizer import sanitize_text


def test_detect_email_and_token():
    """Mixed medium- and high-severity findings should produce a high-risk result."""
    text = "email=user@example.com token=sk-test-demo-not-a-real-key-abcdefghijklmnopqrstuvwxyz123456"
    result = detect_sensitive_info(text)

    types = {item["type"] for item in result["findings"]}

    assert "EMAIL" in types
    assert result["risk_level"] == "high"


def test_sanitize_email():
    """Sanitization should redact the email and remove the original value from output."""
    text = "Contact me at user@example.com"
    scan = detect_sensitive_info(text)
    sanitized = sanitize_text(text, scan["findings"])

    assert "[REDACTED_EMAIL]" in sanitized["sanitized_text"]
    assert "user@example.com" not in sanitized["sanitized_text"]


def test_ignore_documentation_ip():
    """Documentation example IP ranges should be ignored to avoid false positives."""
    text = "Use 192.0.2.10 as a documentation example IP."
    result = detect_sensitive_info(text)

    types = {item["type"] for item in result["findings"]}

    assert "IP_ADDRESS" not in types
    assert result["risk_level"] == "low"


def test_detect_private_ip():
    """Non-documentation IPv4 addresses should be detected as medium-risk findings."""
    text = "Backend server is 10.0.0.5"
    result = detect_sensitive_info(text)

    types = {item["type"] for item in result["findings"]}

    assert "IP_ADDRESS" in types
    assert result["risk_level"] == "medium"
