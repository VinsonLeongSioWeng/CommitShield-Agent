"""Regression tests for Git diff extraction and review-time privacy filtering."""

from src.tools.git_tools import extract_added_lines_from_diff
from src.tools.privacy_scanner import detect_sensitive_info


def test_extract_added_lines_from_diff_ignores_deleted_lines():
    """Only added lines should be scanned, because deleted secrets are not newly introduced."""
    diff_text = """
diff --git a/README.md b/README.md
index 1111111..2222222 100644
--- a/README.md
+++ b/README.md
@@ -1,2 +1,2 @@
-Old internal IP: 10.110.15.209
+New documentation IP: 192.0.2.10
"""

    added_text = extract_added_lines_from_diff(diff_text)

    assert "10.110.15.209" not in added_text
    assert "192.0.2.10" in added_text


def test_added_documentation_ip_is_low_risk():
    """RFC 5737 documentation IPs in added lines should not raise privacy findings."""
    diff_text = """
diff --git a/README.md b/README.md
index 1111111..2222222 100644
--- a/README.md
+++ b/README.md
@@ -1,2 +1,2 @@
-Old internal IP: 10.110.15.209
+New documentation IP: 192.0.2.10
"""

    added_text = extract_added_lines_from_diff(diff_text)
    scan = detect_sensitive_info(added_text)

    assert scan["finding_count"] == 0
    assert scan["risk_level"] == "low"


def test_git_review_ignores_demo_secrets_in_test_fixtures():
    """Synthetic fixture secrets should not block commits when they live in test fixtures."""
    diff_text = """
diff --git a/tests/test_privacy_scanner.py b/tests/test_privacy_scanner.py
index 1111111..2222222 100644
--- a/tests/test_privacy_scanner.py
+++ b/tests/test_privacy_scanner.py
@@ -1,3 +1,3 @@
+text = "email=user@example.com token=sk-test-demo-not-a-real-key-abcdefghijklmnopqrstuvwxyz123456"
+text = "Backend server is 10.0.0.5"
"""

    added_text = extract_added_lines_from_diff(diff_text)
    scan = detect_sensitive_info(added_text)

    assert scan["finding_count"] == 0
    assert scan["risk_level"] == "low"


def test_git_review_still_detects_real_secret_in_source_code():
    """Production-looking secrets in source additions must still be reported as high risk."""
    diff_text = """
diff --git a/src/app.py b/src/app.py
index 1111111..2222222 100644
--- a/src/app.py
+++ b/src/app.py
@@ -1,3 +1,3 @@
+API_KEY=sk-realisticproductionsecretabcdefghijklmnopqrstuvwxyz123456
"""

    added_text = extract_added_lines_from_diff(diff_text)
    scan = detect_sensitive_info(added_text)

    assert scan["finding_count"] > 0
    assert scan["risk_level"] == "high"
