"""Git inspection and pre-commit risk review utilities."""

import re
import subprocess
from pathlib import Path
from typing import Dict, Any, List, Optional

from src.tools.privacy_scanner import detect_sensitive_info
from src.tools.sanitizer import sanitize_text
from src.tools.llm_commit import generate_commit_message_with_bailian


RISKY_FILE_KEYWORDS = [
    ".env",
    "secret",
    "secrets",
    "credential",
    "credentials",
    "config",
    "settings",
    "token",
    "key",
]

DEMO_SECRET_MARKER = "commitshield: allow-demo-secret"

DEMO_PLACEHOLDER_VALUES = [
    "sk-test-demo",
    "sk-test-demo-not-a-real-key",
    "user@example.com",
    "demo.user@example.com",
    "your-bailian-api-key",
]

DEMO_FIXTURE_PATH_PREFIXES = [
    "tests/",
    "examples/",
]

DEMO_FIXTURE_FILES = {
    "check_mcp_client.py",
}


def _run_git(repo_path: str, args: List[str]) -> Dict[str, Any]:
    """Run a Git command in the target repository and normalize the subprocess result."""
    repo = Path(repo_path).expanduser().resolve()

    try:
        completed = subprocess.run(
            ["git"] + args,
            cwd=repo,
            text=True,
            capture_output=True,
            timeout=20,
            encoding="utf-8",
            errors="replace",
        )

        return {
            "success": completed.returncode == 0,
            "stdout": completed.stdout or "",
            "stderr": completed.stderr or "",
            "exit_code": completed.returncode,
        }

    except Exception as exc:
        return {
            "success": False,
            "stdout": "",
            "stderr": str(exc),
            "exit_code": -1,
        }


def _normalize_repo_path(path: str) -> str:
    """Normalize Git paths to POSIX-style separators for stable matching."""
    return path.replace("\\", "/").strip()


def _is_risky_file(path: str) -> bool:
    """Return whether a path name suggests that it may contain sensitive configuration."""
    lowered = _normalize_repo_path(path).lower()
    return any(keyword in lowered for keyword in RISKY_FILE_KEYWORDS)


def _is_demo_fixture_path(path: str) -> bool:
    """Return whether a path is allowed to contain intentionally synthetic fixture data."""
    normalized = _normalize_repo_path(path)

    if normalized in DEMO_FIXTURE_FILES:
        return True

    return any(normalized.startswith(prefix) for prefix in DEMO_FIXTURE_PATH_PREFIXES)


def _looks_like_ip_address(text: str) -> bool:
    """Return whether a text fragment contains an IPv4 address."""
    return bool(
        re.search(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
            text,
        )
    )


def _should_skip_git_review_added_line(file_path: str, added_line: str) -> bool:
    """
    Ignore known synthetic demo fixtures in Git review.

    This does NOT disable scanner behavior globally. It only prevents the
    pre-commit review from blocking commits because of intentional fake data
    used in tests, examples, or MCP demo client code.
    """
    normalized_path = _normalize_repo_path(file_path)
    lowered_line = added_line.lower()

    if DEMO_SECRET_MARKER in lowered_line:
        return True

    if any(value in added_line for value in DEMO_PLACEHOLDER_VALUES):
        return True

    if _is_demo_fixture_path(normalized_path) and _looks_like_ip_address(added_line):
        return True

    return False


def get_git_status(repo_path: str) -> Dict[str, Any]:
    """Return normalized branch, change, and risky-file status for a Git repository."""
    result = _run_git(repo_path, ["status", "--porcelain=v1", "-b"])

    if not result["success"]:
        return {
            "success": False,
            "error": result["stderr"],
        }

    lines = result["stdout"].splitlines()
    branch = "unknown"
    changed_files = []
    staged_files = []
    unstaged_files = []
    untracked_files = []

    for line in lines:
        if line.startswith("## "):
            branch = line[3:].split("...")[0].strip()
            continue

        if len(line) < 4:
            continue

        status = line[:2]
        file_path = line[3:].strip()

        changed_files.append(file_path)

        if status == "??":
            untracked_files.append(file_path)
        else:
            if status[0] != " ":
                staged_files.append(file_path)
            if status[1] != " ":
                unstaged_files.append(file_path)

    risky_files = [file for file in changed_files if _is_risky_file(file)]

    return {
        "success": True,
        "branch": branch,
        "changed_files": changed_files,
        "staged_files": staged_files,
        "unstaged_files": unstaged_files,
        "untracked_files": untracked_files,
        "risky_files": risky_files,
        "has_untracked_files": len(untracked_files) > 0,
    }


def get_git_diff(repo_path: str, staged_only: bool = False) -> Dict[str, Any]:
    """Return the current Git diff plus a compact added/deleted line summary."""
    args = ["diff", "--cached"] if staged_only else ["diff"]
    result = _run_git(repo_path, args)

    if not result["success"]:
        return {
            "success": False,
            "error": result["stderr"],
        }

    diff = result.get("stdout") or ""

    added_lines = sum(
        1 for line in diff.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )
    deleted_lines = sum(
        1 for line in diff.splitlines()
        if line.startswith("-") and not line.startswith("---")
    )

    return {
        "success": True,
        "diff": diff[:120000],
        "diff_truncated": len(diff) > 120000,
        "added_lines": added_lines,
        "deleted_lines": deleted_lines,
    }


def extract_added_lines_from_diff(diff_text: str) -> str:
    """Extract added diff lines while skipping metadata and known demo fixture values."""
    added_lines = []
    current_file = ""

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[len("+++ b/") :].strip()
            continue

        if line.startswith("+++ /dev/null"):
            current_file = ""
            continue

        if line.startswith("diff --git "):
            parts = line.split()
            if len(parts) >= 4 and parts[3].startswith("b/"):
                current_file = parts[3][2:]
            continue

        if line.startswith("+++") or line.startswith("---"):
            continue

        if line.startswith("+"):
            added_line = line[1:]

            if _should_skip_git_review_added_line(current_file, added_line):
                continue

            added_lines.append(added_line)

    return "\n".join(added_lines)


def suggest_commit_message(status: Dict[str, Any], risk_level: str) -> str:
    """Suggest a deterministic Conventional Commit message from status and risk signals."""
    changed_files = status.get("changed_files", [])

    if risk_level == "high":
        return "fix(security): prevent sensitive data from being committed"

    if any(file.startswith("README") or file.endswith(".md") for file in changed_files):
        return "docs: update project documentation"

    if any(file.startswith("tests/") for file in changed_files):
        return "test: add commitshield validation tests"

    if any(file.startswith("src/tools/") for file in changed_files):
        return "feat(tools): add privacy and git review utilities"

    if any(file.startswith("src/mcp_server.py") for file in changed_files):
        return "feat(mcp): expose commitshield tools through MCP"

    return "chore: update commitshield agent implementation"


def review_repo(
    repo_path: str,
    run_tests_result: Optional[Dict[str, Any]] = None,
    use_llm_commit: bool = False,
) -> Dict[str, Any]:
    """Assemble a pre-commit privacy, diff, test, and commit-message review."""
    status = get_git_status(repo_path)
    diff = get_git_diff(repo_path)

    if not status["success"]:
        return {"success": False, "error": status["error"]}

    if not diff["success"]:
        return {"success": False, "error": diff["error"]}

    added_diff_text = extract_added_lines_from_diff(diff["diff"])
    scan_result = detect_sensitive_info(added_diff_text)
    sanitized_diff_result = sanitize_text(added_diff_text, scan_result["findings"])

    risk_level = scan_result["risk_level"]

    if status["risky_files"] and risk_level != "high":
        risk_level = "medium"

    if scan_result["risk_level"] == "high":
        recommendation = "Unsafe to commit before sanitizing detected secrets."
    elif status["risky_files"]:
        recommendation = "Review risky files carefully before committing."
    else:
        recommendation = "No high-risk secret was detected in current diff."

    local_commit_message = suggest_commit_message(status, risk_level)

    review = {
        "success": True,
        "repo_path": str(Path(repo_path).expanduser().resolve()),
        "status": status,
        "diff_summary": {
            "added_lines": diff["added_lines"],
            "deleted_lines": diff["deleted_lines"],
            "diff_truncated": diff["diff_truncated"],
        },
        "privacy_scan": scan_result,
        "risk_level": risk_level,
        "recommendation": recommendation,
        "suggested_commit_message": local_commit_message,
        "suggested_commit_message_source": "local_rules",
        "local_suggested_commit_message": local_commit_message,
        "llm_commit_result": None,
        "test_result": run_tests_result,
    }

    if use_llm_commit:
        llm_result = generate_commit_message_with_bailian(
            review=review,
            sanitized_diff=sanitized_diff_result["sanitized_text"],
        )
        review["llm_commit_result"] = llm_result

        if llm_result.get("success") and llm_result.get("commit_message"):
            review["suggested_commit_message"] = llm_result["commit_message"]
            review["suggested_commit_message_source"] = (
                f"{llm_result.get('provider', 'llm')}:{llm_result.get('model', 'unknown')}"
            )

    return review
