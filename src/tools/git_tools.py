import subprocess
from pathlib import Path
from typing import Dict, Any, List, Optional

from src.tools.privacy_scanner import detect_sensitive_info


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


def _run_git(repo_path: str, args: List[str]) -> Dict[str, Any]:
    repo = Path(repo_path).expanduser().resolve()

    try:
        completed = subprocess.run(
            ["git"] + args,
            cwd=repo,
            text=True,
            capture_output=True,
            timeout=20,
        )
        return {
            "success": completed.returncode == 0,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "exit_code": completed.returncode,
        }
    except Exception as exc:
        return {
            "success": False,
            "stdout": "",
            "stderr": str(exc),
            "exit_code": -1,
        }


def _is_risky_file(path: str) -> bool:
    lowered = path.lower()
    return any(keyword in lowered for keyword in RISKY_FILE_KEYWORDS)


def get_git_status(repo_path: str) -> Dict[str, Any]:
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
    args = ["diff", "--cached"] if staged_only else ["diff"]
    result = _run_git(repo_path, args)

    if not result["success"]:
        return {
            "success": False,
            "error": result["stderr"],
        }

    diff = result["stdout"]
    added_lines = sum(1 for line in diff.splitlines() if line.startswith("+") and not line.startswith("+++"))
    deleted_lines = sum(1 for line in diff.splitlines() if line.startswith("-") and not line.startswith("---"))

    return {
        "success": True,
        "diff": diff[:120000],
        "diff_truncated": len(diff) > 120000,
        "added_lines": added_lines,
        "deleted_lines": deleted_lines,
    }


def suggest_commit_message(status: Dict[str, Any], risk_level: str) -> str:
    changed_files = status.get("changed_files", [])

    if risk_level == "high":
        return "fix(security): prevent sensitive data from being committed"

    if any(file.startswith("README") or file.endswith(".md") for file in changed_files):
        return "docs: update project documentation"

    if any(file.startswith("tests/") for file in changed_files):
        return "test: add commitshield validation tests"

    if any(file.startswith("src/tools/") for file in changed_files):
        return "feat(tools): add privacy and git review utilities"

    return "chore: update commitshield agent implementation"


def review_repo(repo_path: str, run_tests_result: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    status = get_git_status(repo_path)
    diff = get_git_diff(repo_path)

    if not status["success"]:
        return {"success": False, "error": status["error"]}

    if not diff["success"]:
        return {"success": False, "error": diff["error"]}

    scan_result = detect_sensitive_info(diff["diff"])
    risk_level = scan_result["risk_level"]

    if status["risky_files"] and risk_level != "high":
        risk_level = "medium"

    if scan_result["risk_level"] == "high":
        recommendation = "Unsafe to commit before sanitizing detected secrets."
    elif status["risky_files"]:
        recommendation = "Review risky files carefully before committing."
    else:
        recommendation = "No high-risk secret was detected in current diff."

    commit_message = suggest_commit_message(status, risk_level)

    return {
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
        "suggested_commit_message": commit_message,
        "test_result": run_tests_result,
    }
