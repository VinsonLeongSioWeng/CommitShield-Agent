"""Safe test-command execution helpers for repository review workflows."""

import shlex
import subprocess
from pathlib import Path
from typing import Dict, Any


ALLOWED_COMMANDS = {
    "pytest",
    "python -m pytest",
    "python -m unittest",
}


def run_tests(repo_path: str, command: str = "python -m pytest") -> Dict[str, Any]:
    """Run an allowlisted test command and return a compact execution summary."""
    normalized = " ".join(shlex.split(command))

    if normalized not in ALLOWED_COMMANDS:
        return {
            "command": command,
            "passed": False,
            "exit_code": -1,
            "summary": "Command is not allowed. Use pytest, python -m pytest, or python -m unittest.",
        }

    repo = Path(repo_path).expanduser().resolve()

    try:
        completed = subprocess.run(
            shlex.split(command),
            cwd=repo,
            text=True,
            capture_output=True,
            timeout=30,
            encoding="utf-8",
            errors="replace",
        )

        output = (completed.stdout + "\n" + completed.stderr).strip()
        last_lines = "\n".join(output.splitlines()[-12:])

        return {
            "command": command,
            "passed": completed.returncode == 0,
            "exit_code": completed.returncode,
            "summary": last_lines,
        }
    except subprocess.TimeoutExpired:
        return {
            "command": command,
            "passed": False,
            "exit_code": -1,
            "summary": "Test command timed out.",
        }
    except FileNotFoundError:
        return {
            "command": command,
            "passed": False,
            "exit_code": -1,
            "summary": "Test command was not found.",
        }
