"""Bailian-backed commit message generation using sanitized repository context."""

import json
import os
from typing import Any, Dict, Optional


DEFAULT_BAILIAN_BASE_URL = "https://dashscope.aliyuncs.com/compatible-mode/v1"
DEFAULT_BAILIAN_MODEL = "qwen-plus"

COMMIT_MESSAGE_SYSTEM_PROMPT = """
You are CommitShield Agent's commit-message assistant.

Your task is to generate one safe, concise Conventional Commit message from sanitized Git review context.

Rules:
1. Return JSON only.
2. JSON format must be:
   {
     "commit_message": "type(scope): short subject",
     "reason": "one short reason"
   }
3. Use Conventional Commit style.
4. The subject must be under 72 characters.
5. Do not include raw secrets, raw tokens, emails, local absolute paths, or private URLs.
6. If the risk level is high because secrets were detected, prefer:
   fix(security): prevent sensitive data from being committed
7. If the change mainly updates documentation, use docs.
8. If the change mainly adds tests, use test.
9. If the change mainly adds tools or features, use feat.
10. If unsure, use chore.
"""


def _import_openai_client():
    """Import the OpenAI-compatible client lazily so non-LLM workflows stay lightweight."""
    try:
        from openai import OpenAI
    except ImportError as exc:
        raise RuntimeError(
            "openai package is not installed. Run: pip install openai"
        ) from exc

    return OpenAI


def get_bailian_config() -> Dict[str, str]:
    """Read Bailian connection settings from environment variables."""
    return {
        "api_key": os.getenv("DASHSCOPE_API_KEY", ""),
        "base_url": os.getenv("BAILIAN_BASE_URL", DEFAULT_BAILIAN_BASE_URL),
        "model": os.getenv("BAILIAN_MODEL", DEFAULT_BAILIAN_MODEL),
    }


def _safe_privacy_findings(review: Dict[str, Any]) -> list[Dict[str, str]]:
    """Return finding metadata that excludes raw secret values and previews."""
    findings = review.get("privacy_scan", {}).get("findings", [])
    safe_items = []

    for item in findings:
        safe_items.append(
            {
                "type": str(item.get("type", "")),
                "severity": str(item.get("severity", "")),
            }
        )

    return safe_items


def build_commit_message_context(
    review: Dict[str, Any],
    sanitized_diff: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the sanitized context sent to the LLM for commit message generation."""
    status = review.get("status", {})
    diff_summary = review.get("diff_summary", {})

    safe_context = {
        "branch": status.get("branch", "unknown"),
        "changed_files": status.get("changed_files", []),
        "staged_files": status.get("staged_files", []),
        "unstaged_files": status.get("unstaged_files", []),
        "untracked_files": status.get("untracked_files", []),
        "risky_files": status.get("risky_files", []),
        "diff_summary": {
            "added_lines": diff_summary.get("added_lines", 0),
            "deleted_lines": diff_summary.get("deleted_lines", 0),
            "diff_truncated": diff_summary.get("diff_truncated", False),
        },
        "risk_level": review.get("risk_level", "low"),
        "recommendation": review.get("recommendation", ""),
        "privacy_findings": _safe_privacy_findings(review),
        "local_suggested_commit_message": review.get("suggested_commit_message", ""),
    }

    if sanitized_diff:
        safe_context["sanitized_diff_excerpt"] = sanitized_diff[:12000]

    return safe_context


def parse_llm_json_response(content: str) -> Dict[str, str]:
    """Parse the LLM response and fall back to a safe plain-text commit message."""
    content = content.strip()

    try:
        parsed = json.loads(content)
    except json.JSONDecodeError:
        return {
            "commit_message": content.splitlines()[0].strip()[:120],
            "reason": "The model returned plain text instead of JSON.",
        }

    commit_message = str(parsed.get("commit_message", "")).strip()
    reason = str(parsed.get("reason", "")).strip()

    if not commit_message:
        commit_message = "chore: update commitshield agent implementation"

    if not reason:
        reason = "Generated from sanitized Git review context."

    return {
        "commit_message": commit_message,
        "reason": reason,
    }


def generate_commit_message_with_bailian(
    review: Dict[str, Any],
    sanitized_diff: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate a commit message with Bailian from sanitized review data when configured."""
    config = get_bailian_config()

    if not config["api_key"]:
        return {
            "success": False,
            "used_llm": False,
            "provider": "bailian",
            "model": config["model"],
            "error": "DASHSCOPE_API_KEY is not set.",
        }

    safe_context = build_commit_message_context(review, sanitized_diff)

    try:
        OpenAI = _import_openai_client()
        client = OpenAI(
            api_key=config["api_key"],
            base_url=config["base_url"],
            timeout=30,
        )

        completion = client.chat.completions.create(
            model=config["model"],
            messages=[
                {
                    "role": "system",
                    "content": COMMIT_MESSAGE_SYSTEM_PROMPT,
                },
                {
                    "role": "user",
                    "content": (
                        "Generate a commit message from this sanitized Git review context.\n"
                        "Do not reveal or reconstruct any secret.\n\n"
                        + json.dumps(safe_context, ensure_ascii=False, indent=2)
                    ),
                },
            ],
            temperature=0.2,
        )

        content = completion.choices[0].message.content or ""
        parsed = parse_llm_json_response(content)

        return {
            "success": True,
            "used_llm": True,
            "provider": "bailian",
            "model": config["model"],
            "base_url": config["base_url"],
            "commit_message": parsed["commit_message"],
            "reason": parsed["reason"],
        }

    except Exception as exc:
        return {
            "success": False,
            "used_llm": False,
            "provider": "bailian",
            "model": config["model"],
            "base_url": config["base_url"],
            "error": str(exc),
        }


def test_bailian_connection() -> Dict[str, Any]:
    """Run a minimal Bailian chat completion to validate credentials and connectivity."""
    config = get_bailian_config()

    if not config["api_key"]:
        return {
            "success": False,
            "provider": "bailian",
            "model": config["model"],
            "base_url": config["base_url"],
            "error": "DASHSCOPE_API_KEY is not set.",
        }

    try:
        OpenAI = _import_openai_client()
        client = OpenAI(
            api_key=config["api_key"],
            base_url=config["base_url"],
            timeout=30,
        )

        completion = client.chat.completions.create(
            model=config["model"],
            messages=[
                {
                    "role": "system",
                    "content": "You are a connection test assistant.",
                },
                {
                    "role": "user",
                    "content": "Reply with exactly: CommitShield Bailian test OK",
                },
            ],
            temperature=0,
        )

        content = completion.choices[0].message.content or ""

        return {
            "success": True,
            "provider": "bailian",
            "model": config["model"],
            "base_url": config["base_url"],
            "response_preview": content.strip()[:120],
        }

    except Exception as exc:
        return {
            "success": False,
            "provider": "bailian",
            "model": config["model"],
            "base_url": config["base_url"],
            "error": str(exc),
        }
