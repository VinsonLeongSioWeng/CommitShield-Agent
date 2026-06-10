"""Markdown report builders for CommitShield scan and repository review results."""

from typing import Dict, Any


def build_text_scan_report(scan_result: Dict[str, Any], sanitized_result: Dict[str, Any]) -> str:
    """Build a human-readable Markdown report for a text privacy scan."""
    lines = []
    lines.append("# CommitShield Text Privacy Report")
    lines.append("")
    lines.append(f"Risk Level: **{scan_result['risk_level'].upper()}**")
    lines.append(f"Finding Count: **{scan_result['finding_count']}**")
    lines.append("")
    lines.append("## Findings")

    if not scan_result["findings"]:
        lines.append("- No sensitive information detected.")
    else:
        for item in scan_result["findings"]:
            lines.append(
                f"- {item['type']} | severity={item['severity']} | preview={item['value_preview']}"
            )

    lines.append("")
    lines.append("## Redaction Summary")

    if not sanitized_result["redaction_summary"]:
        lines.append("- No redaction needed.")
    else:
        for key, value in sanitized_result["redaction_summary"].items():
            lines.append(f"- {key}: {value}")

    lines.append("")
    lines.append("## Sanitized Text")
    lines.append("```text")
    lines.append(sanitized_result["sanitized_text"])
    lines.append("```")

    if scan_result["risk_level"] == "high":
        lines.append("")
        lines.append("## Recommendation")
        lines.append("Do not share the raw text. Use the sanitized version instead.")

    return "\n".join(lines)


def build_repo_review_report(review: Dict[str, Any]) -> str:
    """Build a Markdown pre-commit report from normalized repository review data."""
    status = review["status"]
    privacy = review["privacy_scan"]
    test_result = review.get("test_result")
    llm_result = review.get("llm_commit_result")

    lines = []
    lines.append("# CommitShield Pre-Commit Risk Report")
    lines.append("")
    lines.append(f"Repository: `{review['repo_path']}`")
    lines.append(f"Branch: `{status['branch']}`")
    lines.append(f"Risk Level: **{review['risk_level'].upper()}**")
    lines.append("")
    lines.append("## Changed Files")

    if status["changed_files"]:
        for file in status["changed_files"]:
            lines.append(f"- {file}")
    else:
        lines.append("- No changed files detected.")

    lines.append("")
    lines.append("## Risky Files")

    if status["risky_files"]:
        for file in status["risky_files"]:
            lines.append(f"- {file}")
    else:
        lines.append("- No risky file names detected.")

    lines.append("")
    lines.append("## Diff Summary")
    lines.append(f"- Added lines: {review['diff_summary']['added_lines']}")
    lines.append(f"- Deleted lines: {review['diff_summary']['deleted_lines']}")
    lines.append(f"- Diff truncated: {review['diff_summary']['diff_truncated']}")

    lines.append("")
    lines.append("## Privacy Findings in Git Diff")

    if privacy["findings"]:
        for item in privacy["findings"]:
            lines.append(
                f"- {item['type']} | severity={item['severity']} | preview={item['value_preview']}"
            )
    else:
        lines.append("- No sensitive information detected in diff.")

    lines.append("")
    lines.append("## Test Result")

    if test_result is None:
        lines.append("- Tests were not executed.")
    else:
        lines.append(f"- Command: `{test_result['command']}`")
        lines.append(f"- Passed: `{test_result['passed']}`")
        lines.append("```text")
        lines.append(test_result["summary"])
        lines.append("```")

    lines.append("")
    lines.append("## Recommendation")
    lines.append(review["recommendation"])

    lines.append("")
    lines.append("## Suggested Commit Message")
    lines.append(f"- Source: `{review.get('suggested_commit_message_source', 'local_rules')}`")
    lines.append("```text")
    lines.append(review["suggested_commit_message"])
    lines.append("```")

    if llm_result is not None:
        lines.append("")
        lines.append("## LLM Commit Message Result")
        lines.append(f"- Provider: `{llm_result.get('provider', 'unknown')}`")
        lines.append(f"- Model: `{llm_result.get('model', 'unknown')}`")
        lines.append(f"- Used LLM: `{llm_result.get('used_llm', False)}`")
        lines.append(f"- Success: `{llm_result.get('success', False)}`")

        if llm_result.get("reason"):
            lines.append(f"- Reason: {llm_result['reason']}")

        if llm_result.get("error"):
            lines.append(f"- Error: `{llm_result['error']}`")

    return "\n".join(lines)
