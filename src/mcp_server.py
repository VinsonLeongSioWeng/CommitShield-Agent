"""MCP server exposing CommitShield Agent capabilities as callable tools."""

from src.tools.privacy_scanner import detect_sensitive_info
from src.tools.sanitizer import sanitize_text
from src.tools.file_scanner import scan_file
from src.tools.git_tools import review_repo
from src.tools.test_runner import run_tests
from src.tools.llm_commit import test_bailian_connection
from src.agent.report_builder import build_repo_review_report, build_text_scan_report

try:
    from mcp.server.fastmcp import FastMCP
except ImportError as exc:
    raise SystemExit(
        "MCP package is not installed. Run: pip install mcp"
    ) from exc


mcp = FastMCP("commitshield-agent")


@mcp.tool()
def detect_sensitive_info_tool(text: str) -> dict:
    """Detect sensitive information in text, logs, API responses, or code snippets."""
    return detect_sensitive_info(text)


@mcp.tool()
def sanitize_text_tool(text: str) -> dict:
    """Sanitize sensitive information in text and return redacted output."""
    scan = detect_sensitive_info(text)
    sanitized = sanitize_text(text, scan["findings"])

    return {
        "scan": scan,
        "sanitized": sanitized,
        "report": build_text_scan_report(scan, sanitized),
    }


@mcp.tool()
def scan_file_tool(file_path: str) -> dict:
    """Scan a local file for sensitive information."""
    return scan_file(file_path)


@mcp.tool()
def review_repo_tool(
    repo_path: str,
    run_test: bool = False,
    llm_commit: bool = False,
) -> dict:
    """Review a local Git repository before commit and optionally use Bailian for the commit message."""
    test_result = run_tests(repo_path) if run_test else None

    review = review_repo(
        repo_path=repo_path,
        run_tests_result=test_result,
        use_llm_commit=llm_commit,
    )

    if not review.get("success"):
        return review

    return {
        "review": review,
        "report": build_repo_review_report(review),
    }


@mcp.tool()
def test_bailian_connection_tool() -> dict:
    """Test Bailian LLM connection without sending project data."""
    return test_bailian_connection()


if __name__ == "__main__":
    mcp.run()
