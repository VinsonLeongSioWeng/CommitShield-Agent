import argparse
from pathlib import Path

from src.tools.privacy_scanner import detect_sensitive_info
from src.tools.sanitizer import sanitize_text
from src.tools.file_scanner import scan_file
from src.tools.git_tools import review_repo
from src.tools.test_runner import run_tests
from src.agent.report_builder import build_text_scan_report, build_repo_review_report


def cmd_scan_text(args):
    if args.text:
        text = args.text
    elif args.input:
        text = Path(args.input).read_text(encoding="utf-8", errors="replace")
    else:
        raise SystemExit("Please provide --text or --input.")

    scan_result = detect_sensitive_info(text)
    sanitized_result = sanitize_text(text, scan_result["findings"])
    report = build_text_scan_report(scan_result, sanitized_result)

    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"Report written to: {args.output}")
    else:
        print(report)


def cmd_scan_file(args):
    result = scan_file(args.file)
    if not result["success"]:
        raise SystemExit(result["error"])

    report = build_text_scan_report(
        {
            "risk_level": result["risk_level"],
            "finding_count": result["finding_count"],
            "findings": result["findings"],
        },
        {
            "sanitized_text": result["sanitized_text"],
            "redaction_summary": result["redaction_summary"],
        },
    )
    print(report)


def cmd_review_repo(args):
    test_result = None
    if args.run_tests:
        test_result = run_tests(args.repo, args.test_command)

    review = review_repo(args.repo, test_result)

    if not review["success"]:
        raise SystemExit(review["error"])

    report = build_repo_review_report(review)

    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"Report written to: {args.output}")
    else:
        print(report)


def main():
    parser = argparse.ArgumentParser(description="CommitShield Agent CLI")
    subparsers = parser.add_subparsers(required=True)

    scan_text = subparsers.add_parser("scan-text", help="Scan and sanitize text or log files")
    scan_text.add_argument("--text", help="Raw text to scan")
    scan_text.add_argument("--input", help="Input text file")
    scan_text.add_argument("--output", help="Output Markdown report path")
    scan_text.set_defaults(func=cmd_scan_text)

    scan_file_parser = subparsers.add_parser("scan-file", help="Scan a file")
    scan_file_parser.add_argument("file", help="File path")
    scan_file_parser.set_defaults(func=cmd_scan_file)

    review = subparsers.add_parser("review-repo", help="Review Git repository before commit")
    review.add_argument("--repo", default=".", help="Repository path")
    review.add_argument("--run-tests", action="store_true", help="Run tests before report")
    review.add_argument("--test-command", default="python -m pytest", help="Test command")
    review.add_argument("--output", help="Output Markdown report path")
    review.set_defaults(func=cmd_review_repo)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
