# CommitShield Agent

CommitShield Agent is a local-first developer security assistant for privacy sanitization and pre-commit risk review.

## Core Features

- Detect sensitive information in logs, API responses, code snippets and Git diffs
- Sanitize secrets with standard redaction labels
- Review Git status and Git diff before commit
- Run local tests
- Generate Markdown risk reports
- Expose tools through MCP

## Quick Start

```bash
python -m src.main scan-text --input examples/sample_log.txt
python -m src.main review-repo --repo . --run-tests --output reports/demo_report.md
python -m src.mcp_server
```

## Privacy Design

Raw text, logs, files and Git diffs are processed locally. If an online LLM is used, only sanitized summaries should be sent outside the local machine.


.\.venv\Scripts\python.exe -m Select-String -Path .\**\* -Pattern "10.110.15.209"