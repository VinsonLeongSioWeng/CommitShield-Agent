# CommitShield Agent

CommitShield Agent is a completed local-first developer security agent for privacy sanitization, Git pre-commit risk review, MCP tool integration, and optional LLM-based commit message generation.

The agent helps developers safely review logs, API responses, local files, and Git diffs before sharing them with AI tools, teammates, teachers, or public repositories. Its core privacy and security workflow runs locally, while the online LLM layer is optional and only receives sanitized structured context.

---

## Project Status

**Status: Completed**

CommitShield Agent has implemented the following core capabilities:

* Local sensitive information detection
* Text and log sanitization
* File scanning
* Git status and Git diff review
* Git pre-commit risk report generation
* Local test execution
* Markdown report output
* MCP server integration
* MCP client testing
* Optional Bailian / DashScope LLM commit message generation
* Privacy-safe LLM workflow using sanitized Git context

---

## Project Motivation

Developers often copy and share terminal logs, API responses, error messages, Git diffs, or screenshot text during development. These materials may accidentally contain sensitive information such as:

* API tokens
* Authorization headers
* Email addresses
* Internal IP addresses
* Database URLs
* Passwords
* Secret keys
* Local paths
* `.env` references
* Private repository information

CommitShield Agent reduces this risk by checking content before it is shared or committed.

---

## Core Features

### 1. Privacy Scanner

The privacy scanner detects common sensitive information patterns, including:

* `AUTH_HEADER`
* `DATABASE_URL`
* `OPENAI_TOKEN`
* `GITHUB_TOKEN`
* `JWT_TOKEN`
* `PASSWORD`
* `SECRET_KEY`
* `EMAIL`
* `IP_ADDRESS`
* `WINDOWS_LOCAL_PATH`
* `UNIX_LOCAL_PATH`
* `ENV_FILE_REFERENCE`

It also supports documentation IP allowlisting, such as `192.0.2.10`, to avoid false positives in safe demo content.

---

### 2. Text Sanitizer

The sanitizer replaces sensitive values with safe redaction labels:

```text
[REDACTED_AUTH_HEADER]
[REDACTED_DATABASE_URL]
[REDACTED_TOKEN]
[REDACTED_EMAIL]
[REDACTED_PASSWORD]
[REDACTED_LOCAL_PATH]
```

This allows users to share cleaned logs or reports without exposing raw sensitive data.

---

### 3. Git Pre-Commit Risk Review

CommitShield reviews real local Git context, including:

* Current branch
* Changed files
* Staged files
* Unstaged files
* Untracked files
* Git diff summary
* Added lines
* Deleted lines
* Risky file names
* Privacy findings in Git diff

The Git review focuses on newly added diff lines. Deleted lines are ignored to avoid incorrectly treating removed sensitive data as new risk.

Demo fixtures in `tests/`, `examples/`, and `check_mcp_client.py` are handled safely so that intentional fake tokens used for testing do not block normal development.

---

### 4. Test Runner

CommitShield can run local tests and include the result in the final report.

Example:

```bash
python -m pytest
```

The final report includes whether tests passed and a summary of the test output.

---

### 5. Markdown Risk Report

The agent can generate a complete Markdown pre-commit review report.

The report includes:

* Repository path
* Branch
* Risk level
* Changed files
* Risky files
* Diff summary
* Privacy findings
* Test result
* Final recommendation
* Suggested commit message
* LLM commit message result

---

### 6. MCP Server Integration

CommitShield includes an MCP server implemented with FastMCP.

The MCP server exposes local tools so that an MCP-compatible AI host can call real local functions instead of relying only on model base knowledge.

Available MCP tools:

* `detect_sensitive_info_tool`
* `sanitize_text_tool`
* `scan_file_tool`
* `review_repo_tool`
* `test_bailian_connection_tool`

---

### 7. Bailian LLM Commit Message Generation

CommitShield optionally integrates Alibaba Cloud Bailian / DashScope through an OpenAI-compatible API.

Recommended model:

```text
qwen-plus
```

The LLM is used only for commit message generation. Before calling the LLM, CommitShield first scans and sanitizes the Git context locally. The online model receives only structured and sanitized context, not raw secrets.

This keeps the project aligned with its privacy-first design.

---

## Privacy-First Design

CommitShield follows a local-first privacy design.

The following tasks are performed locally:

* Sensitive information detection
* Text sanitization
* File scanning
* Git status inspection
* Git diff inspection
* Test execution
* Risk report generation

The LLM layer is optional. If enabled, only sanitized summaries and masked structured context are sent to the model.

Raw secrets, raw tokens, private credentials, and unredacted sensitive values should never be sent to the online LLM.

---

## Project Structure

```text
commitshield-agent/
│
├── README.md
├── requirements.txt
├── check_mcp_client.py
│
├── src/
│   ├── __init__.py
│   ├── main.py
│   ├── mcp_server.py
│   │
│   ├── agent/
│   │   ├── __init__.py
│   │   ├── prompts.py
│   │   └── report_builder.py
│   │
│   └── tools/
│       ├── __init__.py
│       ├── privacy_scanner.py
│       ├── sanitizer.py
│       ├── file_scanner.py
│       ├── git_tools.py
│       ├── test_runner.py
│       └── llm_commit.py
│
├── examples/
│   ├── sample_log.txt
│   └── sample_env_leak.txt
│
├── reports/
│   └── demo_report.md
│
└── tests/
    ├── test_privacy_scanner.py
    └── test_git_tools.py
```

---

## Installation

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

### Linux / macOS

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## CLI Usage

### Scan and sanitize a log file

```bash
python -m src.main scan-text --input examples/sample_log.txt
```

### Scan a local file

```bash
python -m src.main scan-file examples/sample_env_leak.txt
```

### Review Git repository

```bash
python -m src.main review-repo --repo .
```

### Review Git repository and run tests

```bash
python -m src.main review-repo --repo . --run-tests
```

### Generate final Markdown report

```bash
python -m src.main review-repo --repo . --run-tests --output reports/demo_report.md
```

### Generate report with Bailian LLM commit message

```bash
python -m src.main review-repo --repo . --run-tests --llm-commit --output reports/demo_report.md
```

---

## Bailian LLM Setup

CommitShield supports Bailian / DashScope OpenAI-compatible API for optional commit message generation.

Set environment variables before use.

### Windows PowerShell

```powershell
$env:DASHSCOPE_API_KEY="your-bailian-api-key"
$env:BAILIAN_MODEL="qwen-plus"
$env:BAILIAN_BASE_URL="https://dashscope.aliyuncs.com/compatible-mode/v1"
```

### Linux / macOS

```bash
export DASHSCOPE_API_KEY="your-bailian-api-key"
export BAILIAN_MODEL="qwen-plus"
export BAILIAN_BASE_URL="https://dashscope.aliyuncs.com/compatible-mode/v1"
```

Do not hardcode the API key in source code, README files, screenshots, or Git commits.

### Test Bailian connection

```bash
python -m src.main test-bailian
```

Expected output:

```text
# Bailian Connection Test

Provider: bailian
Model: qwen-plus
Base URL: https://dashscope.aliyuncs.com/compatible-mode/v1
Success: True
Response Preview: CommitShield Bailian test OK
```

---

## MCP Usage

Start the MCP server:

```bash
python -m src.mcp_server
```

It is normal for this command to appear idle because the server waits for an MCP client connection through stdio.

### Test MCP client locally

```bash
python check_mcp_client.py
```

Expected MCP tools:

```text
MCP tools:
- detect_sensitive_info_tool
- sanitize_text_tool
- scan_file_tool
- review_repo_tool
- test_bailian_connection_tool
```

The test client also calls `sanitize_text_tool` and `test_bailian_connection_tool` to verify that MCP tool invocation works.

---

## Testing

Run all tests:

```bash
python -m pytest
```

The tests cover:

* Email detection
* Token detection
* Text sanitization
* Documentation IP allowlist
* Private IP detection
* Git diff added-line extraction
* Ignoring deleted sensitive lines
* Ignoring intentional demo fixtures in Git review
* Detecting real secrets in source code diffs

---

## Risk Levels

### Low Risk

No sensitive information is detected in the relevant Git review context.

### Medium Risk

Medium-risk findings may include:

* Email addresses
* Internal IP addresses
* Local file paths
* Risky configuration file names

### High Risk

High-risk findings may include:

* API tokens
* Authorization headers
* Passwords
* Secret keys
* Database URLs
* JWT tokens
* `.env` content

When high-risk findings are detected, CommitShield recommends not committing or sharing the raw content.

---

## Experiment Screenshot Plan

Recommended screenshots for the final report:

### Screenshot 1: Text Privacy Scan

Command:

```bash
python -m src.main scan-text --input examples/sample_log.txt
```

Show:

* Risk level
* Findings
* Redaction summary
* Sanitized text

### Screenshot 2: Bailian Connection Test

Command:

```bash
python -m src.main test-bailian
```

Show:

* Provider: bailian
* Model: qwen-plus
* Success: True
* Response preview

Do not show the API key.

### Screenshot 3: MCP Client Test

Command:

```bash
python check_mcp_client.py
```

Show:

* MCP tool list
* `sanitize_text_tool`
* `test_bailian_connection_tool`
* `isError=False`

### Screenshot 4: Final Pre-Commit Report

Command:

```bash
python -m src.main review-repo --repo . --run-tests --llm-commit --output reports/demo_report.md
```

Show:

* Risk level
* Privacy findings
* Test result
* Suggested commit message
* LLM commit message result

---

## Security Check Before Commit

Before committing, scan for accidental secrets:

```powershell
Get-ChildItem -Recurse -File -Force |
Where-Object {
    $_.FullName -notmatch "\\.venv\\" -and
    $_.FullName -notmatch "\\.git\\" -and
    $_.FullName -notmatch "\\.pytest_cache\\" -and
    $_.FullName -notmatch "__pycache__" -and
    $_.FullName -notmatch "\\reports\\"
} |
Select-String -Pattern "DASHSCOPE_API_KEY|sk-|10.110.15.209"
```

Synthetic demo keys are used only for testing. Never commit a real API key.

---

## Completed Agent Summary

CommitShield Agent has been completed as a tool-using AI agent for developer privacy protection and Git pre-commit risk review. It integrates deterministic local tools, MCP tool exposure, test execution, Markdown reporting, and optional Bailian LLM commit message generation. The agent demonstrates external context integration by using real local files, Git status, Git diff, and test outputs instead of relying only on LLM base knowledge.
