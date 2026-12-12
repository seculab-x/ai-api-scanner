# AI API Scanner

AI-powered Web & API Security Scanner

## Purpose

AI API Scanner supports security reviewers working in explicitly authorized local labs. It collects browser traffic, discovers APIs, and proposes authentication and authorization review candidates. The reviewer performs verification and confirms findings.

## Development status

The backend CLI and loopback web dashboard support scoped manual and authenticated browser crawling, sanitized traffic collection, API discovery, evidence-based validation, and an OpenAI-compatible AI Agent. In the dashboard, the operator opens the browser, signs in, and starts a scan. The basic workflow completes collection, API discovery, independent analysis, and result storage automatically. The dashboard streams actual scan events over SSE and stores sanitized scan history in SQLite.

Independent analysis compares a Python rule-based baseline, model proposals, and server-validated review candidates for Missing Authentication, BOLA/IDOR, and BFLA. Local API displays preserve reviewed functional path terms and support operator labels stored in the browser. External AI input uses a separate, stricter projection. The dashboard stores operator decisions and revision history separately from AI analysis. Reports count only operator-confirmed findings in severity totals and are available as HTML and PDF.

See the [Windows dashboard setup](backend/README.md#웹-대시보드-task-009).

## Development environment

Windows, Visual Studio Code, Conda, and Python 3.12.

## Manual browser collection

The operator-started collector allows POST requests to the approved loopback origin without per-request approval. Page scripts can also send POST requests, so start collection only against a local lab where state changes are authorized. After signing in, operators can start an authenticated crawl of explicitly approved read-only pages in the same browser context. See the [backend guide](backend/README.md#로그인-후-자동-탐색-task-005-fix-002) and [security design](docs/SECURITY.md).

## Current limits

- Basic mode observes the current page and runs valid preapproved navigation only. It records and skips newly discovered actions that need approval. Expert mode can pause for approval on the current screen and resume within the same scan and its existing limits. SPA actions require a uniquely identifiable element and an expected screen state. Shadow DOM and iframe elements are observation-only.
- The dashboard is a single-operator loopback service with one active scan per process. It has no multi-user sign-in or access management. The dashboard displays review candidates. The operator verifies and confirms vulnerabilities.
- Response body extraction requires uncompressed JSON with a valid declared length within the collection cap. Unknown-length and chunked bodies are skipped. The collection cap applies to extraction and storage. Playwright's transport buffers have a separate memory boundary.
- The Agent proposes review candidates and evidence gaps. Token and call budgets are enforced. USD spending caps and a separate stop for unavailable pricing or usage remain planned controls.
- Reviewer notes and evidence are sanitized before storage. Keep real credentials and personal information out of reviewer input because unlabeled data and unknown formats may escape detection. Older database files and previously exported reports may still contain values saved before sanitization. See the [security design](docs/SECURITY.md).
