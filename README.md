# AI API Scanner

AI-powered Web & API Security Scanner

## Purpose

AI API Scanner supports security reviewers working in explicitly authorized local labs. It collects browser traffic, discovers APIs, and proposes authentication and authorization review candidates. The reviewer performs verification and confirms findings.

## Development status

The backend CLI MVP supports scoped manual and authenticated browser crawling, sanitized traffic collection, API Discovery, evidence-based validation, and an OpenAI-compatible AI Agent. Independent analysis compares a Python rule-based baseline, model proposals, and server-validated review candidates. It covers Missing Authentication, BOLA/IDOR, and BFLA. The web dashboard and managed findings and reports are follow-up work.

## Development environment

Windows, Visual Studio Code, Conda, and Python 3.12.

## Manual browser collection

The operator-started collector allows POST requests to the approved loopback origin without per-request approval. Page scripts can also send POST requests, so start collection only against a local lab where state changes are authorized. After signing in, operators can start an authenticated crawl of explicitly approved read-only pages in the same browser context. See the [backend guide](backend/README.md#로그인-후-자동-탐색-task-005-fix-002) and [security design](docs/SECURITY.md).

## Current limits

- Automatic crawling supports approved direct links and individually approved SPA actions in the main document. SPA actions require a uniquely identifiable element and an expected screen state. Shadow DOM and iframe elements are observation-only, and candidates discovered during a crawl require approval in a subsequent run.
- Response body extraction requires uncompressed JSON with a valid declared length within the collection cap. Unknown-length and chunked bodies are skipped. The collection cap applies to extraction and storage. Playwright's transport buffers have a separate memory boundary.
- The Agent proposes review candidates and evidence gaps. Token and call budgets are enforced. USD spending caps and a separate stop for unavailable pricing or usage remain planned controls.
