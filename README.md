# AI API Scanner

AI API Scanner helps security reviewers collect API observations in explicitly authorized local labs. It turns sanitized browser traffic into an API inventory, proposes authentication and authorization review candidates, and records evidence-backed reviewer decisions.

## Features

- **Browser collection and navigation.** Sign in manually, then collect traffic or run an approved read-only crawl in the same Playwright context. Basic mode skips new actions that need approval. Expert mode supports explicit approval of links and uniquely identifiable SPA actions, including expected tabs, panels, and dialogs. The crawler checks for delayed rendering and requests before inspecting the next screen, and skips duplicate page visits.
- **API Discovery.** Group observations by origin, method, and normalized path. The local inventory displays Fetch/XHR types, authentication header presence, and available body structure. Endpoint IDs distinguish separate routes with the same masked display path.
- **Independent security analysis.** Compare rule-based candidates, AI proposals, and server validation outcomes for Missing Authentication, BOLA/IDOR, and BFLA. The default Mock provider supports offline use. OpenAI uses separately sanitized inputs and a read-only ToolGateway.
- **Review and reporting.** Follow scan progress over SSE, revisit sanitized results in SQLite, record reviewer decisions and revisions, and export HTML or PDF. Severity totals count only findings confirmed by the reviewer.

## Stack

Python 3.12, FastAPI, Pydantic, Playwright Chromium, SQLite and SQLAlchemy, React, TypeScript, Vite, Tailwind CSS, Jinja2, and the OpenAI Responses API.

## Install and run on Windows

Use PowerShell with Conda and Node.js 22 LTS or newer. From the repository root:

```powershell
conda create -n ai-api-scanner python=3.12 -y
conda activate ai-api-scanner
Set-Location frontend
npm.cmd ci
npm.cmd run build
Set-Location ../backend
python -m pip install -r requirements.txt
python -m playwright install chromium
python -X utf8 -m app.web
```

Open the dashboard at `http://127.0.0.1:8000`. Start an authorized local lab such as [VulnBank](labs/vulnbank/README.md) separately. In **새 점검**, enter its loopback URL, confirm the scope, and open the browser. Sign in, open the screen you want to observe, and start the scan. Use the default Mock provider for offline analysis. For OpenAI, set `OPENAI_API_KEY` and `OPENAI_MODEL` in the server environment before launch and select OpenAI in the dashboard. [Backend CLI and dashboard guide](backend/README.md)

## Limits and next steps

- The dashboard is a single-operator loopback service with one active scan per process. Automatic navigation keeps existing origin, approval, method, and budget controls. Inspectable forms expose field types and constraints only. Query-dependent actions, automatic form submission, and new-window exploration require manual collection or are unsupported.
- Manual collection may allow POST requests from browser scripts to the approved origin. Use it only in a lab where that activity is authorized.
- Response body extraction requires uncompressed JSON with a valid declared length within the cap. Chunked and unknown-length responses can still contribute header and status observations. Longer asynchronous work may exceed the bounded observation window.
- Review notes are sanitized before storage. Keep credentials and personal information out of notes. Older SQLite files and exported reports may retain data saved before sanitization.
- Further work includes evaluating more explicitly approved workflows, improving capture diagnostics, expanding benchmark evidence, and enforcing USD cost limits. Model call and token limits are implemented.

[Architecture](docs/ARCHITECTURE.md) · [Security](docs/SECURITY.md) · [Evaluation](docs/EVALUATION.md) · [Roadmap](docs/ROADMAP.md)
