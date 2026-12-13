"""Loopback-only FastAPI dashboard for the scanner CLI components."""

import asyncio
import json
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from uuid import UUID

from fastapi import FastAPI, HTTPException, Path as ApiPath, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.agent.providers.base import AgentError
from app.schemas.agent import ProviderKind
from app.schemas.crawl import CrawlLimits, ScreenCondition
from app.schemas.validation import Category

from .web_findings import FindingUpdate, review_history, review_rows, save_review
from .web_report import render_pdf, render_report
from .web_scan import DashboardBrowser, ScanRun, TERMINAL, checked_target
from .web_store import ScanStore
from .web_views import visible_candidate


BACKEND = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1:8000"
ORIGIN = f"http://{HOST}"


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Target(Input):
    url: str = Field(min_length=1, max_length=2048)


class CreateScan(Target):
    authorized: Literal[True]
    provider: ProviderKind = ProviderKind.MOCK

    @field_validator("authorized", mode="before")
    @classmethod
    def explicit_consent(cls, value):
        if value is not True:
            raise ValueError("explicit consent required")
        return value


class StartScan(Input):
    mode: Literal["basic", "manual", "auto"] = "basic"


class ApprovePaths(Input):
    review_id: UUID
    numbers: tuple[int, ...] = Field(min_length=1, max_length=200)


class ApproveAction(Input):
    review_id: UUID
    number: int = Field(ge=2, le=200)
    condition: ScreenCondition
    value: str = Field(default="", max_length=1024)


class ApprovalDecision(Input):
    review_id: UUID


def create_app(path: Path = BACKEND / "data/dashboard.sqlite3", *, browser_factory=DashboardBrowser,
               crawl_limits: CrawlLimits = CrawlLimits()) -> FastAPI:
    store = None
    active = None
    csrf = secrets.token_urlsafe(32)
    lock = asyncio.Lock()
    pdf_lock = asyncio.Lock()

    @asynccontextmanager
    async def lifespan(_app):
        nonlocal store
        store = ScanStore(path)
        try:
            yield
        finally:
            if active is not None and active.status not in TERMINAL:
                active.stop(cancel=True)
            if active is not None and active.task is not None:
                await asyncio.gather(active.task, return_exceptions=True)
            store.engine.dispose()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def boundary(request: Request, call_next):
        # Same-origin deployment. No CORS policy authorizes foreign origins.
        if request.client is None or request.client.host not in {"127.0.0.1", "::1"}:
            return JSONResponse({"detail": "client_denied"}, status_code=403)
        if request.headers.getlist("host") != [HOST]:
            return JSONResponse({"detail": "host_denied"}, status_code=400)
        origins = request.headers.getlist("origin")
        if (origins and origins != [ORIGIN]) or request.headers.get("sec-fetch-site") == "cross-site":
            return JSONResponse({"detail": "origin_denied"}, status_code=403)
        if request.method not in {"GET", "HEAD"}:
            tokens = request.headers.getlist("x-scan-csrf")
            if origins != [ORIGIN] or len(tokens) != 1 or not secrets.compare_digest(tokens[0].encode(), csrf.encode()):
                return JSONResponse({"detail": "csrf_denied"}, status_code=403)
            if request.headers.get("content-type", "").split(";")[0] != "application/json":
                return JSONResponse({"detail": "content_type_denied"}, status_code=415)
            lengths = request.headers.getlist("content-length")
            if len(lengths) != 1 or "transfer-encoding" in request.headers:
                return JSONResponse({"detail": "invalid_content_length"}, status_code=413)
            content_length = lengths[0]
            if not content_length.isascii() or not content_length.isdecimal() or len(content_length) > 5:
                return JSONResponse({"detail": "invalid_content_length"}, status_code=413)
            if int(content_length) > 8192:
                return JSONResponse({"detail": "input_too_large"}, status_code=413)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers.setdefault("Content-Security-Policy", "default-src 'self'; object-src 'none'; "
                                    "frame-ancestors 'none'; base-uri 'none'")
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_input(_request, _error):
        return JSONResponse({"detail": "invalid_input"}, status_code=422)

    def run_for(scan_id: UUID, *states: str) -> ScanRun:
        if active is None or active.id != scan_id:
            raise HTTPException(404, "active_scan_not_found")
        if active.status not in states:
            raise HTTPException(409, "invalid_scan_state")
        return active

    def scan_row(scan_id: UUID, *, result: bool = False):
        row = store.get(str(scan_id), include_result=result)
        if row is None:
            raise HTTPException(404, "scan_not_found")
        return row

    @app.get("/api/session")
    async def session():
        return {"csrf": csrf}

    @app.post("/api/scope")
    async def scope(data: Target):
        try:
            _, target = checked_target(data.url)
        except ValueError:
            raise HTTPException(422, "target_outside_scope") from None
        return {"target": target, "scope": "loopback"}

    @app.post("/api/scans", status_code=201)
    async def create_scan(data: CreateScan):
        nonlocal active
        async with lock:
            if active is not None and (active.status not in TERMINAL
                                       or (active.task is not None and not active.task.done())):
                raise HTTPException(409, "active_scan_exists")
            try:
                active = ScanRun(store, data.url, data.provider, browser_factory, crawl_limits)
            except ValueError:
                raise HTTPException(422, "target_outside_scope") from None
            return scan_row(active.id)

    @app.get("/api/scans")
    async def scans(offset: int = Query(default=0, ge=0)):
        return store.history(offset)

    @app.get("/api/scans/{scan_id}")
    async def scan(scan_id: UUID):
        return scan_row(scan_id)

    @app.get("/api/scans/{scan_id}/result")
    async def result(scan_id: UUID):
        return scan_row(scan_id, result=True)

    def completed_scan(scan_id: UUID) -> dict:
        row = scan_row(scan_id, result=True)
        if row["status"] != "completed" or row["result"] is None:
            raise HTTPException(409, "scan_result_unavailable")
        return row

    @app.get("/api/scans/{scan_id}/findings")
    async def findings(scan_id: UUID):
        return review_rows(store.engine, completed_scan(scan_id))

    @app.post("/api/scans/{scan_id}/findings/{endpoint_ref}/{category}")
    async def update_finding(scan_id: UUID, category: Category, data: FindingUpdate,
                             endpoint_ref: str = ApiPath(pattern=r"^ep[1-9][0-9]{0,7}$")):
        return save_review(store.engine, completed_scan(scan_id), endpoint_ref, category, data)

    @app.get("/api/scans/{scan_id}/findings/{endpoint_ref}/{category}/history")
    async def finding_history(scan_id: UUID, category: Category,
                              endpoint_ref: str = ApiPath(pattern=r"^ep[1-9][0-9]{0,7}$")):
        return review_history(store.engine, completed_scan(scan_id), endpoint_ref, category)

    @app.get("/api/scans/{scan_id}/report")
    async def report(scan_id: UUID, format: Literal["html", "pdf"] = "html", download: bool = False):
        scan = completed_scan(scan_id)
        html = render_report(scan, review_rows(store.engine, scan))
        headers = {"Content-Disposition": f'{"attachment" if download else "inline"}; filename="scan-{scan_id}.{format}"',
                   "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
                                              "form-action 'none'; frame-ancestors 'none'"}
        if format == "html":
            return HTMLResponse(html, headers=headers)
        if pdf_lock.locked():
            raise HTTPException(429, "report_busy")
        async with pdf_lock:
            try:
                pdf = await render_pdf(html)
            except Exception:
                raise HTTPException(503, "pdf_unavailable") from None
        return Response(pdf, media_type="application/pdf", headers=headers)

    @app.post("/api/scans/{scan_id}/browser", status_code=202)
    async def browser(scan_id: UUID):
        async with lock:
            run_for(scan_id, "created").launch()
            return scan_row(scan_id)

    @app.get("/api/scans/{scan_id}/candidates")
    async def candidates(scan_id: UUID):
        # Discovery replaces the review and its approvals. Keep that operation
        # on a guarded POST route; this GET only reads the active review.
        run = run_for(scan_id, "ready", "collecting", "awaiting_approval")
        if run.review is None:
            raise HTTPException(409, "review_required")
        return {"review_id": run.review.review_id, "candidates": [visible_candidate(c) for c in run.review.candidates],
                "form_controls": run.review.form_controls}

    @app.post("/api/scans/{scan_id}/candidates")
    async def discover_candidates(scan_id: UUID):
        async with lock:
            run = run_for(scan_id, "ready", "collecting")
            try:
                run.review = await run.crawler.discover_candidates(run.page)
            except (ValueError, RuntimeError):
                raise HTTPException(409, "candidate_review_unavailable") from None
            run.emit("candidates_reviewed", {"count": len(run.review.candidates)})
            return await candidates(scan_id)

    @app.post("/api/scans/{scan_id}/approve-paths")
    async def approve_paths(scan_id: UUID, data: ApprovePaths):
        async with lock:
            run = run_for(scan_id, "ready", "collecting", "awaiting_approval")
            if run.status == "awaiting_approval" and (run.review is None or not set(data.numbers) <= {
                item.number for item in run.review.candidates if item.approval_eligible
            }):
                raise HTTPException(409, "path_approval_denied")
            try:
                approved = run.crawler.approve_candidates(run.page, data.review_id, data.numbers)
            except (ValueError, RuntimeError):
                raise HTTPException(409, "path_approval_denied") from None
            run.pending_approved = True
            run.emit("paths_approved", {"count": len(approved)})
            return {"numbers": [item.number for item in approved]}

    @app.post("/api/scans/{scan_id}/approve-action")
    async def approve_action(scan_id: UUID, data: ApproveAction):
        async with lock:
            run = run_for(scan_id, "ready", "collecting", "awaiting_approval")
            if run.status == "awaiting_approval" and (run.review is None or not any(
                item.number == data.number and item.action_eligible for item in run.review.candidates
            )):
                raise HTTPException(409, "action_approval_denied")
            try:
                run.crawler.approve_condition_action(run.page, data.review_id, data.number, data.condition, data.value)
            except (ValueError, RuntimeError):
                raise HTTPException(409, "action_approval_denied") from None
            run.pending_approved = True
            run.emit("action_approved", {"number": data.number, "condition": data.condition.value})
            return {"number": data.number}

    @app.post("/api/scans/{scan_id}/start")
    async def start(scan_id: UUID, data: StartScan):
        async with lock:
            run = run_for(scan_id, *(("ready",) if data.mode == "manual" else ("ready", "collecting")))
            try:
                await run.start(data.mode)
            except (AgentError, ValueError, RuntimeError):
                reason = "starting_view_unavailable" if data.mode == "basic" else "approved_scope_required"
                raise HTTPException(409, reason) from None
            return scan_row(scan_id)

    @app.post("/api/scans/{scan_id}/resume")
    @app.post("/api/scans/{scan_id}/skip")
    async def resolve_approval(scan_id: UUID, request: Request, data: ApprovalDecision):
        async with lock:
            run = run_for(scan_id, "awaiting_approval")
            try:
                run.resolve_approval(data.review_id, resume=request.url.path.endswith("/resume"))
            except ValueError:
                raise HTTPException(409, "approval_required") from None
            return scan_row(scan_id)

    @app.post("/api/scans/{scan_id}/finish", status_code=202)
    async def finish(scan_id: UUID):
        async with lock:
            run = run_for(scan_id, "collecting", "crawling", "awaiting_approval")
            run.emit("finish_requested")
            run.finish()
            return scan_row(scan_id)

    @app.post("/api/scans/{scan_id}/cancel", status_code=202)
    async def cancel(scan_id: UUID):
        async with lock:
            run = run_for(scan_id, "created", "opening", "ready", "collecting", "crawling", "awaiting_approval",
                          "finishing", "discovering", "analyzing", "saving")
            run.emit("cancel_requested")
            run.stop(cancel=True)
            return scan_row(scan_id)

    @app.get("/api/scans/{scan_id}/events")
    async def events(scan_id: UUID, request: Request, after: int = Query(default=0, ge=0, le=2**63 - 1)):
        scan_row(scan_id)
        last = request.headers.get("last-event-id", "")
        if last and (not last.isascii() or not last.isdecimal() or len(last) > 18):
            raise HTTPException(422, "invalid_event_cursor")

        async def stream():
            cursor = max(after, int(last) if last else 0)
            while not await request.is_disconnected():
                batch = store.events(str(scan_id), cursor)
                for event in batch:
                    cursor = event["id"]
                    yield f"id: {cursor}\ndata: {json.dumps(event, ensure_ascii=False)}\n\n"
                # A scan can finish while ASGI sends a batch. Read again before
                # closing so its terminal event is delivered to the subscriber.
                if batch:
                    continue
                if scan_row(scan_id)["status"] in TERMINAL:
                    yield "event: finished\ndata: {}\n\n"
                    return
                yield ": keepalive\n\n"
                await asyncio.sleep(0.5)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})

    dist = BACKEND.parent / "frontend/dist"
    if (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/", include_in_schema=False)
    async def frontend():
        if not (dist / "index.html").is_file():
            return JSONResponse({"detail": "frontend_build_required"}, status_code=503)
        return FileResponse(dist / "index.html")

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    # asyncio.run uses the Windows Proactor loop and keeps Playwright subprocess support.
    config = uvicorn.Config(app, host="127.0.0.1", port=8000, access_log=False, proxy_headers=False,
                            timeout_graceful_shutdown=5)
    asyncio.run(uvicorn.Server(config).serve())
