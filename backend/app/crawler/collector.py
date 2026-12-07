"""Collect bounded, sanitized Playwright request/response observations."""

import asyncio
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from urllib.parse import unquote, urlsplit, urlunsplit
from uuid import UUID, uuid4

from playwright.async_api import APIResponse, Error, Request
from pydantic import JsonValue

from app.guardrails.masking import REDACTED, mask_headers, mask_json
from app.guardrails.scope import TargetScope
from app.schemas.security import Decision
from app.schemas.traffic import CollectionStatus, TrafficRecord

MEDIA_TYPE = re.compile(r"[a-z0-9!#$&^_.+-]{1,64}/[a-z0-9!#$&^_.+-]{1,64}", re.ASCII)
SAFE_JSON_KEYS = frozenset({
    "data", "error", "message", "status", "id", "type", "items", "results",
    "password", "token", "access_token", "refresh_token", "session_id", "api_key",
})
PATH_SEGMENT = re.compile(r"[A-Za-z0-9_.~-]{1,48}", re.ASCII)
MAX_BODY_BYTES = 65536
MAX_RECORDS = 500
MAX_STORAGE_BYTES = 4 * 1024 * 1024
EXPORT_DIRECTORY = Path(__file__).resolve().parents[2] / "artifacts" / "traffic"


def _content_type(headers: dict[str, str]) -> str | None:
    mime = headers.get("content-type", "").partition(";")[0].strip().lower()
    return mime if MEDIA_TYPE.fullmatch(mime) else None


def _safe_headers(headers: dict[str, str]) -> dict[str, str]:
    normalized = {key.lower(): value for key, value in headers.items()}
    safe = {
        key: value for key, value in mask_headers(normalized).items()
        if value == REDACTED and re.fullmatch(r"[a-z0-9-]{1,32}", key)
    }
    mime = _content_type(normalized)
    if mime is not None:
        safe["content-type"] = mime
    length = normalized.get("content-length", "")
    if re.fullmatch(r"[0-9]{1,10}", length):
        safe["content-length"] = length
    return safe


def _safe_url(scope: TargetScope, url: str) -> str | None:
    url = url.partition("#")[0]
    if len(url) > 8192 or scope.check_url(url).decision is Decision.DENY:
        return None
    parts = urlsplit(url)
    segments = []
    hide_next = False
    for segment in parts.path.split("/")[:32]:
        decoded = unquote(segment)
        sensitive_label = mask_json({decoded: None}).get(decoded) == REDACTED
        if hide_next or (segment and not PATH_SEGMENT.fullmatch(segment)):
            segments.append("REDACTED")
        else:
            segments.append(segment)
        hide_next = sensitive_label
    return urlunsplit((parts.scheme, parts.netloc, "/".join(segments) or "/", "", ""))


def _is_json(mime: str | None) -> bool:
    return mime is not None and (mime == "application/json" or mime.endswith("+json"))


def _shape(value, depth=0):
    if depth >= 12:
        return REDACTED
    if isinstance(value, dict):
        return {
            (name if name in SAFE_JSON_KEYS else f"_field_{index}"): _shape(item, depth + 1)
            for index, (name, item) in enumerate(value.items())
        }
    if isinstance(value, list):
        return [_shape(item, depth + 1) for item in value[:16]]
    if value is None:
        return None
    return REDACTED


def _safe_body(raw: bytes | None, content_type: str | None, limit: int):
    if raw is None or len(raw) > limit or not _is_json(content_type):
        return None
    try:
        return _shape(mask_json(json.loads(raw)))
    except (ValueError, RecursionError):
        return None


def _can_read_body(headers: dict[str, str], encoding: str, limit: int) -> bool:
    length = headers.get("content-length")
    return bool(limit and encoding.lower() == "identity" and _is_json(headers.get("content-type"))
                and length is not None and int(length) <= limit)


@dataclass
class Pending:
    traffic_id: UUID
    timestamp: datetime
    started: float
    page_url: str | None
    request_url: str
    method: str
    resource_type: str
    timeout: asyncio.TimerHandle
    upstream_headers: dict[str, str] | None = None
    upstream_body: JsonValue = None
    body_failed: bool = False


class TrafficCollector:
    def __init__(
        self, scope: TargetScope, scan_id: UUID, *, max_body_bytes: int = 4096,
        max_records: int = MAX_RECORDS, timeout: float = 15,
    ):
        if not 0 <= max_body_bytes <= MAX_BODY_BYTES or not 0 <= max_records <= MAX_RECORDS:
            raise ValueError("collection limits are out of range")
        if not 0 < timeout <= 60:
            raise ValueError("collection timeout is out of range")
        self.scope = scope
        self.scan_id = scan_id
        self.session_id = uuid4()
        self.max_body_bytes = max_body_bytes
        self.max_records = max_records
        self.timeout = timeout
        self._pending: dict[Request, Pending] = {}
        self._records: list[str] = []
        self._bytes = 0
        self.dropped = 0

    @property
    def records(self) -> tuple[TrafficRecord, ...]:
        return tuple(TrafficRecord.model_validate_json(row) for row in self._records)

    def begin(self, request: Request) -> None:
        if request in self._pending:
            return
        url = _safe_url(self.scope, request.url)
        if url is None or len(self._records) + len(self._pending) >= self.max_records:
            self.dropped += 1
            return
        try:
            page_url = _safe_url(self.scope, request.frame.page.url)
        except Error:
            page_url = None
        timer = asyncio.get_running_loop().call_later(
            self.timeout, self.fail, request, CollectionStatus.TIMED_OUT,
        )
        self._pending[request] = Pending(
            uuid4(), datetime.now(UTC), monotonic(), page_url, url, request.method,
            request.resource_type, timer,
        )

    def _save(self, request: Request, status: CollectionStatus, **details) -> None:
        pending = self._pending.pop(request, None)
        if pending is None:
            return
        pending.timeout.cancel()
        record = TrafficRecord(
            traffic_id=pending.traffic_id, scan_id=self.scan_id, session_id=self.session_id,
            timestamp=pending.timestamp, page_url=pending.page_url, request_url=pending.request_url,
            method=pending.method, resource_type=pending.resource_type,
            duration_ms=round((monotonic() - pending.started) * 1000, 2), collection_status=status,
            request_headers=details.pop("request_headers", {}), **details,
        ).model_dump_json()
        size = len(record.encode("utf-8"))
        if self._bytes + size > MAX_STORAGE_BYTES:
            self.dropped += 1
            return
        self._records.append(record)
        self._bytes += size

    async def observe_upstream(self, request: Request, response: APIResponse) -> None:
        pending = self._pending.get(request)
        if pending is None:
            return
        headers = response.headers
        pending.upstream_headers = _safe_headers(headers)
        if _can_read_body(pending.upstream_headers, headers.get("content-encoding", "identity"), self.max_body_bytes):
            try:
                async with asyncio.timeout(self.timeout):
                    mime = pending.upstream_headers.get("content-type")
                    pending.upstream_body = _safe_body(await response.body(), mime, self.max_body_bytes)
            except (Error, TimeoutError):
                pending.body_failed = True

    def fail(self, request: Request, status: CollectionStatus = CollectionStatus.FAILED) -> None:
        self._save(request, status)

    async def finish(self, request: Request) -> None:
        pending = self._pending.get(request)
        if pending is None:
            return
        details = {}
        try:
            async with asyncio.timeout(self.timeout):
                request_headers = _safe_headers(await request.all_headers())
                mime = request_headers.get("content-type")
                request_body = None
                if self.max_body_bytes and _is_json(mime):
                    request_body = _safe_body(request.post_data_buffer, mime, self.max_body_bytes)
                response = await request.response()
                if response is None:
                    self.fail(request)
                    return
                raw_headers = await response.all_headers()
                response_headers = {**_safe_headers(raw_headers), **(pending.upstream_headers or {})}
                mime = response_headers.get("content-type")
                details = {
                    "request_headers": request_headers,
                    "request_body": request_body,
                    "response_status_code": response.status,
                    "response_headers": response_headers,
                    "response_content_type": mime,
                }
                details["response_body"] = pending.upstream_body
                if pending.upstream_headers is None and _can_read_body(
                    response_headers, raw_headers.get("content-encoding", "identity"), self.max_body_bytes,
                ):
                    details["response_body"] = _safe_body(await response.body(), mime, self.max_body_bytes)
                status = CollectionStatus.FAILED if pending.body_failed else CollectionStatus.COMPLETE
                self._save(request, status, **details)
        except TimeoutError:
            self._save(request, CollectionStatus.TIMED_OUT, **details)
        except Error:
            self._save(request, CollectionStatus.FAILED, **details)

    def close(self) -> None:
        for request in tuple(self._pending):
            self.fail(request, CollectionStatus.INTERRUPTED)

    def export(self) -> Path:
        EXPORT_DIRECTORY.mkdir(parents=True, exist_ok=True)
        destination = EXPORT_DIRECTORY / f"{self.scan_id}-{self.session_id}.json"
        with destination.open("x", encoding="utf-8") as stream:
            stream.write("[\n")
            for index, row in enumerate(self._records):
                if index:
                    stream.write(",\n")
                stream.write(row)
            stream.write("\n]\n")
        return destination
