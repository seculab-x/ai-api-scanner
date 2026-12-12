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
from app.schemas.traffic import BodyAvailability, BodyMetadata, CollectionStatus, TrafficRecord

from .body_metadata import body_shape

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


def _safe_body(raw: bytes | None, limit: int) -> tuple[JsonValue, BodyMetadata]:
    if not raw:
        return None, BodyMetadata(present=False, availability=BodyAvailability.EMPTY)
    if len(raw) > limit:
        return None, BodyMetadata(present=True, availability=BodyAvailability.SIZE_LIMIT)
    try:
        decoded = json.loads(raw)
        kind, fields = body_shape(decoded)
        return _shape(mask_json(decoded)), BodyMetadata(
            present=True, availability=BodyAvailability.CAPTURED, kind=kind, fields=fields,
        )
    except (ValueError, RecursionError):
        return None, BodyMetadata(present=True, availability=BodyAvailability.INVALID_JSON)


def _body_omission(headers: dict[str, str], encoding: str, limit: int, *, require_length: bool) -> BodyMetadata | None:
    declared = headers.get("content-length")
    length = int(declared) if declared is not None else None
    if length == 0:
        return BodyMetadata(present=False, availability=BodyAvailability.EMPTY)
    if not limit:
        reason = BodyAvailability.DISABLED
    elif encoding.lower() != "identity":
        reason = BodyAvailability.COMPRESSED
    elif not _is_json(headers.get("content-type")):
        reason = BodyAvailability.UNSUPPORTED_MEDIA
    elif require_length and length is None:
        reason = BodyAvailability.UNKNOWN_LENGTH
    elif length is not None and length > limit:
        reason = BodyAvailability.SIZE_LIMIT
    else:
        return None
    return BodyMetadata(present=True if length is not None else None, availability=reason)


def _response_omission(
    raw_headers: dict[str, str], safe_headers: dict[str, str], method: str, status: int, limit: int,
) -> BodyMetadata | None:
    if method == "HEAD" or 100 <= status < 200 or status in {204, 205, 304}:
        return BodyMetadata(present=False, availability=BodyAvailability.EMPTY)
    raw = {name.lower(): value for name, value in raw_headers.items()}
    transfer = raw.get("transfer-encoding")
    if transfer is not None:
        if "content-length" in raw:
            reason = BodyAvailability.CONFLICTING_FRAMING
        else:
            reason = (BodyAvailability.CHUNKED if transfer.strip().lower() == "chunked"
                      else BodyAvailability.UNSUPPORTED_TRANSFER)
        return BodyMetadata(present=None, availability=reason)
    if "content-length" in raw and "content-length" not in safe_headers:
        return BodyMetadata(present=None, availability=BodyAvailability.INVALID_LENGTH)
    return _body_omission(safe_headers, raw.get("content-encoding", "identity"), limit, require_length=True)


def _checked_response_body(raw: bytes, declared_length: str, limit: int) -> tuple[JsonValue, BodyMetadata]:
    if len(raw) <= limit and len(raw) != int(declared_length):
        return None, BodyMetadata(present=bool(raw), availability=BodyAvailability.LENGTH_MISMATCH)
    return _safe_body(raw, limit)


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
    upstream_metadata: BodyMetadata | None = None
    body_failed: bool = False
    reading_response_body: bool = False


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
        self._idle = asyncio.Event()
        self._idle.set()
        self._records: list[str] = []
        self._bytes = 0
        self.dropped = 0

    @property
    def records(self) -> tuple[TrafficRecord, ...]:
        return tuple(TrafficRecord.model_validate_json(row) for row in self._records)

    @property
    def record_count(self) -> int:
        return len(self._records)

    async def wait_idle(self) -> None:
        await self._idle.wait()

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
        self._idle.clear()

    def _save(self, request: Request, status: CollectionStatus, **details) -> None:
        pending = self._pending.pop(request, None)
        if pending is None:
            return
        if not self._pending:
            self._idle.set()
        pending.timeout.cancel()
        if pending.reading_response_body and "response_body_metadata" not in details:
            details["response_body_metadata"] = BodyMetadata(
                present=True, availability=(BodyAvailability.READ_TIMED_OUT if status is CollectionStatus.TIMED_OUT
                                            else BodyAvailability.READ_FAILED),
            )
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
        pending.upstream_metadata = _response_omission(
            headers, pending.upstream_headers, request.method, response.status, self.max_body_bytes,
        )
        if pending.upstream_metadata is None:
            pending.reading_response_body = True
            try:
                async with asyncio.timeout(self.timeout):
                    pending.upstream_body, pending.upstream_metadata = _checked_response_body(
                        await response.body(), pending.upstream_headers["content-length"], self.max_body_bytes,
                    )
            except TimeoutError:
                pending.body_failed = True
                pending.upstream_metadata = BodyMetadata(present=True, availability=BodyAvailability.READ_TIMED_OUT)
            except Error:
                pending.body_failed = True
                pending.upstream_metadata = BodyMetadata(present=True, availability=BodyAvailability.READ_FAILED)
            finally:
                pending.reading_response_body = False

    def fail(self, request: Request, status: CollectionStatus = CollectionStatus.FAILED) -> None:
        self._save(request, status)

    async def finish(self, request: Request) -> None:
        pending = self._pending.get(request)
        if pending is None:
            return
        details = {}
        try:
            async with asyncio.timeout(self.timeout):
                raw_request_headers = await request.all_headers()
                request_headers = _safe_headers(raw_request_headers)
                request_body = None
                request_metadata = _body_omission(
                    request_headers, raw_request_headers.get("content-encoding", "identity"), self.max_body_bytes,
                    require_length=False,
                )
                if request_metadata is None:
                    request_body, request_metadata = _safe_body(request.post_data_buffer, self.max_body_bytes)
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
                    "request_body_metadata": request_metadata,
                    "response_status_code": response.status,
                    "response_headers": response_headers,
                    "response_content_type": mime,
                }
                details["response_body"] = pending.upstream_body
                details["response_body_metadata"] = pending.upstream_metadata
                if pending.upstream_headers is None:
                    details["response_body_metadata"] = _response_omission(
                        raw_headers, response_headers, request.method, response.status, self.max_body_bytes,
                    )
                    if details["response_body_metadata"] is None:
                        pending.reading_response_body = True
                        try:
                            details["response_body"], details["response_body_metadata"] = _checked_response_body(
                                await response.body(), response_headers["content-length"], self.max_body_bytes,
                            )
                        except TimeoutError:
                            details["response_body_metadata"] = BodyMetadata(
                                present=True, availability=BodyAvailability.READ_TIMED_OUT,
                            )
                            raise
                        except Error:
                            details["response_body_metadata"] = BodyMetadata(
                                present=True, availability=BodyAvailability.READ_FAILED,
                            )
                            raise
                        finally:
                            pending.reading_response_body = False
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
