"""Sanitized HTTP observations produced by a browser session."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, JsonValue


class CollectionStatus(StrEnum):
    COMPLETE = "complete"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    INTERRUPTED = "interrupted"


class TrafficRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    traffic_id: UUID
    scan_id: UUID
    session_id: UUID
    timestamp: datetime
    page_url: str | None
    request_url: str
    method: str
    resource_type: str
    request_headers: dict[str, str]
    request_body: JsonValue = None
    response_status_code: int | None = None
    response_headers: dict[str, str] | None = None
    response_body: JsonValue = None
    response_content_type: str | None = None
    duration_ms: float
    collection_status: CollectionStatus
