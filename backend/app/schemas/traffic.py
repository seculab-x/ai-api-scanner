"""Sanitized HTTP observations produced by a browser session."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue


class CollectionStatus(StrEnum):
    COMPLETE = "complete"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    INTERRUPTED = "interrupted"


class BodyType(StrEnum):
    OBJECT = "object"
    ARRAY = "array"
    STRING = "string"
    NUMBER = "number"
    BOOLEAN = "boolean"
    NULL = "null"


class FieldMeaning(StrEnum):
    OBJECT_REFERENCE = "object_reference"
    SUBJECT = "subject"
    OWNERSHIP = "ownership"
    ROLE = "role"


class BodyAvailability(StrEnum):
    CAPTURED = "captured"
    EMPTY = "empty"
    DISABLED = "disabled"
    UNSUPPORTED_MEDIA = "unsupported_media"
    COMPRESSED = "compressed"
    UNKNOWN_LENGTH = "unknown_length"
    CHUNKED = "chunked"
    UNSUPPORTED_TRANSFER = "unsupported_transfer"
    INVALID_LENGTH = "invalid_length"
    CONFLICTING_FRAMING = "conflicting_framing"
    LENGTH_MISMATCH = "length_mismatch"
    SIZE_LIMIT = "size_limit"
    INVALID_JSON = "invalid_json"
    READ_FAILED = "read_failed"
    READ_TIMED_OUT = "read_timed_out"


class FieldShape(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    meaning: FieldMeaning
    kind: BodyType


class BodyMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    present: bool | None
    availability: BodyAvailability
    kind: BodyType | None = None
    fields: tuple[FieldShape, ...] = Field(default=(), max_length=24)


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
    request_body_metadata: BodyMetadata | None = None
    response_body_metadata: BodyMetadata | None = None
