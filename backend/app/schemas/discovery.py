"""API candidates, classification evidence and grouped endpoints."""

from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class TrafficCategory(StrEnum):
    API_CANDIDATE = "api_candidate"
    HTML_DOCUMENT = "html_document"
    STATIC_RESOURCE = "static_resource"
    UNCLASSIFIED = "unclassified"


class ClassificationReason(StrEnum):
    JSON_FETCH_OR_XHR = "json_fetch_or_xhr"
    JSON_HTTP_RESPONSE = "json_http_response"
    HTML_DOCUMENT = "html_document"
    STATIC_RESOURCE_TYPE = "static_resource_type"
    INCOMPLETE_RESPONSE = "incomplete_response"
    INVALID_REQUEST_IDENTITY = "invalid_request_identity"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"


class ClassifiedObservation(BaseModel):
    model_config = ConfigDict(frozen=True)

    traffic_id: UUID
    category: TrafficCategory
    reason: ClassificationReason


class DiscoveredEndpoint(BaseModel):
    model_config = ConfigDict(frozen=True)

    scan_id: UUID
    origin: str
    method: str
    normalized_path: str
    observed_paths: tuple[str, ...]
    traffic_ids: tuple[UUID, ...]
    resource_types: tuple[str, ...]
    status_codes: tuple[int, ...]
    observation_count: int


class DiscoverySummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    total_records: int
    api_candidates: int
    html_documents: int
    static_resources: int
    unclassified: int
    unique_endpoints: int
    duplicates_removed: int


class DiscoveryResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    summary: DiscoverySummary
    endpoints: tuple[DiscoveredEndpoint, ...]
    observations: tuple[ClassifiedObservation, ...]
