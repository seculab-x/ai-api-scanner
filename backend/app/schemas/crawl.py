"""Structured authenticated crawl progress and results."""

from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from .traffic import TrafficRecord


class CrawlLimits(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    max_depth: int = Field(default=2, ge=0, le=10)
    max_pages: int = Field(default=20, ge=1, le=50)
    page_timeout: float = Field(default=8, gt=0, le=30)
    total_timeout: float = Field(default=60, gt=0, le=300)


class CrawlEndReason(StrEnum):
    COMPLETED = "completed"
    DEPTH_LIMIT = "depth_limit"
    PAGE_LIMIT = "page_limit"
    REQUEST_LIMIT = "request_limit"
    TIME_LIMIT = "time_limit"
    STOPPED = "stopped"
    BROWSER_CLOSED = "browser_closed"
    FAILED = "failed"


class PageOutcome(StrEnum):
    IN_PROGRESS = "in_progress"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    INTERRUPTED = "interrupted"


class PageVisit(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    sequence: int
    depth: int
    outcome: PageOutcome
    http_status: int | None = None


class NavigationActionType(StrEnum):
    URL = "url"
    ELEMENT = "element"


class ScreenCondition(StrEnum):
    URL = "url"
    SELECTED = "selected"
    CURRENT = "current"
    EXPANDED = "expanded"
    HEADING = "heading"
    PANEL = "panel"
    DIALOG = "dialog"
    CONTENT = "content"


class ActionFailure(StrEnum):
    SOURCE_CHANGED = "source_changed"
    ELEMENT_CHANGED = "element_changed"
    EXPECTATION_TIMEOUT = "expectation_timeout"
    BROWSER_ERROR = "browser_error"
    UNEXPECTED_NAVIGATION = "unexpected_navigation"
    HTTP_FAILURE = "http_failure"
    AUTHENTICATION_REQUIRED = "authentication_required"
    INTERRUPTED = "interrupted"
    LIMIT = "limit"


class NavigationAction(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    action_id: UUID
    action_type: NavigationActionType
    candidate_id: int | None = None
    document_id: float | None = None
    frame: str = "main"
    element_id: int | None = None
    approved: bool = True
    depth: int
    outcome: PageOutcome | None = None
    failure: ActionFailure | None = None
    source_state: str | None = None
    expected_state: str | None = None
    resulting_state: str | None = None
    traffic_ids: tuple[UUID, ...] = ()
    traffic_attribution: str = "temporal_only"
    execution_order: int | None = None
    condition: ScreenCondition | None = None
    condition_matched: bool | None = None
    request_block_observed: bool = False
    authentication_signal: bool = False


class NavigationCandidate(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    number: int
    path: str | None
    label: str
    current_page: bool = False
    accessible_name_hint: str = ""
    reasons: tuple[str, ...] = ()
    navigation_type: str = "direct_link"
    context: str = "document"
    approval_eligible: bool = True
    action_eligible: bool = False
    identification: str | None = None
    conditions: tuple[ScreenCondition, ...] = ()


class FormControlSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    form: int = Field(ge=1, le=20)
    kind: Literal["text", "email", "password", "tel", "url", "number", "date", "search",
                  "select", "textarea", "checkbox", "radio", "file", "other"]
    required: bool
    has_pattern: bool


class CandidateReview(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    scan_id: UUID
    review_id: UUID
    candidates: tuple[NavigationCandidate, ...]
    additional_paths_omitted: bool = False
    form_controls: tuple[FormControlSummary, ...] = ()


class UnapprovedDiscovery(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    number: int
    first_seen_visit: int
    previously_listed: bool


class UnapprovedCandidate(UnapprovedDiscovery):
    path: str
    label: str


class CrawlStatus(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    scan_id: UUID
    started_at: AwareDatetime | None
    finished_at: AwareDatetime | None
    visited_pages: int
    discovered_links: int
    duplicate_links: int
    excluded_links: int
    depth_limited_links: int
    collected_requests: int
    reserved_requests: int
    end_reason: CrawlEndReason | None
    visits: tuple[PageVisit, ...]
    unapproved_discoveries: tuple[UnapprovedDiscovery, ...] = ()
    unapproved_links_over_limit: int = 0
    actions: tuple[NavigationAction, ...] = ()
    unapproved_actions: tuple[UnapprovedDiscovery, ...] = ()


class CrawlResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    status: CrawlStatus
    traffic: tuple[TrafficRecord, ...]
    unapproved_candidates: tuple[UnapprovedCandidate, ...] = Field(default=(), exclude=True, repr=False)
