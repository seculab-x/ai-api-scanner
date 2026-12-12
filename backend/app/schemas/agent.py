"""Agent projections, hypothesis drafts and server-owned reports."""

from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from .discovery import ClassificationReason
from .traffic import BodyMetadata, BodyType
from .validation import (
    AccessDecision, AccessProof, AuthenticationRequirement, AuthenticationState, Category, Completeness,
    EndpointReference, EvidenceSource, OwnershipRequirement, OwnershipState, PolicySource, Reason, ValidationStatus,
)


class AgentModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class ProviderKind(StrEnum):
    MOCK = "mock"
    OPENAI = "openai"


class FunctionFamily(StrEnum):
    SESSION_MANAGEMENT = "session_management"
    PROFILE = "profile"
    RESOURCE_READ = "resource_read"
    RESOURCE_WRITE = "resource_write"
    ADMINISTRATION = "administration"
    UNKNOWN = "unknown"


class ContextAssessment(StrEnum):
    POLICY_DOCUMENTED = "policy_documented"
    OBSERVED_METADATA_ONLY = "observed_metadata_only"
    NEEDS_REVIEW = "needs_review"


class AuthenticationPolicy(StrEnum):
    PUBLIC_AUTHENTICATION_ENTRYPOINT = "public_authentication_entrypoint"
    REQUIRED = "required"
    OPTIONAL = "optional"
    UNKNOWN = "unknown"
    CONFLICTING = "conflicting"


class ReviewReason(StrEnum):
    AUTHENTICATION_POLICY_NEEDS_REVIEW = "authentication_policy_needs_review"
    OBJECT_OWNERSHIP_POLICY_NEEDS_REVIEW = "object_ownership_policy_needs_review"
    FUNCTION_ROLE_POLICY_NEEDS_REVIEW = "function_role_policy_needs_review"
    EXISTING_VALIDATION_NEEDS_REVIEW = "existing_validation_needs_review"


class EvidenceGap(StrEnum):
    EXPECTED_POLICY = "expected_policy"
    AUTHENTICATION_STATE = "authentication_state"
    SUBJECT_ROLE = "subject_role"
    OWNERSHIP_RELATION = "ownership_relation"
    CONFIRMED_ACCESS_OUTCOME = "confirmed_access_outcome"
    LINKED_OPERATOR_EVIDENCE = "linked_operator_evidence"


class Priority(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Limitation(StrEnum):
    OBSERVATION_ONLY = "observation_only"
    PATH_HINT_LOSS = "path_hint_loss"
    EVIDENCE_GAPS = "evidence_gaps"
    SYNTHETIC_EVIDENCE = "synthetic_evidence"
    SYNTHETIC_POLICY = "synthetic_policy"


class EndpointHint(AgentModel):
    endpoint_ref: str
    method: str
    path_hint: str
    function_hint: FunctionFamily = FunctionFamily.UNKNOWN


class RequestAuthSignal(StrEnum):
    AUTHORIZATION_HEADER = "authorization_header"
    COOKIE_HEADER = "cookie_header"
    API_KEY_HEADER = "api_key_header"


class SessionSignal(StrEnum):
    SET_COOKIE_HEADER = "set_cookie_header"
    WWW_AUTHENTICATE_HEADER = "www_authenticate_header"


class ObjectReferenceSignal(StrEnum):
    PATH_PARAMETER = "path_parameter"
    OPAQUE_PATH_SEGMENT = "opaque_path_segment"
    QUERY_FIELD = "query_field"
    REQUEST_BODY_FIELD = "request_body_field"
    RESPONSE_BODY_FIELD = "response_body_field"


class BodyFieldSignal(StrEnum):
    SUBJECT = "subject_field"
    OWNERSHIP = "ownership_field"
    ROLE = "role_or_permission_field"


class ObservationFacts(AgentModel):
    status_codes: tuple[int, ...]
    resource_types: tuple[str, ...]
    classification_reasons: tuple[ClassificationReason, ...]
    content_types: tuple[str, ...]
    request_body_kinds: tuple[str, ...]
    response_body_kinds: tuple[str, ...]
    request_count: int = Field(default=0, ge=0)
    linked_request_count: int = Field(default=0, ge=0)
    response_count: int | None = Field(default=None, ge=0)
    request_auth_signals: tuple[RequestAuthSignal, ...] = ()
    session_signals: tuple[SessionSignal, ...] = ()
    object_reference_signals: tuple[ObjectReferenceSignal, ...] = ()
    body_field_signals: tuple[BodyFieldSignal, ...] = ()


class PolicyMetadata(AgentModel):
    source: PolicySource
    category: Category
    authentication: AuthenticationRequirement
    ownership: OwnershipRequirement
    has_allowed_roles: bool
    expected_access: AccessDecision
    public_authentication_entrypoint: bool = False
    allowed_role_count: int = Field(default=0, ge=0)


class EvidenceMetadata(AgentModel):
    evidence_ref: str
    category: Category
    source: EvidenceSource
    completeness: Completeness
    authentication: AuthenticationState
    has_confirmed_role: bool
    ownership: OwnershipState
    observed_access: AccessDecision
    access_proof: AccessProof
    http_status: int | None
    has_resource_reference: bool = False


class FindingMetadata(AgentModel):
    finding_ref: str
    category: Category
    status: ValidationStatus
    evidence_sources: tuple[EvidenceSource, ...]
    missing_evidence: tuple[Reason, ...]


class EndpointDetails(AgentModel):
    endpoint: EndpointHint
    observations: ObservationFacts
    operator_policies: tuple[PolicyMetadata, ...]
    evidence_refs: tuple[str, ...]
    validation_refs: tuple[str, ...]
    authentication_policy: AuthenticationPolicy = AuthenticationPolicy.UNKNOWN


class ObservationDetail(AgentModel):
    number: int
    status: int | None = None
    request_auth: tuple[RequestAuthSignal, ...] = ()
    request_body: BodyMetadata | None = None
    response_body: BodyMetadata | None = None
    legacy_request_shape: BodyType | None = None
    legacy_response_shape: BodyType | None = None
    object_signals: tuple[ObjectReferenceSignal, ...] = ()
    field_signals: tuple[BodyFieldSignal, ...] = ()


class EndpointList(AgentModel):
    endpoints: tuple[EndpointHint, ...]


class EvidenceList(AgentModel):
    evidence: tuple[EvidenceMetadata, ...]


class FindingList(AgentModel):
    findings: tuple[FindingMetadata, ...]


class HypothesisDraft(AgentModel):
    category: Category
    hypothesis_rationale: ReviewReason
    related_evidence_refs: tuple[str, ...]
    existing_validation_refs: tuple[str, ...]
    missing_evidence: tuple[EvidenceGap, ...]
    analysis_priority: Priority


class EndpointDraft(AgentModel):
    endpoint_ref: str
    api_function_summary: FunctionFamily
    authentication_context: ContextAssessment
    authorization_context: ContextAssessment
    hypotheses: tuple[HypothesisDraft, ...]
    analysis_limitations: tuple[Limitation, ...]


class AnalysisDraft(AgentModel):
    endpoints: tuple[EndpointDraft, ...]


class HypothesisBasis(StrEnum):
    AUTHENTICATION_REQUIRED = "authentication_required"
    OBJECT_REFERENCE_SIGNAL = "object_reference_signal"
    OWNER_ONLY_POLICY = "owner_only_policy"
    LINKED_OBJECT_EVIDENCE = "linked_object_evidence"
    ROLE_POLICY = "role_policy"
    POSSIBLE_PROTECTED_FUNCTION = "possible_protected_function"
    POSSIBLE_OBJECT_SCOPE = "possible_object_scope"
    POSSIBLE_ROLE_BOUNDARY = "possible_role_boundary"


class ReviewDisposition(StrEnum):
    REVIEW_CANDIDATE = "review_candidate"
    PUBLIC_AUTH_ENTRY = "public_auth_entry"
    OPTIONAL_AUTH_POLICY = "optional_auth_policy"
    INSUFFICIENT_SIGNALS = "insufficient_signals"


class CategoryReview(AgentModel):
    category: Category
    disposition: ReviewDisposition
    reason: str = ""


class HypothesisUncertainty(StrEnum):
    POLICY_UNKNOWN_OR_CONFLICTING = "policy_unknown_or_conflicting"
    VERIFICATION_REQUIRED = "verification_required"


class AnalysisHypothesis(AgentModel):
    category: Category
    security_hypothesis: str
    hypothesis_rationale: ReviewReason
    related_evidence_ids: tuple[UUID, ...]
    existing_validation_ids: tuple[UUID, ...]
    missing_evidence: tuple[EvidenceGap, ...]
    analysis_priority: Priority
    remediation_guidance: str
    basis: tuple[HypothesisBasis, ...] = ()
    uncertainty: HypothesisUncertainty = HypothesisUncertainty.VERIFICATION_REQUIRED
    review_requirement: str = ""


class EndpointAnalysis(AgentModel):
    endpoint_ref: str
    inventory_traffic_ids: tuple[UUID, ...]
    endpoint: EndpointReference
    api_function_summary: FunctionFamily
    authentication_context: ContextAssessment
    authorization_context: ContextAssessment
    hypotheses: tuple[AnalysisHypothesis, ...]
    analysis_limitations: tuple[Limitation, ...]
    existing_validation: tuple[FindingMetadata, ...]
    existing_validation_ids: tuple[UUID, ...]
    authentication_policy: AuthenticationPolicy = AuthenticationPolicy.UNKNOWN
    observations: ObservationFacts | None = None
    operator_policies: tuple[PolicyMetadata, ...] = ()
    has_linked_evidence: bool | None = None
    category_reviews: tuple[CategoryReview, ...] = ()
    function_description: str = ""


class TokenUsage(AgentModel):
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    total_tokens: int = Field(ge=0)


class CostUnavailableReason(StrEnum):
    NON_BILLABLE_PROVIDER = "non_billable_provider"
    NO_MODEL_CALLS = "no_model_calls"
    PRICES_NOT_CONFIGURED = "prices_not_configured"
    USAGE_MISSING = "usage_missing"


class UsageReport(AgentModel):
    model_calls: int
    tool_calls: int
    estimated_input_tokens: int
    estimated_reserved_tokens: int
    accounted_tokens: int
    reported: TokenUsage
    calls_without_usage: int
    billable_usage: bool
    estimated_cost_usd: Decimal | None = None
    tool_requests: int | None = None
    tool_executions: int | None = None
    cost_unavailable_reasons: tuple[CostUnavailableReason, ...] = ()


class ActivityType(StrEnum):
    ANALYSIS_STARTED = "analysis_started"
    LOOP_STARTED = "loop_started"
    MODEL_ATTEMPT = "model_attempt"
    MODEL_RESULT = "model_result"
    TOOL_REQUEST = "tool_request"
    TOOL_RESULT = "tool_result"
    ANALYSIS_COMPLETED = "analysis_completed"
    ANALYSIS_STOPPED = "analysis_stopped"


class ActivityOutcome(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    REUSED = "reused"


class ActivityReason(StrEnum):
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    STOP_REQUESTED = "stop_requested"
    LOOP_LIMIT = "loop_limit"
    MODEL_LIMIT = "model_limit"
    TOOL_LIMIT = "tool_limit"
    CONTEXT_LIMIT = "context_limit"
    TOKEN_BUDGET = "token_budget"
    REPORTED_TOKEN_OVERRUN = "reported_token_overrun"
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    PROVIDER_REFUSAL = "provider_refusal"
    PROVIDER_ERROR = "provider_error"
    INVALID_TOOL_ID = "invalid_tool_id"
    DUPLICATE_TOOL_ID = "duplicate_tool_id"
    UNREGISTERED_TOOL = "unregistered_tool"
    INVALID_TOOL_ARGUMENTS = "invalid_tool_arguments"
    TOOL_SCOPE = "tool_scope"
    TOOL_RESULT_LIMIT = "tool_result_limit"
    INVALID_ANALYSIS = "invalid_analysis"
    INVALID_CONFIGURATION_OR_INPUT = "invalid_configuration_or_input"
    INTERNAL_ERROR = "internal_error"


class ToolName(StrEnum):
    LIST_ENDPOINTS = "list_discovered_endpoints"
    ENDPOINT_CONTEXT = "get_endpoint_context"
    OBSERVED_EVIDENCE = "get_observed_evidence"
    VALIDATION_FINDINGS = "get_validation_findings"


class AgentActivityEvent(AgentModel):
    sequence: int = Field(ge=1)
    occurred_at: AwareDatetime
    event_type: ActivityType
    loop: int = Field(ge=0)
    model_attempt: int | None = None
    tool_request: int | None = None
    tool_name: ToolName | None = None
    outcome: ActivityOutcome | None = None
    reason: ActivityReason | None = None
    elapsed_ms: int | None = None
    request_bytes: int | None = None
    estimated_input_tokens: int | None = None
    reserved_tokens: int | None = None
    reported_usage: TokenUsage | None = None
    cumulative_usage: TokenUsage
    accounted_tokens: int


class AgentActivityLog(AgentModel):
    analysis_id: UUID
    scan_id: UUID | None = None
    provider: ProviderKind
    events: tuple[AgentActivityEvent, ...]
    usage: UsageReport


class AnalysisResult(AgentModel):
    analysis_id: UUID
    scan_id: UUID
    provider: ProviderKind
    model_name: str
    usage: UsageReport
    created_at: datetime
    endpoints: tuple[EndpointAnalysis, ...]
    activity: tuple[AgentActivityEvent, ...] = ()
