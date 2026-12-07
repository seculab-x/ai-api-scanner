"""Agent projections, hypothesis drafts and server-owned reports."""

from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from .discovery import ClassificationReason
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


class ObservationFacts(AgentModel):
    status_codes: tuple[int, ...]
    resource_types: tuple[str, ...]
    classification_reasons: tuple[ClassificationReason, ...]
    content_types: tuple[str, ...]
    request_body_kinds: tuple[str, ...]
    response_body_kinds: tuple[str, ...]


class PolicyMetadata(AgentModel):
    source: PolicySource
    category: Category
    authentication: AuthenticationRequirement
    ownership: OwnershipRequirement
    has_allowed_roles: bool
    expected_access: AccessDecision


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


class AnalysisHypothesis(AgentModel):
    category: Category
    security_hypothesis: str
    hypothesis_rationale: ReviewReason
    related_evidence_ids: tuple[UUID, ...]
    existing_validation_ids: tuple[UUID, ...]
    missing_evidence: tuple[EvidenceGap, ...]
    analysis_priority: Priority
    remediation_guidance: str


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


class TokenUsage(AgentModel):
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    total_tokens: int = Field(ge=0)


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


class AnalysisResult(AgentModel):
    analysis_id: UUID
    scan_id: UUID
    provider: ProviderKind
    model_name: str
    usage: UsageReport
    created_at: datetime
    endpoints: tuple[EndpointAnalysis, ...]
