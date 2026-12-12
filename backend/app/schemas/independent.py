"""Value-free independent proposals and their post-validation comparison."""

from enum import StrEnum
from uuid import UUID

from .agent import AgentModel, AnalysisResult, EvidenceGap, FunctionFamily, HypothesisBasis, ObservationDetail, Priority
from .validation import Category


class Signal(StrEnum):
    FUNCTION = "function_context"
    AUTH = "authentication_observation"
    OBJECT = "object_structure"
    ROLE = "role_structure"
    STATUS = "access_status"


class CounterSignal(StrEnum):
    POLICY_UNKNOWN = "policy_unknown"
    AUTH_STATE_UNKNOWN = "authentication_state_unknown"
    ROLE_UNKNOWN = "role_unknown"
    OBJECT_SCOPE_UNKNOWN = "object_scope_unknown"
    STATUS_AMBIGUOUS = "status_ambiguous"


class AssessmentDecision(StrEnum):
    REVIEW = "review"
    HOLD = "hold"


class RiskInterpretation(StrEnum):
    AUTH_BOUNDARY_UNCLEAR = "auth_boundary_unclear"
    OBJECT_SCOPE_UNCLEAR = "object_scope_unclear"
    FUNCTION_ROLE_UNCLEAR = "function_role_unclear"


class DefenseDirection(StrEnum):
    DOCUMENT_AUTH_BOUNDARY = "document_auth_boundary"
    ENFORCE_OBJECT_SCOPE = "enforce_object_scope"
    DOCUMENT_ALLOWED_ROLES = "document_allowed_roles"


class InferenceUncertainty(StrEnum):
    HIGH = "high"
    MODERATE = "moderate"


class IndependentProposal(AgentModel):
    category: Category
    observations: tuple[int, ...]
    signals: tuple[Signal, ...]
    counter_signals: tuple[CounterSignal, ...]
    missing_evidence: tuple[EvidenceGap, ...]
    priority: Priority
    decision: AssessmentDecision
    risk: RiskInterpretation
    defense: DefenseDirection
    uncertainty: InferenceUncertainty


class EndpointIndependentDraft(AgentModel):
    endpoint_ref: str
    function: FunctionFamily
    proposals: tuple[IndependentProposal, ...]


class IndependentDraft(AgentModel):
    endpoints: tuple[EndpointIndependentDraft, ...]


class ProposalOutcome(StrEnum):
    ACCEPTED = "accepted"
    HELD = "held"
    EXCLUDED = "excluded"


class ValidationReason(StrEnum):
    SUPPORTED = "supported"
    MODEL_HOLD = "model_hold"
    INSUFFICIENT_SUPPORT = "insufficient_support"
    INVALID_REFERENCE = "invalid_reference"
    UNSUPPORTED_FACT = "unsupported_fact"
    POLICY_CONTRADICTION = "policy_contradiction"
    DUPLICATE_CATEGORY = "duplicate_category"


class ProposalReview(AgentModel):
    proposal: IndependentProposal
    outcome: ProposalOutcome
    reason: ValidationReason
    uncertain: bool = True
    risk_summary: str
    defensive_direction: str
    evidence_gaps: tuple[EvidenceGap, ...]


class BaselineReview(AgentModel):
    category: Category
    basis: tuple[HypothesisBasis, ...]


class EndpointComparison(AgentModel):
    endpoint_ref: str
    function_inference: FunctionFamily
    observations: tuple[ObservationDetail, ...]
    observation_traffic_ids: tuple[UUID, ...]
    baseline: tuple[BaselineReview, ...]
    model_reviews: tuple[ProposalReview, ...]


class CategoryComparison(AgentModel):
    category: Category
    baseline: int
    proposed: int
    accepted: int
    common: int
    ai_only: int
    baseline_only: int
    common_before_validation: int
    ai_only_before_validation: int
    baseline_only_before_validation: int
    held: int
    excluded: int
    invalid_references: int


class IndependentComparison(AgentModel):
    elapsed_ms: int
    endpoints: tuple[EndpointComparison, ...]
    metrics: tuple[CategoryComparison, ...]


class IndependentAnalysisResult(AnalysisResult):
    comparison: IndependentComparison
