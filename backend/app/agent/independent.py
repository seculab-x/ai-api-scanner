"""Independent proposals are checked against observations, separately from the rules."""

from app.schemas.agent import (
    ActivityReason, AnalysisDraft, AnalysisHypothesis, AuthenticationPolicy, BodyFieldSignal, EvidenceGap, FunctionFamily,
)
from app.schemas.independent import (
    AssessmentDecision, BaselineReview, CategoryComparison, DefenseDirection, EndpointComparison,
    IndependentComparison, IndependentDraft, IndependentProposal, ProposalOutcome, ProposalReview,
    RiskInterpretation, Signal, ValidationReason,
)
from app.schemas.validation import Category

from .assessment import RATIONALES, REVIEW_REQUIREMENTS, _evidence_gaps, materialize, review_basis
from .context import AnalysisContext, EndpointContext, OPAQUE_SEGMENT, PATH_TERMS, VERSION_SEGMENT
from .prompts import HYPOTHESES
from .providers.base import AgentError


EXPECTED_INTERPRETATION = {
    Category.MISSING_AUTHENTICATION: (RiskInterpretation.AUTH_BOUNDARY_UNCLEAR, DefenseDirection.DOCUMENT_AUTH_BOUNDARY),
    Category.BOLA: (RiskInterpretation.OBJECT_SCOPE_UNCLEAR, DefenseDirection.ENFORCE_OBJECT_SCOPE),
    Category.BFLA: (RiskInterpretation.FUNCTION_ROLE_UNCLEAR, DefenseDirection.DOCUMENT_ALLOWED_ROLES),
}


def model_metadata(endpoint: EndpointContext) -> dict:
    result = endpoint.details.model_dump(mode="json")
    result["observation_details"] = [row.model_dump(mode="json", exclude_defaults=True)
                                     for row in endpoint.observation_details]
    if endpoint.approved_function_label is not None:
        result["approved_function_label"] = endpoint.approved_function_label
    parameters = []
    for index, part in enumerate(endpoint.reference.normalized_path.strip("/").split("/"), 1):
        if part in {"{int}", "{uuid}"}:
            parameters.append((index, part.strip("{}")))
        elif (part not in PATH_TERMS and OPAQUE_SEGMENT.fullmatch(part) and not VERSION_SEGMENT.fullmatch(part)
              and any(char.isalpha() for char in part) and any(char.isdigit() for char in part)):
            parameters.append((index, "possible_opaque"))
    result["path_parameters"] = parameters
    return result


def _observed_signals(endpoint: EndpointContext, proposal: IndependentProposal) -> set[Signal]:
    observations = {row.number: row for row in endpoint.observation_details}
    rows = [observations[number] for number in proposal.observations]
    signals = set()
    if endpoint.details.endpoint.function_hint is not FunctionFamily.UNKNOWN:
        signals.add(Signal.FUNCTION)
    if any(row.request_auth for row in rows):
        signals.add(Signal.AUTH)
    if any(row.object_signals or BodyFieldSignal.OWNERSHIP in row.field_signals for row in rows):
        signals.add(Signal.OBJECT)
    if any(BodyFieldSignal.ROLE in row.field_signals for row in rows):
        signals.add(Signal.ROLE)
    if any(row.status in (401, 403) for row in rows):
        signals.add(Signal.STATUS)
    return signals


def _decision(endpoint: EndpointContext, proposal: IndependentProposal, seen: set[Category]):
    if proposal.category in seen:
        return ProposalOutcome.EXCLUDED, ValidationReason.DUPLICATE_CATEGORY
    valid = {row.number for row in endpoint.observation_details}
    if set(proposal.observations) - valid or len(proposal.observations) != len(set(proposal.observations)):
        return ProposalOutcome.EXCLUDED, ValidationReason.INVALID_REFERENCE
    category = proposal.category
    policy = endpoint.details.authentication_policy
    if category is Category.MISSING_AUTHENTICATION and policy in {
        AuthenticationPolicy.PUBLIC_AUTHENTICATION_ENTRYPOINT, AuthenticationPolicy.OPTIONAL,
    }:
        return ProposalOutcome.EXCLUDED, ValidationReason.POLICY_CONTRADICTION
    stated = set(proposal.signals)
    if ((proposal.risk, proposal.defense) != EXPECTED_INTERPRETATION[category]
            or stated - _observed_signals(endpoint, proposal)):
        return ProposalOutcome.EXCLUDED, ValidationReason.UNSUPPORTED_FACT
    if proposal.decision is AssessmentDecision.HOLD:
        return ProposalOutcome.HELD, ValidationReason.MODEL_HOLD
    protected_context = Signal.FUNCTION in stated and bool({Signal.AUTH, Signal.STATUS} & stated)
    enough = {
        Category.BOLA: Signal.OBJECT in stated,
        Category.BFLA: Signal.ROLE in stated or protected_context,
        Category.MISSING_AUTHENTICATION: protected_context or (
            policy is AuthenticationPolicy.REQUIRED and bool({Signal.AUTH, Signal.STATUS, Signal.FUNCTION} & stated)
        ),
    }[category]
    if not proposal.observations or not enough:
        return ProposalOutcome.HELD, ValidationReason.INSUFFICIENT_SUPPORT
    return ProposalOutcome.ACCEPTED, ValidationReason.SUPPORTED


def compare(draft: IndependentDraft, context: AnalysisContext, elapsed_ms: int = 0):
    aliases = [row.endpoint_ref for row in draft.endpoints]
    if len(aliases) != len(context.endpoints) or set(aliases) != context.endpoints.keys():
        raise AgentError("model returned missing, duplicate or out-of-scope endpoints", reason=ActivityReason.INVALID_ANALYSIS)
    empty_draft = AnalysisDraft.model_validate({"endpoints": [
        {"endpoint_ref": row.endpoint_ref, "api_function_summary": row.function, "hypotheses": (),
         "authentication_context": "needs_review", "authorization_context": "needs_review", "analysis_limitations": ()}
        for row in draft.endpoints
    ]})
    results = []
    comparisons = []
    for draft_row, base in zip(draft.endpoints, materialize(empty_draft, context), strict=True):
        endpoint = context.endpoints[draft_row.endpoint_ref]
        baseline = tuple(BaselineReview(category=category, basis=basis)
                         for category, basis in review_basis(endpoint).items() if basis)
        seen = set()
        reviews = []
        accepted = []
        for proposal in draft_row.proposals:
            outcome, reason = _decision(endpoint, proposal, seen)
            seen.add(proposal.category)
            category = proposal.category
            text, defense = HYPOTHESES[category]
            gaps = tuple(sorted(set(proposal.missing_evidence) | _evidence_gaps(category, endpoint)))
            valid_numbers = {row.number for row in endpoint.observation_details}
            sanitized = proposal.model_copy(update={
                "observations": tuple(number for number in proposal.observations if number in valid_numbers),
            })
            reviews.append(ProposalReview(proposal=sanitized, outcome=outcome, reason=reason, risk_summary=text,
                                          defensive_direction=defense, evidence_gaps=gaps))
            if outcome is ProposalOutcome.ACCEPTED:
                accepted.append(AnalysisHypothesis(
                    category=category, security_hypothesis=text, hypothesis_rationale=RATIONALES[category],
                    related_evidence_ids=(), existing_validation_ids=(), missing_evidence=gaps,
                    analysis_priority=proposal.priority, remediation_guidance=defense,
                    review_requirement=REVIEW_REQUIREMENTS[category],
                ))
        results.append(base.model_copy(update={"hypotheses": tuple(accepted), "category_reviews": ()}))
        comparisons.append(EndpointComparison(
            endpoint_ref=base.endpoint_ref, function_inference=draft_row.function,
            observations=endpoint.observation_details, observation_traffic_ids=endpoint.observation_traffic_ids,
            baseline=baseline, model_reviews=tuple(reviews),
        ))
    metrics = tuple(_metrics(comparisons, category) for category in Category)
    return tuple(results), IndependentComparison(elapsed_ms=elapsed_ms, endpoints=tuple(comparisons), metrics=metrics)


def _metrics(rows: list[EndpointComparison], category: Category) -> CategoryComparison:
    baseline = {row.endpoint_ref for row in rows if any(item.category is category for item in row.baseline)}
    proposals = [(row.endpoint_ref, item) for row in rows for item in row.model_reviews
                 if item.proposal.category is category]
    accepted = {ref for ref, item in proposals if item.outcome is ProposalOutcome.ACCEPTED}
    suggested = {ref for ref, item in proposals if item.proposal.decision is AssessmentDecision.REVIEW}
    return CategoryComparison(
        category=category, baseline=len(baseline), proposed=len(proposals), accepted=len(accepted),
        common=len(baseline & accepted), ai_only=len(accepted - baseline), baseline_only=len(baseline - accepted),
        common_before_validation=len(baseline & suggested), ai_only_before_validation=len(suggested - baseline),
        baseline_only_before_validation=len(baseline - suggested),
        held=sum(item.outcome is ProposalOutcome.HELD for _, item in proposals),
        excluded=sum(item.outcome is ProposalOutcome.EXCLUDED for _, item in proposals),
        invalid_references=sum(item.reason is ValidationReason.INVALID_REFERENCE for _, item in proposals),
    )
