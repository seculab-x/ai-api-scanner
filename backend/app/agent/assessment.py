"""Map agent drafts to review hypotheses using scoped facts and policies."""

from uuid import UUID

from app.schemas.agent import (
    ActivityReason, AnalysisDraft, AnalysisHypothesis, AuthenticationPolicy, BodyFieldSignal, CategoryReview,
    ContextAssessment, EndpointAnalysis, EvidenceGap, EvidenceMetadata, FunctionFamily, HypothesisBasis,
    HypothesisUncertainty, Limitation, ObjectReferenceSignal, Priority, ReviewDisposition, ReviewReason,
)
from app.schemas.validation import (
    AccessProof, AuthenticationState, Category, Completeness, EvidenceSource, OwnershipRequirement, OwnershipState,
    PolicySource,
)

from .context import AnalysisContext, EndpointContext
from .prompts import HYPOTHESES
from .providers.base import AgentError


BASIS_DETAILS = {
    HypothesisBasis.AUTHENTICATION_REQUIRED: (
        "운영자 제공 정책에 인증 요구가 명시되어 있습니다.",
        "문서화된 인증 요구를 보호 기능의 진입 단계에 적용합니다.",
    ),
    HypothesisBasis.OBJECT_REFERENCE_SIGNAL: (
        "요청에서 객체를 참조할 수 있는 구조가 관찰됐습니다.",
        "관찰된 요청 구조가 객체 선택에 쓰이는지 확인하고 해당 객체의 접근 범위를 명시합니다.",
    ),
    HypothesisBasis.OWNER_ONLY_POLICY: (
        "운영자 제공 정책에 소유자 제한이 명시되어 있습니다.",
        "문서화된 소유자 제한을 적용하고 컬렉션은 허용된 객체 범위로 제한합니다.",
    ),
    HypothesisBasis.LINKED_OBJECT_EVIDENCE: (
        "연결된 검증 메타데이터에 객체 참조 또는 소유 관계가 있습니다.",
        "기존 사례에 연결된 객체 범위와 접근 정책을 대조합니다.",
    ),
    HypothesisBasis.ROLE_POLICY: (
        "운영자 제공 정책에 허용 역할이 지정되어 있습니다.",
        "해당 기능의 허용 역할을 서버의 인가 정책과 일치시킵니다.",
    ),
    HypothesisBasis.POSSIBLE_PROTECTED_FUNCTION: (
        "기능 문맥과 인증 관련 관찰이 보호 경계 검토의 근거를 제공합니다.",
        "해당 기능에 대한 기대 인증 정책을 문서화하고 서버 측 인증 적용 범위를 검토합니다.",
    ),
    HypothesisBasis.POSSIBLE_OBJECT_SCOPE: (
        "기능 문맥과 데이터 구조가 객체별 또는 사용자별 접근 범위 검토의 근거를 제공합니다.",
        "조회 결과와 컬렉션이 요청 주체에게 허용된 범위로 제한되는지 검토합니다.",
    ),
    HypothesisBasis.POSSIBLE_ROLE_BOUNDARY: (
        "기능 문맥과 인증·역할 관련 관찰이 함수별 접근 경계 검토의 근거를 제공합니다.",
        "허용 역할이 필요한 기능인지 확인하고 함수별 접근 정책을 문서화합니다.",
    ),
}
RATIONALES = {
    Category.MISSING_AUTHENTICATION: ReviewReason.AUTHENTICATION_POLICY_NEEDS_REVIEW,
    Category.BOLA: ReviewReason.OBJECT_OWNERSHIP_POLICY_NEEDS_REVIEW,
    Category.BFLA: ReviewReason.FUNCTION_ROLE_POLICY_NEEDS_REVIEW,
}
OBJECT_LOCATIONS = {
    ObjectReferenceSignal.PATH_PARAMETER: "정규화된 경로 매개변수",
    ObjectReferenceSignal.QUERY_FIELD: "요청 쿼리",
    ObjectReferenceSignal.REQUEST_BODY_FIELD: "요청 본문",
    ObjectReferenceSignal.OPAQUE_PATH_SEGMENT: "영숫자 혼합 경로 구간",
    ObjectReferenceSignal.RESPONSE_BODY_FIELD: "응답 본문",
}
RESOURCE_FAMILIES = {FunctionFamily.RESOURCE_READ, FunctionFamily.RESOURCE_WRITE, FunctionFamily.PROFILE}
FUNCTION_DESCRIPTIONS = {
    FunctionFamily.SESSION_MANAGEMENT: "세션 또는 인증 관련 기능으로 분류했습니다.",
    FunctionFamily.PROFILE: "사용자 프로필 또는 자기 범위 조회 기능으로 분류했습니다.",
    FunctionFamily.RESOURCE_READ: "리소스 조회 기능으로 분류했습니다.",
    FunctionFamily.RESOURCE_WRITE: "리소스 변경 기능으로 분류했습니다.",
    FunctionFamily.ADMINISTRATION: "관리 또는 권한 관련 기능으로 분류했습니다.",
    FunctionFamily.UNKNOWN: "현재 관찰로 기능 유형을 특정하기 어렵습니다.",
}
REVIEW_REQUIREMENTS = {
    Category.MISSING_AUTHENTICATION: "기대 인증 정책, 관찰의 인증 상태, 확인된 접근 결과",
    Category.BOLA: "객체 범위 정책, 소유 관계, 확인된 접근 결과",
    Category.BFLA: "함수별 허용 역할, 확인된 주체 역할, 확인된 접근 결과",
}
INSUFFICIENT_SIGNALS = {
    Category.MISSING_AUTHENTICATION: "명시적 인증 요구 또는 보호 기능을 뒷받침하는 관찰 조합이 부족합니다.",
    Category.BOLA: "객체 참조, 사용자별 접근 범위 또는 연결된 소유권 증거가 부족합니다.",
    Category.BFLA: "명시적 역할 정책 또는 함수별 접근 경계를 뒷받침하는 관찰 조합이 부족합니다.",
}


def _links(aliases: tuple[str, ...], mapping: dict[str, UUID]) -> tuple[UUID, ...]:
    if len(set(aliases)) != len(aliases) or any(alias not in mapping for alias in aliases):
        raise AgentError("model referenced missing or out-of-scope data", reason=ActivityReason.INVALID_ANALYSIS)
    return tuple(mapping[alias] for alias in aliases)


def _object_evidence(row: EvidenceMetadata) -> bool:
    return row.category is Category.BOLA and (row.has_resource_reference or row.ownership is not OwnershipState.UNKNOWN)


def _basis(category: Category, selected: EndpointContext) -> tuple[HypothesisBasis, ...]:
    details = selected.details
    facts = details.observations
    family = details.endpoint.function_hint
    auth_observed = bool(facts.request_auth_signals or facts.session_signals or {401, 403}.intersection(facts.status_codes))
    structured = bool({"object", "array"}.intersection(facts.response_body_kinds))
    object_signals = set(facts.object_reference_signals)
    if category is Category.MISSING_AUTHENTICATION:
        if details.authentication_policy is AuthenticationPolicy.REQUIRED:
            return (HypothesisBasis.AUTHENTICATION_REQUIRED,)
        if details.authentication_policy in {AuthenticationPolicy.UNKNOWN, AuthenticationPolicy.CONFLICTING}:
            if ((family in {FunctionFamily.PROFILE, FunctionFamily.ADMINISTRATION} and auth_observed)
                    or (family is FunctionFamily.PROFILE and structured and BodyFieldSignal.SUBJECT in facts.body_field_signals)
                    or (family in RESOURCE_FAMILIES and auth_observed and structured)):
                return (HypothesisBasis.POSSIBLE_PROTECTED_FUNCTION,)
        return ()
    if category is Category.BFLA:
        if any(row.has_allowed_roles for row in details.operator_policies):
            return (HypothesisBasis.ROLE_POLICY,)
        role_field = BodyFieldSignal.ROLE in facts.body_field_signals
        if ((family is FunctionFamily.ADMINISTRATION and (auth_observed or role_field))
                or (family is FunctionFamily.RESOURCE_WRITE and role_field and auth_observed)):
            return (HypothesisBasis.POSSIBLE_ROLE_BOUNDARY,)
        return ()
    if category is not Category.BOLA:
        raise AgentError("model returned an unsupported category", reason=ActivityReason.INVALID_ANALYSIS)
    basis = []
    direct_refs = object_signals & {
        ObjectReferenceSignal.PATH_PARAMETER, ObjectReferenceSignal.QUERY_FIELD, ObjectReferenceSignal.REQUEST_BODY_FIELD,
    }
    opaque_ref = ObjectReferenceSignal.OPAQUE_PATH_SEGMENT in object_signals and (
        family in RESOURCE_FAMILIES or auth_observed or ObjectReferenceSignal.RESPONSE_BODY_FIELD in object_signals
    )
    if family is not FunctionFamily.SESSION_MANAGEMENT and (direct_refs or opaque_ref):
        basis.append(HypothesisBasis.OBJECT_REFERENCE_SIGNAL)
    elif ((ObjectReferenceSignal.RESPONSE_BODY_FIELD in object_signals and family in RESOURCE_FAMILIES and auth_observed)
          or (BodyFieldSignal.OWNERSHIP in facts.body_field_signals and family in RESOURCE_FAMILIES)):
        basis.append(HypothesisBasis.POSSIBLE_OBJECT_SCOPE)
    if any(row.ownership is OwnershipRequirement.OWNER_ONLY for row in details.operator_policies):
        basis.append(HypothesisBasis.OWNER_ONLY_POLICY)
    if any(_object_evidence(row) for row in selected.evidence.evidence):
        basis.append(HypothesisBasis.LINKED_OBJECT_EVIDENCE)
    return tuple(basis)


def review_basis(selected: EndpointContext) -> dict[Category, tuple[HypothesisBasis, ...]]:
    return {category: _basis(category, selected) for category in Category}


def _evidence_gaps(category: Category, selected: EndpointContext) -> set[EvidenceGap]:
    evidence = [item for item in selected.evidence.evidence if item.category is category]
    gaps = set()
    if not evidence:
        gaps.add(EvidenceGap.LINKED_OPERATOR_EVIDENCE)
    if not any(item.authentication is not AuthenticationState.UNKNOWN for item in evidence):
        gaps.add(EvidenceGap.AUTHENTICATION_STATE)
    if not any(item.completeness is Completeness.COMPLETE and item.access_proof is not AccessProof.UNKNOWN
               for item in evidence):
        gaps.add(EvidenceGap.CONFIRMED_ACCESS_OUTCOME)
    if category is Category.BOLA:
        if not any(item.ownership is not OwnershipState.UNKNOWN for item in evidence):
            gaps.add(EvidenceGap.OWNERSHIP_RELATION)
        if not any(item.ownership is not OwnershipRequirement.UNKNOWN
                   for item in selected.details.operator_policies):
            gaps.add(EvidenceGap.EXPECTED_POLICY)
    if category is Category.MISSING_AUTHENTICATION and selected.details.authentication_policy is not AuthenticationPolicy.REQUIRED:
        gaps.add(EvidenceGap.EXPECTED_POLICY)
    if category is Category.BFLA:
        if not any(item.has_confirmed_role for item in evidence):
            gaps.add(EvidenceGap.SUBJECT_ROLE)
        if not any(row.has_allowed_roles for row in selected.details.operator_policies):
            gaps.add(EvidenceGap.EXPECTED_POLICY)
    return gaps


def materialize(draft: AnalysisDraft, context: AnalysisContext) -> tuple[EndpointAnalysis, ...]:
    aliases = [item.endpoint_ref for item in draft.endpoints]
    if len(aliases) != len(context.endpoints) or set(aliases) != context.endpoints.keys():
        raise AgentError("model returned missing, duplicate or out-of-scope endpoints",
                         reason=ActivityReason.INVALID_ANALYSIS)

    results = []
    for row in draft.endpoints:
        selected = context.endpoints[row.endpoint_ref]
        details = selected.details
        policies = details.operator_policies
        auth_policy = details.authentication_policy
        auth_known = auth_policy not in {AuthenticationPolicy.UNKNOWN, AuthenticationPolicy.CONFLICTING}
        authorization_documented = any(
            policy.has_allowed_roles or policy.ownership is not OwnershipRequirement.UNKNOWN for policy in policies
        )
        if (row.authentication_context is ContextAssessment.POLICY_DOCUMENTED
                and auth_policy is AuthenticationPolicy.UNKNOWN):
            raise AgentError("model reported undocumented authentication policy", reason=ActivityReason.INVALID_ANALYSIS)
        if row.authorization_context is ContextAssessment.POLICY_DOCUMENTED and not authorization_documented:
            raise AgentError("model reported undocumented authorization policy", reason=ActivityReason.INVALID_ANALYSIS)
        if len({item.category for item in row.hypotheses}) != len(row.hypotheses):
            raise AgentError("model returned duplicate hypothesis categories", reason=ActivityReason.INVALID_ANALYSIS)

        hypotheses = []
        reviews = []
        suggestions = {item.category: item for item in row.hypotheses}
        for category, basis in review_basis(selected).items():
            hypothesis = suggestions.get(category)
            evidence_refs = hypothesis.related_evidence_refs if hypothesis else ()
            finding_refs = hypothesis.existing_validation_refs if hypothesis else ()
            evidence_ids = _links(evidence_refs, selected.evidence_ids)
            finding_ids = _links(finding_refs, selected.finding_ids)
            if any(item.category is not category for item in selected.evidence.evidence
                   if item.evidence_ref in evidence_refs):
                raise AgentError("model referenced evidence for a different category",
                                 reason=ActivityReason.INVALID_ANALYSIS)
            if any(item.category is not category for item in selected.findings.findings
                   if item.finding_ref in finding_refs):
                raise AgentError("model referenced a finding for a different category",
                                 reason=ActivityReason.INVALID_ANALYSIS)
            if basis:
                disposition = ReviewDisposition.REVIEW_CANDIDATE
                reason = "관찰·정책·연결 증거를 바탕으로 점검자 검토 대상으로 분류했습니다."
            elif (category is Category.MISSING_AUTHENTICATION
                  and auth_policy is AuthenticationPolicy.PUBLIC_AUTHENTICATION_ENTRYPOINT):
                disposition = ReviewDisposition.PUBLIC_AUTH_ENTRY
                reason = "운영자 정책에 공개 인증 진입점으로 명시되어 있습니다."
            elif category is Category.MISSING_AUTHENTICATION and auth_policy is AuthenticationPolicy.OPTIONAL:
                disposition = ReviewDisposition.OPTIONAL_AUTH_POLICY
                reason = "운영자 정책에서 인증을 선택 사항으로 명시했습니다."
            else:
                disposition = ReviewDisposition.INSUFFICIENT_SIGNALS
                reason = INSUFFICIENT_SIGNALS[category]
            reviews.append(CategoryReview(category=category, disposition=disposition, reason=reason))
            if not basis:
                continue
            text, guidance = HYPOTHESES[category]
            if HypothesisBasis.LINKED_OBJECT_EVIDENCE in basis:
                object_ids = tuple(selected.evidence_ids[item.evidence_ref]
                                   for item in selected.evidence.evidence if _object_evidence(item))
                evidence_ids = tuple(dict.fromkeys(evidence_ids + object_ids))
            gaps = set(hypothesis.missing_evidence if hypothesis else ()) | _evidence_gaps(category, selected)
            rationale = RATIONALES[category]
            if finding_ids and hypothesis and hypothesis.hypothesis_rationale is ReviewReason.EXISTING_VALIDATION_NEEDS_REVIEW:
                rationale = hypothesis.hypothesis_rationale
            facts = [BASIS_DETAILS[item][0] for item in basis]
            actions = [BASIS_DETAILS[item][1] for item in basis]
            if HypothesisBasis.OBJECT_REFERENCE_SIGNAL in basis:
                locations = ", ".join(OBJECT_LOCATIONS[item] for item in details.observations.object_reference_signals)
                facts.append(f"객체 참조 후보 위치는 {locations}입니다.")
                actions.append(f"{locations}에서 객체를 선택하는 경우 그 위치에 따른 객체 접근 정책을 검토합니다.")
            if details.observations.status_codes:
                statuses = ", ".join(str(code) for code in details.observations.status_codes)
                facts.append(f"관찰된 HTTP 상태는 {statuses}입니다.")
            hypotheses.append(AnalysisHypothesis(
                category=category,
                security_hypothesis=" ".join([text, *facts]),
                hypothesis_rationale=rationale, related_evidence_ids=evidence_ids, existing_validation_ids=finding_ids,
                missing_evidence=tuple(sorted(gaps)), analysis_priority=hypothesis.analysis_priority if hypothesis else Priority.LOW,
                remediation_guidance=" ".join([guidance, *actions]),
                basis=basis,
                uncertainty=(HypothesisUncertainty.POLICY_UNKNOWN_OR_CONFLICTING if EvidenceGap.EXPECTED_POLICY in gaps
                             else HypothesisUncertainty.VERIFICATION_REQUIRED),
                review_requirement=REVIEW_REQUIREMENTS[category],
            ))

        hint = details.endpoint
        limitations = set(row.analysis_limitations) | {Limitation.OBSERVATION_ONLY}
        if not auth_known or not authorization_documented or any(item.missing_evidence for item in hypotheses):
            limitations.add(Limitation.EVIDENCE_GAPS)
        if hint.path_hint != selected.reference.normalized_path:
            limitations.add(Limitation.PATH_HINT_LOSS)
        if any(policy.source is PolicySource.SYNTHETIC_FIXTURE for policy in policies):
            limitations.add(Limitation.SYNTHETIC_POLICY)
        if (any(item.source is EvidenceSource.SYNTHETIC_FIXTURE for item in selected.evidence.evidence)
                or any(EvidenceSource.SYNTHETIC_FIXTURE in item.evidence_sources for item in selected.findings.findings)):
            limitations.add(Limitation.SYNTHETIC_EVIDENCE)
        results.append(EndpointAnalysis(
            endpoint_ref=row.endpoint_ref, inventory_traffic_ids=selected.traffic_ids,
            endpoint=selected.reference.model_copy(update={"normalized_path": hint.path_hint, "method": hint.method}),
            api_function_summary=row.api_function_summary,
            authentication_context=ContextAssessment.POLICY_DOCUMENTED if auth_known else ContextAssessment.NEEDS_REVIEW,
            authorization_context=ContextAssessment.POLICY_DOCUMENTED if authorization_documented else row.authorization_context,
            hypotheses=tuple(hypotheses), analysis_limitations=tuple(sorted(limitations)),
            existing_validation=selected.findings.findings, existing_validation_ids=tuple(selected.finding_ids.values()),
            authentication_policy=auth_policy, observations=details.observations, operator_policies=policies,
            has_linked_evidence=bool(details.evidence_refs),
            category_reviews=tuple(reviews),
            function_description=FUNCTION_DESCRIPTIONS[row.api_function_summary],
        ))
    return tuple(results)
