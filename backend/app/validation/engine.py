"""Evaluate explicit access policies against linked, pre-existing evidence."""

from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime
from uuid import NAMESPACE_URL, UUID, uuid5

from app.schemas.discovery import DiscoveredEndpoint, DiscoveryResult
from app.schemas.traffic import TrafficRecord
from app.schemas.validation import (
    AccessDecision as Access,
    Category,
    EndpointReference,
    EvidenceSource,
    ExpectedAccessPolicy,
    ObservedEvidence,
    PolicySource,
    Reason,
    ValidationFinding,
    ValidationReport,
    ValidationStatus as Status,
)

from .evidence import check_evidence, evidence_agrees
from .policy import check_policy

GUIDANCE = {
    Category.MISSING_AUTHENTICATION: "보호 기능에 진입하기 전에 서버에서 인증 상태를 검사합니다.",
    Category.BOLA: "대상 객체를 반환하기 전에 서버에서 요청 주체의 객체 접근 권한을 검사합니다.",
    Category.BFLA: "보호 기능을 실행하기 전에 서버에서 요청 주체의 역할과 접근 권한을 검사합니다.",
}


def _case_issues(
    anchor: ExpectedAccessPolicy | ObservedEvidence,
    policies: list[ExpectedAccessPolicy],
    rows: list[ObservedEvidence],
    endpoints: list[DiscoveredEndpoint],
    traffic: dict[UUID, TrafficRecord] | None,
) -> set[Reason]:
    issues = set()
    if not policies:
        issues.add(Reason.POLICY_MISSING)
    elif len(policies) != 1:
        issues.add(Reason.POLICY_AMBIGUOUS)
    elif policies[0].expected_access is Access.UNKNOWN:
        issues.add(Reason.POLICY_UNSPECIFIED)
    if not rows:
        issues.add(Reason.EVIDENCE_MISSING)
    if len(endpoints) != 1 or any(
        (item.endpoint, item.category) != (anchor.endpoint, anchor.category)
        for item in [*policies, *rows]
    ):
        issues.add(Reason.REFERENCE_MISMATCH)
    if rows and not evidence_agrees(rows):
        issues.add(Reason.EVIDENCE_CONFLICT)
    sources = {row.source for row in rows}
    if len(sources) > 1 or (
        EvidenceSource.OPERATOR_OBSERVATION in sources
        and any(policy.source is PolicySource.SYNTHETIC_FIXTURE for policy in policies)
    ):
        issues.add(Reason.SOURCE_CONFLICT)
    if Reason.REFERENCE_MISMATCH in issues:
        return issues
    for row in rows:
        evidence_issue = check_evidence(row, endpoints[0], traffic)
        if evidence_issue is not None:
            issues.add(evidence_issue)
        if len(policies) == 1:
            policy_issue = check_policy(policies[0], row)
            if policy_issue is not None:
                issues.add(policy_issue)
    return issues


def _make_finding(
    anchor: ExpectedAccessPolicy | ObservedEvidence,
    policies: list[ExpectedAccessPolicy],
    rows: list[ObservedEvidence],
    issues: set[Reason],
    endpoint: EndpointReference | None,
    created_at: datetime,
) -> ValidationFinding:
    policy = policies[0] if len(policies) == 1 else None
    expected = policy.expected_access if policy is not None else Access.UNKNOWN
    if issues & {Reason.POLICY_UNSPECIFIED, Reason.POLICY_CONTEXT_CONFLICT}:
        expected = Access.UNKNOWN

    observed = Access.UNKNOWN
    guidance = None
    missing = tuple(sorted(issues))
    if issues:
        status, reasons = Status.INCONCLUSIVE, missing
    else:
        observed = rows[0].observed_access
        if expected == observed:
            status, reasons = Status.PASS, (Reason.MATCHED_POLICY,)
        elif expected is Access.DENY:
            status, reasons = Status.VULNERABLE, (Reason.UNEXPECTED_ACCESS,)
            guidance = GUIDANCE[anchor.category]
        else:
            status, reasons = Status.POLICY_MISMATCH, (Reason.UNEXPECTED_DENIAL,)

    return ValidationFinding(
        finding_id=uuid5(NAMESPACE_URL, f"urn:ai-api-scanner:validation:{anchor.endpoint.scan_id}:{anchor.case_id}"),
        case_id=anchor.case_id, scan_id=anchor.endpoint.scan_id, endpoint=endpoint,
        category=anchor.category, status=status, expected_access=expected, observed_access=observed,
        policy_id=policy.policy_id if policy is not None else None,
        evidence_ids=tuple(sorted({row.evidence_id for row in rows})),
        traffic_ids=tuple(sorted({row.traffic_id for row in rows if row.traffic_id is not None})),
        evidence_sources=tuple(sorted({row.source for row in rows})),
        decision_reasons=reasons, missing_evidence=missing,
        remediation_guidance=guidance, created_at=created_at,
    )


def validate(
    inventory: DiscoveryResult,
    policies: Iterable[ExpectedAccessPolicy],
    evidence: Iterable[ObservedEvidence],
    *,
    traffic: Iterable[TrafficRecord] | None = None,
    created_at: datetime | None = None,
) -> ValidationReport:
    """Return one finding per case UUID and count each outcome once."""
    endpoints = defaultdict(list)
    traffic_refs: Counter[UUID] = Counter()
    for endpoint in inventory.endpoints:
        endpoints[EndpointReference.from_endpoint(endpoint)].append(endpoint)
        traffic_refs.update(set(endpoint.traffic_ids))
    traffic_by_id = None
    if traffic is not None:
        traffic_rows = tuple(traffic)
        counts = Counter(row.traffic_id for row in traffic_rows)
        traffic_by_id = {row.traffic_id: row for row in traffic_rows if counts[row.traffic_id] == 1}

    policies = tuple(dict.fromkeys(policies))
    evidence = tuple(dict.fromkeys(evidence))
    policy_ids = Counter(policy.policy_id for policy in policies)
    evidence_ids = Counter(row.evidence_id for row in evidence)
    policies_by_case = defaultdict(list)
    evidence_by_case = defaultdict(list)
    for policy in policies:
        policies_by_case[policy.case_id].append(policy)
    for row in evidence:
        evidence_by_case[row.case_id].append(row)

    stamp = created_at if created_at is not None else datetime.now(UTC)
    findings = []
    for case_id in sorted(policies_by_case.keys() | evidence_by_case.keys()):
        rules = sorted(policies_by_case[case_id], key=lambda item: (item.policy_id, item.model_dump_json()))
        rows = sorted(evidence_by_case[case_id], key=lambda item: (item.evidence_id, item.model_dump_json()))
        anchor = rules[0] if rules else rows[0]
        matched = endpoints[anchor.endpoint]
        issues = _case_issues(anchor, rules, rows, matched, traffic_by_id)
        if any(row.traffic_id is not None and traffic_refs[row.traffic_id] != 1 for row in rows):
            issues.add(Reason.TRAFFIC_UNVERIFIED)
        if any(policy_ids[rule.policy_id] > 1 for rule in rules):
            issues.add(Reason.POLICY_AMBIGUOUS)
        if any(evidence_ids[row.evidence_id] > 1 for row in rows):
            issues.add(Reason.EVIDENCE_CONFLICT)
        endpoint = anchor.endpoint if len(matched) == 1 else None
        findings.append(_make_finding(anchor, rules, rows, issues, endpoint, stamp))

    totals = Counter(item.status for item in findings)
    categories = Counter((item.category, item.status) for item in findings)
    return ValidationReport(
        total_cases=len(findings),
        status_counts={status: totals[status] for status in Status},
        category_counts={category: {status: categories[category, status] for status in Status}
                         for category in Category},
        findings=tuple(findings),
    )
