"""Build a minimal, single-scan projection without copying raw HTTP data."""

import json
from collections import defaultdict
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import UUID

from app.discovery.engine import normalize_path
from app.schemas.agent import (
    EndpointDetails, EndpointHint, EvidenceList, EvidenceMetadata, FindingList, FindingMetadata,
    ObservationFacts, PolicyMetadata,
)
from app.schemas.discovery import DiscoveryResult
from app.schemas.traffic import TrafficRecord
from app.schemas.validation import EndpointReference, ExpectedAccessPolicy, ObservedEvidence, ValidationReport

from .providers.base import AgentError

# Only generic route labels are released. Arbitrary path segments can carry secrets or instructions.
PATH_TERMS = frozenset({
    "api", "auth", "login", "logout", "session", "sessions", "profile", "profiles",
    "me", "account", "accounts", "transaction", "transactions", "user", "users",
    "admin", "roles", "permissions", "resource", "resources", "settings", "items", "health",
    "v1", "v2", "v3", "{int}", "{uuid}",
})
METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
RESOURCE_TYPES = frozenset({"fetch", "xhr", "document", "other", "eventsource"})
MEDIA_TYPES = frozenset({"application/json", "application/problem+json", "text/html"})


def _path_hint(path: str) -> str:
    return "/".join(part if not part or part in PATH_TERMS else "{segment}" for part in path.split("/"))


def _body_kind(value) -> str:
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    return "omitted" if value is None else "scalar"


def json_data(value) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


@dataclass(frozen=True)
class EndpointContext:
    reference: EndpointReference
    traffic_ids: tuple[UUID, ...]
    details: EndpointDetails
    evidence: EvidenceList
    findings: FindingList
    evidence_ids: dict[str, UUID]
    finding_ids: dict[str, UUID]


@dataclass(frozen=True)
class AnalysisContext:
    scan_id: UUID
    endpoints: dict[str, EndpointContext]

    def size(self) -> int:
        return sum(
            len(model.model_dump_json().encode("utf-8"))
            for endpoint in self.endpoints.values()
            for model in (endpoint.details, endpoint.evidence, endpoint.findings)
        )


def build_context(
    inventory: DiscoveryResult,
    *,
    scan_id: UUID | None = None,
    traffic: tuple[TrafficRecord, ...] = (),
    policies: tuple[ExpectedAccessPolicy, ...] = (),
    evidence: tuple[ObservedEvidence, ...] = (),
    validation: ValidationReport | None = None,
    max_context_bytes: int = 24000,
) -> AnalysisContext:
    scans = {endpoint.scan_id for endpoint in inventory.endpoints}
    if scan_id is None:
        if len(scans) != 1:
            raise AgentError("select exactly one scan with discovered endpoints")
        scan_id = next(iter(scans))
    if scan_id not in scans:
        raise AgentError("scan has no discovered endpoints")

    scoped_traffic = tuple(row for row in traffic if row.scan_id == scan_id)
    raw_traffic = {row.traffic_id: row for row in scoped_traffic}
    if len(raw_traffic) != len(scoped_traffic):
        raise AgentError("duplicate traffic ID in selected scan")
    observations = {row.traffic_id: row.reason for row in inventory.observations}
    by_policy = defaultdict(list)
    by_evidence = defaultdict(list)
    by_finding = defaultdict(list)
    for row in policies:
        if row.endpoint.scan_id == scan_id:
            by_policy[row.endpoint].append(row)
    for row in evidence:
        if row.endpoint.scan_id == scan_id:
            by_evidence[row.endpoint].append(row)
    if validation is not None:
        for row in validation.findings:
            if row.scan_id == scan_id and row.endpoint is not None and row.endpoint.scan_id == scan_id:
                by_finding[row.endpoint].append(row)

    scoped = sorted(
        (item for item in inventory.endpoints if item.scan_id == scan_id),
        key=lambda item: (item.origin, item.method, item.normalized_path),
    )
    result = {}
    seen = set()
    seen_traffic = set()
    seen_evidence = set()
    seen_findings = set()
    for index, item in enumerate(scoped, 1):
        ref = EndpointReference.from_endpoint(item)
        if ref in seen:
            raise AgentError("duplicate endpoint in selected scan")
        seen.add(ref)
        alias = f"ep{index}"
        hint = EndpointHint(
            endpoint_ref=alias, method=item.method if item.method in METHODS else "OTHER",
            path_hint=_path_hint(item.normalized_path),
        )
        links = set(item.traffic_ids)
        if seen_traffic.intersection(links):
            raise AgentError("traffic reference belongs to multiple endpoints")
        seen_traffic.update(links)
        linked = [raw_traffic[tid] for tid in item.traffic_ids if tid in raw_traffic
                  and raw_traffic[tid].method == item.method and ref.matches_traffic(raw_traffic[tid].request_url)
                  and normalize_path(urlsplit(raw_traffic[tid].request_url).path or "/") == item.normalized_path]
        facts = ObservationFacts(
            status_codes=tuple(sorted({code for code in item.status_codes if 100 <= code <= 599})),
            resource_types=tuple(sorted(set(item.resource_types) & RESOURCE_TYPES)),
            classification_reasons=tuple(sorted({observations[tid] for tid in links if tid in observations})),
            content_types=tuple(sorted({row.response_content_type for row in linked
                                        if row.response_content_type in MEDIA_TYPES})),
            request_body_kinds=tuple(sorted({_body_kind(row.request_body) for row in linked})),
            response_body_kinds=tuple(sorted({_body_kind(row.response_body) for row in linked})),
        )
        policy_rows = tuple(
            PolicyMetadata(source=row.source, category=row.category, authentication=row.authentication_requirement,
                           ownership=row.ownership_requirement, has_allowed_roles=bool(row.allowed_roles),
                           expected_access=row.expected_access)
            for row in by_policy[ref]
        )
        evidence_rows = []
        evidence_ids = {}
        for row in by_evidence[ref]:
            if row.traffic_id not in links:
                continue
            if row.evidence_id in seen_evidence:
                raise AgentError("duplicate evidence ID in selected scan")
            seen_evidence.add(row.evidence_id)
            row_alias = f"{alias}-ev{len(evidence_rows) + 1}"
            evidence_ids[row_alias] = row.evidence_id
            evidence_rows.append(EvidenceMetadata(
                evidence_ref=row_alias, category=row.category, source=row.source, completeness=row.completeness,
                authentication=row.authentication, has_confirmed_role=row.role_id is not None,
                ownership=row.ownership, observed_access=row.observed_access, access_proof=row.access_proof,
                http_status=row.http_status,
            ))
        finding_rows = []
        finding_ids = {}
        for row in by_finding[ref]:
            if not set(row.traffic_ids) <= links:
                continue
            if row.finding_id in seen_findings:
                raise AgentError("duplicate finding ID in selected scan")
            seen_findings.add(row.finding_id)
            row_alias = f"{alias}-vf{len(finding_rows) + 1}"
            finding_ids[row_alias] = row.finding_id
            finding_rows.append(FindingMetadata(
                finding_ref=row_alias, category=row.category, status=row.status,
                evidence_sources=row.evidence_sources, missing_evidence=row.missing_evidence,
            ))
        result[alias] = EndpointContext(
            reference=ref, traffic_ids=item.traffic_ids,
            details=EndpointDetails(
                endpoint=hint, observations=facts, operator_policies=policy_rows,
                evidence_refs=tuple(evidence_ids), validation_refs=tuple(finding_ids),
            ),
            evidence=EvidenceList(evidence=tuple(evidence_rows)), findings=FindingList(findings=tuple(finding_rows)),
            evidence_ids=evidence_ids, finding_ids=finding_ids,
        )

    context = AnalysisContext(scan_id, result)
    if context.size() > max_context_bytes:
        raise AgentError("analysis context exceeds the configured size limit")
    return context
