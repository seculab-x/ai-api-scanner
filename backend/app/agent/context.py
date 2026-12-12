"""Build a minimal, single-scan projection without copying raw HTTP data."""

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from itertools import islice
from urllib.parse import urlsplit
from uuid import UUID

from app.discovery.engine import normalize_path
from app.schemas.agent import (
    ActivityReason, AuthenticationPolicy, BodyFieldSignal, EndpointDetails, EndpointHint, EvidenceList, EvidenceMetadata,
    FindingList, FindingMetadata, FunctionFamily, ObjectReferenceSignal, ObservationDetail, ObservationFacts, PolicyMetadata,
    RequestAuthSignal, SessionSignal,
)
from app.schemas.discovery import DiscoveryResult
from app.schemas.traffic import BodyType, FieldMeaning, TrafficRecord
from app.schemas.validation import (
    AuthenticationRequirement, EndpointReference, ExpectedAccessPolicy, ObservedEvidence, ValidationReport,
)

from .providers.base import AgentError

# Only generic route labels are released. Arbitrary path segments can carry secrets or instructions.
PATH_TERMS = frozenset({
    "api", "auth", "login", "logout", "session", "sessions", "profile", "profiles",
    "me", "account", "accounts", "transaction", "transactions", "user", "users",
    "admin", "roles", "permissions", "resource", "resources", "settings", "items", "health",
    "catalog", "search", "detail", "details", "list", "record", "records", "history", "manage", "management",
    "v1", "v2", "v3", "{int}", "{uuid}",
})
METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
RESOURCE_TYPES = frozenset({"fetch", "xhr", "document", "other", "eventsource"})
MEDIA_TYPES = frozenset({"application/json", "application/problem+json", "text/html"})
AUTH_HEADERS = {
    "authorization": RequestAuthSignal.AUTHORIZATION_HEADER,
    "cookie": RequestAuthSignal.COOKIE_HEADER,
    "x-api-key": RequestAuthSignal.API_KEY_HEADER,
}
SESSION_HEADERS = {
    "set-cookie": SessionSignal.SET_COOKIE_HEADER,
    "www-authenticate": SessionSignal.WWW_AUTHENTICATE_HEADER,
}
OBJECT_FIELDS = frozenset({"id", "objectid", "resourceid", "accountid", "userid", "itemid", "ownerid"})
BODY_FIELDS = {
    "user": BodyFieldSignal.SUBJECT, "userid": BodyFieldSignal.SUBJECT, "accountid": BodyFieldSignal.SUBJECT,
    "owner": BodyFieldSignal.OWNERSHIP, "ownerid": BodyFieldSignal.OWNERSHIP,
    "role": BodyFieldSignal.ROLE, "roles": BodyFieldSignal.ROLE,
    "permission": BodyFieldSignal.ROLE, "permissions": BodyFieldSignal.ROLE,
}
OPAQUE_SEGMENT = re.compile(r"[A-Za-z0-9_-]{5,64}", re.ASCII)
VERSION_SEGMENT = re.compile(r"v[0-9]+(?:[_-][0-9]+)*", re.IGNORECASE | re.ASCII)


def _structural_fields(value) -> set[str]:
    pending = [(value, 0)]
    fields = set()
    for _ in range(128):
        if not pending:
            break
        item, depth = pending.pop()
        if depth > 6:
            continue
        if isinstance(item, dict):
            for key, child in islice(item.items(), 32):
                if len(key) <= 48:
                    fields.add(key.lower().replace("_", "").replace("-", ""))
                if isinstance(child, (dict, list)):
                    pending.append((child, depth + 1))
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item[:16])
    return fields


def _function_hint(path: str, method: str) -> FunctionFamily:
    terms = set(path.split("/"))
    if terms & {"login", "logout", "session", "sessions"}:
        return FunctionFamily.SESSION_MANAGEMENT
    if terms & {"admin", "roles", "permissions"}:
        return FunctionFamily.ADMINISTRATION
    if terms & {"profile", "profiles", "me"}:
        return FunctionFamily.PROFILE
    if terms & {"account", "accounts", "transaction", "transactions", "user", "users", "resource", "resources", "items"}:
        if method in {"GET", "HEAD"}:
            return FunctionFamily.RESOURCE_READ
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            return FunctionFamily.RESOURCE_WRITE
    return FunctionFamily.UNKNOWN


def _observation_signals(path: str, linked: list[TrafficRecord]) -> tuple[
    tuple[ObjectReferenceSignal, ...], tuple[BodyFieldSignal, ...],
]:
    signals = set()
    fields = set()
    if set(path.split("/")) & {"{int}", "{uuid}"}:
        signals.add(ObjectReferenceSignal.PATH_PARAMETER)
    if any(OPAQUE_SEGMENT.fullmatch(part) and not VERSION_SEGMENT.fullmatch(part)
           and any(char.isalpha() for char in part) and any(char.isdigit() for char in part)
           for part in path.split("/") if part not in PATH_TERMS):
        signals.add(ObjectReferenceSignal.OPAQUE_PATH_SEGMENT)
    for row in linked:
        query = urlsplit(row.request_url).query
        if any(part.partition("=")[0].lower().replace("_", "").replace("-", "") in OBJECT_FIELDS
               for part in query.split("&", 128)[:128]):
            signals.add(ObjectReferenceSignal.QUERY_FIELD)
        request_fields = _structural_fields(row.request_body)
        response_fields = _structural_fields(row.response_body)
        if request_fields & OBJECT_FIELDS:
            signals.add(ObjectReferenceSignal.REQUEST_BODY_FIELD)
        if response_fields & OBJECT_FIELDS:
            signals.add(ObjectReferenceSignal.RESPONSE_BODY_FIELD)
        fields.update(BODY_FIELDS[key] for key in (request_fields | response_fields) & BODY_FIELDS.keys())
        for metadata, signal in ((row.request_body_metadata, ObjectReferenceSignal.REQUEST_BODY_FIELD),
                                 (row.response_body_metadata, ObjectReferenceSignal.RESPONSE_BODY_FIELD)):
            if metadata is None:
                continue
            meanings = {item.meaning for item in metadata.fields}
            if FieldMeaning.OBJECT_REFERENCE in meanings:
                signals.add(signal)
            fields.update(BodyFieldSignal(meaning.value + "_field")
                          if meaning is not FieldMeaning.ROLE else BodyFieldSignal.ROLE
                          for meaning in meanings - {FieldMeaning.OBJECT_REFERENCE})
    return tuple(sorted(signals)), tuple(sorted(fields))


def _authentication_policy(policies: tuple[PolicyMetadata, ...]) -> AuthenticationPolicy:
    requirements = {row.authentication for row in policies} - {AuthenticationRequirement.UNKNOWN}
    public_entrypoint = any(row.public_authentication_entrypoint for row in policies)
    if len(requirements) > 1 or (public_entrypoint and AuthenticationRequirement.REQUIRED in requirements):
        return AuthenticationPolicy.CONFLICTING
    if public_entrypoint:
        return AuthenticationPolicy.PUBLIC_AUTHENTICATION_ENTRYPOINT
    if requirements == {AuthenticationRequirement.REQUIRED}:
        return AuthenticationPolicy.REQUIRED
    if requirements == {AuthenticationRequirement.OPTIONAL}:
        return AuthenticationPolicy.OPTIONAL
    return AuthenticationPolicy.UNKNOWN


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
    observation_details: tuple[ObservationDetail, ...] = ()
    observation_traffic_ids: tuple[UUID, ...] = ()
    approved_function_label: FunctionFamily | None = None


def _legacy_shape(value) -> BodyType | None:
    if isinstance(value, dict):
        return BodyType.OBJECT
    if isinstance(value, list):
        return BodyType.ARRAY
    return None


def _observation_detail(number: int, row: TrafficRecord, path: str) -> ObservationDetail:
    names = {key.lower() for key in row.request_headers}
    code = row.response_status_code
    object_signals, field_signals = _observation_signals(path, [row])
    return ObservationDetail(
        number=number, status=code if code is not None and 100 <= code <= 599 else None,
        request_auth=tuple(sorted(AUTH_HEADERS[name] for name in names & AUTH_HEADERS.keys())),
        request_body=row.request_body_metadata, response_body=row.response_body_metadata,
        legacy_request_shape=_legacy_shape(row.request_body) if row.request_body_metadata is None else None,
        legacy_response_shape=_legacy_shape(row.response_body) if row.response_body_metadata is None else None,
        object_signals=object_signals, field_signals=field_signals,
    )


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
    function_labels: dict[str, FunctionFamily] | None = None,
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
    labels = function_labels or {}
    if labels.keys() - {f"ep{index}" for index in range(1, len(scoped) + 1)}:
        raise AgentError("function label references an unknown endpoint")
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
            function_hint=labels.get(alias, _function_hint(item.normalized_path, item.method)),
        )
        links = set(item.traffic_ids)
        if seen_traffic.intersection(links):
            raise AgentError("traffic reference belongs to multiple endpoints")
        seen_traffic.update(links)
        linked = [raw_traffic[tid] for tid in item.traffic_ids if tid in raw_traffic
                  and raw_traffic[tid].method == item.method and ref.matches_traffic(raw_traffic[tid].request_url)
                  and normalize_path(urlsplit(raw_traffic[tid].request_url).path or "/") == item.normalized_path]
        request_headers = {name.lower() for row in linked for name in row.request_headers}
        response_headers = {name.lower() for row in linked for name in (row.response_headers or {})}
        object_signals, body_signals = _observation_signals(item.normalized_path, linked)
        facts = ObservationFacts(
            status_codes=tuple(sorted({code for code in item.status_codes if 100 <= code <= 599})),
            resource_types=tuple(sorted(set(item.resource_types) & RESOURCE_TYPES)),
            classification_reasons=tuple(sorted({observations[tid] for tid in links if tid in observations})),
            content_types=tuple(sorted({row.response_content_type for row in linked
                                        if row.response_content_type in MEDIA_TYPES})),
            request_body_kinds=tuple(sorted({_body_kind(row.request_body) for row in linked})),
            response_body_kinds=tuple(sorted({_body_kind(row.response_body) for row in linked})),
            request_count=item.observation_count,
            linked_request_count=len(linked),
            response_count=(sum(row.response_status_code is not None for row in linked)
                            if len(linked) == item.observation_count else None),
            request_auth_signals=tuple(sorted(AUTH_HEADERS[name] for name in request_headers & AUTH_HEADERS.keys())),
            session_signals=tuple(sorted(SESSION_HEADERS[name] for name in response_headers & SESSION_HEADERS.keys())),
            object_reference_signals=object_signals,
            body_field_signals=body_signals,
        )
        policy_rows = tuple(
            PolicyMetadata(source=row.source, category=row.category, authentication=row.authentication_requirement,
                           ownership=row.ownership_requirement, has_allowed_roles=bool(row.allowed_roles),
                           expected_access=row.expected_access,
                           public_authentication_entrypoint=row.public_authentication_entrypoint,
                           allowed_role_count=len(set(row.allowed_roles)))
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
                has_resource_reference=row.resource_id is not None,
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
                authentication_policy=_authentication_policy(policy_rows),
            ),
            evidence=EvidenceList(evidence=tuple(evidence_rows)), findings=FindingList(findings=tuple(finding_rows)),
            evidence_ids=evidence_ids, finding_ids=finding_ids,
            observation_details=tuple(_observation_detail(index, row, item.normalized_path)
                                      for index, row in enumerate(linked, 1)),
            observation_traffic_ids=tuple(row.traffic_id for row in linked),
            approved_function_label=labels.get(alias),
        )

    context = AnalysisContext(scan_id, result)
    if context.size() > max_context_bytes:
        raise AgentError("analysis context exceeds the configured size limit", reason=ActivityReason.CONTEXT_LIMIT)
    return context
