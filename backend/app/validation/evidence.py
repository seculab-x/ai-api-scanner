"""Verify declared observations against inventory and optional sanitized traffic."""

from urllib.parse import urlsplit
from uuid import UUID

from app.discovery.engine import normalize_path
from app.schemas.discovery import DiscoveredEndpoint
from app.schemas.traffic import CollectionStatus, TrafficRecord
from app.schemas.validation import (
    AccessDecision as Access,
    AccessProof,
    Completeness,
    ObservedEvidence,
    Reason,
)


def check_evidence(
    evidence: ObservedEvidence,
    endpoint: DiscoveredEndpoint,
    traffic: dict[UUID, TrafficRecord] | None,
) -> Reason | None:
    if evidence.subject_id is None and evidence.session_id is None:
        return Reason.SUBJECT_MISSING
    if evidence.completeness is not Completeness.COMPLETE:
        return Reason.EVIDENCE_INCOMPLETE
    if evidence.traffic_id is None or evidence.traffic_id not in endpoint.traffic_ids:
        return Reason.TRAFFIC_UNVERIFIED

    status = evidence.http_status
    if status is None or status >= 500:
        return Reason.EVIDENCE_INCOMPLETE
    if status not in endpoint.status_codes:
        return Reason.TRAFFIC_UNVERIFIED
    if traffic is None:
        if len(set(endpoint.status_codes)) != 1 or evidence.session_id is not None:
            return Reason.TRAFFIC_UNVERIFIED
    else:
        record = traffic.get(evidence.traffic_id)
        if record is None or (record.scan_id, record.method) != (endpoint.scan_id, endpoint.method):
            return Reason.TRAFFIC_UNVERIFIED
        if not evidence.endpoint.matches_traffic(record.request_url):
            return Reason.TRAFFIC_UNVERIFIED
        if normalize_path(urlsplit(record.request_url).path or "/") != endpoint.normalized_path:
            return Reason.TRAFFIC_UNVERIFIED
        if record.collection_status is not CollectionStatus.COMPLETE:
            return Reason.EVIDENCE_INCOMPLETE
        if record.response_status_code != status:
            return Reason.TRAFFIC_UNVERIFIED
        if evidence.session_id is not None and record.session_id != evidence.session_id:
            return Reason.TRAFFIC_UNVERIFIED

    if evidence.observed_access is Access.ALLOW:
        if 200 <= status < 300 and evidence.access_proof is AccessProof.PROTECTED_ACCESS_VERIFIED:
            return None
    elif evidence.observed_access is Access.DENY:
        if status in {401, 403, 404} and evidence.access_proof is AccessProof.ACCESS_DENIAL_VERIFIED:
            return None
    return Reason.ACCESS_UNVERIFIED


def evidence_agrees(rows: list[ObservedEvidence]) -> bool:
    return len({
        (row.subject_id, row.session_id, row.resource_id, row.authentication, row.role_id, row.ownership,
         row.observed_access)
        for row in rows
    }) == 1
