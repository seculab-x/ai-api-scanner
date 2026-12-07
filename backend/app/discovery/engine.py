"""Deterministic classification and endpoint grouping without network access."""

import ipaddress
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from urllib.parse import urlsplit
from uuid import UUID

from app.guardrails.scope import DEFAULT_PORTS, TargetScope
from app.schemas.discovery import (
    ClassificationReason as Reason,
    ClassifiedObservation,
    DiscoveredEndpoint,
    DiscoveryResult,
    DiscoverySummary,
    TrafficCategory as Category,
)
from app.schemas.traffic import CollectionStatus, TrafficRecord

STATIC_TYPES = frozenset({"stylesheet", "script", "image", "font", "media", "texttrack"})
METHOD = re.compile(r"[A-Z][A-Z0-9!#$%&'*+.^_\x60|~-]*", re.ASCII)
INTEGER = re.compile(r"[0-9]+", re.ASCII)
UUID_SEGMENT = re.compile(
    r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE | re.ASCII,
)


def _identity(record: TrafficRecord) -> tuple[str, str, str] | None:
    url = record.request_url.partition("#")[0]
    if not METHOD.fullmatch(record.method):
        return None
    try:
        parts = urlsplit(url)
        target_origin = f"{parts.scheme}://{parts.netloc}"
        scope = TargetScope([target_origin])
        if scope.check_url(url).decision != "allow":
            return None
        address = ipaddress.ip_address(parts.hostname)
    except ValueError:
        return None
    host = f"[{address}]" if address.version == 6 else str(address)
    port = parts.port if parts.port is not None else DEFAULT_PORTS[parts.scheme]
    return f"{parts.scheme}://{host}:{port}", record.method, parts.path or "/"


def normalize_path(path: str) -> str:
    segments = []
    for segment in path.split("/"):
        if INTEGER.fullmatch(segment):
            segment = "{int}"
        elif UUID_SEGMENT.fullmatch(segment):
            segment = "{uuid}"
        else:
            # Escape literal braces so a literal path cannot alias a placeholder.
            segment = segment.replace("{", "%7B").replace("}", "%7D")
        segments.append(segment)
    return "/".join(segments)


def _classify(record: TrafficRecord, valid_identity: bool) -> tuple[Category, Reason]:
    mime = (record.response_content_type or "").partition(";")[0].strip().lower()
    if not valid_identity:
        return Category.UNCLASSIFIED, Reason.INVALID_REQUEST_IDENTITY
    if record.resource_type in STATIC_TYPES:
        return Category.STATIC_RESOURCE, Reason.STATIC_RESOURCE_TYPE
    if record.collection_status is not CollectionStatus.COMPLETE or record.response_status_code is None:
        return Category.UNCLASSIFIED, Reason.INCOMPLETE_RESPONSE
    if record.resource_type == "document" and mime in {"text/html", "application/xhtml+xml"}:
        return Category.HTML_DOCUMENT, Reason.HTML_DOCUMENT
    if mime == "application/json" or (mime.startswith("application/") and mime.endswith("+json")):
        if record.resource_type in {"fetch", "xhr"}:
            return Category.API_CANDIDATE, Reason.JSON_FETCH_OR_XHR
        return Category.API_CANDIDATE, Reason.JSON_HTTP_RESPONSE
    return Category.UNCLASSIFIED, Reason.INSUFFICIENT_EVIDENCE


def discover(records: Iterable[TrafficRecord]) -> DiscoveryResult:
    observations = []
    groups: dict[tuple[UUID, str, str, str], list[tuple[TrafficRecord, str]]] = defaultdict(list)
    counts: Counter[Category] = Counter()
    for record in records:
        identity = _identity(record)
        category, reason = _classify(record, identity is not None)
        counts[category] += 1
        observations.append(ClassifiedObservation(traffic_id=record.traffic_id, category=category, reason=reason))
        if category is Category.API_CANDIDATE and identity is not None:
            origin, method, path = identity
            groups[record.scan_id, origin, method, normalize_path(path)].append((record, path))

    endpoints = tuple(
        DiscoveredEndpoint(
            scan_id=scan_id,
            origin=origin,
            method=method,
            normalized_path=path,
            observed_paths=tuple(sorted({observed for _, observed in group})),
            traffic_ids=tuple(record.traffic_id for record, _ in group),
            resource_types=tuple(sorted({record.resource_type for record, _ in group})),
            status_codes=tuple(sorted({record.response_status_code for record, _ in group
                                       if record.response_status_code is not None})),
            observation_count=len(group),
        )
        for (scan_id, origin, method, path), group in sorted(groups.items())
    )
    candidates = counts[Category.API_CANDIDATE]
    return DiscoveryResult(
        summary=DiscoverySummary(
            total_records=len(observations),
            api_candidates=candidates,
            html_documents=counts[Category.HTML_DOCUMENT],
            static_resources=counts[Category.STATIC_RESOURCE],
            unclassified=counts[Category.UNCLASSIFIED],
            unique_endpoints=len(endpoints),
            duplicates_removed=candidates - len(endpoints),
        ),
        endpoints=endpoints,
        observations=tuple(observations),
    )
