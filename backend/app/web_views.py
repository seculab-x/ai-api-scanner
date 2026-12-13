"""Local dashboard projections. Never serialize raw browser result records."""

from collections import Counter

from app.agent.context import PATH_TERMS, _observation_detail
from app.discovery.engine import normalize_path
from app.schemas.traffic import TrafficRecord


# These are local display terms. They do not participate in Agent context building.
LOCAL_NAMESPACES = frozenset({
    "billing", "commerce", "community", "identity", "inventory", "media", "notifications", "workshop",
})
LOCAL_ROUTE_TERMS = frozenset({
    "categories", "category", "community", "dashboard", "images", "mechanic", "mechanics", "merchant",
    "order", "orders", "post", "posts", "product", "products", "service", "services", "shop", "status",
    "vehicle", "vehicles", "videos",
})
OBJECT_COLLECTIONS = frozenset({
    "accounts", "categories", "images", "items", "mechanics", "orders", "permissions", "posts", "products",
    "profiles", "records", "resources", "roles", "services", "sessions", "transactions", "users", "vehicles", "videos",
})
PATH_PARAMETERS = frozenset({"{int}", "{uuid}"})


def display_path(value: str) -> str:
    return "/".join(part if not part or part in PATH_TERMS else "{segment}" for part in value.split("/"))


def local_inventory_path(normalized: str) -> str:
    """Display observed structural terms and mask ambiguous literal positions."""
    segments = normalized.removeprefix("/").split("/")
    namespaced = len(segments) >= 2 and segments[0] in LOCAL_NAMESPACES and segments[1] == "api"
    api_route = segments[0] == "api" or namespaced
    terms = PATH_TERMS | LOCAL_ROUTE_TERMS if api_route else PATH_TERMS
    static_prefix = True
    previous = ""
    projected = []
    for index, segment in enumerate(segments):
        if not segment:
            projected.append("")
            static_prefix = False
        elif segment in PATH_PARAMETERS:
            projected.append(segment)
            static_prefix = False
        elif static_prefix and previous not in OBJECT_COLLECTIONS and (
            segment in terms or (index == 0 and namespaced)
        ):
            projected.append(segment)
        else:
            projected.append("{segment}")
            static_prefix = False
        previous = segment
    return "/" + "/".join(projected)


def inventory_view(inventory, traffic: tuple[TrafficRecord, ...]) -> list[dict]:
    if not inventory.endpoints:
        return []
    index = {item.traffic_id: item for item in traffic}
    rows = []
    ordered = sorted(inventory.endpoints, key=lambda row: (row.origin, row.method, row.normalized_path))
    display_paths = [local_inventory_path(row.normalized_path) for row in ordered]
    display_counts = Counter((row.method, path) for row, path in zip(ordered, display_paths, strict=True))
    for number, (row, path) in enumerate(zip(ordered, display_paths, strict=True), 1):
        observations = [
            _observation_detail(position, index[traffic_id], row.normalized_path)
            for position, traffic_id in enumerate(row.traffic_ids, 1)
        ]
        rows.append({
            "endpoint_ref": f"ep{number}", "method": row.method,
            "observed_paths": sorted({local_inventory_path(normalize_path(path)) for path in row.observed_paths}),
            "normalized_path": path, "display_path_collision": display_counts[row.method, path] > 1,
            "resource_types": row.resource_types,
            "status_codes": row.status_codes, "observation_count": row.observation_count,
            "request_auth_signals": sorted({signal for detail in observations for signal in detail.request_auth}),
            "observations": [
                detail.model_dump(mode="json") | {"traffic_id": str(traffic_id)}
                for detail, traffic_id in zip(observations, row.traffic_ids, strict=True)
            ],
        })
    return rows


def visible_candidate(candidate) -> dict:
    # DOM labels may contain customer or session data. Candidate numbers and fixed
    # descriptors are enough to bind approvals to the live browser review.
    return {
        "number": candidate.number, "path": display_path(candidate.path) if candidate.path else None,
        "current_page": candidate.current_page, "navigation_type": candidate.navigation_type,
        "context": candidate.context, "reasons": candidate.reasons, "identification": candidate.identification,
        "approval_eligible": candidate.approval_eligible, "action_eligible": candidate.action_eligible,
        "conditions": candidate.conditions,
    }
