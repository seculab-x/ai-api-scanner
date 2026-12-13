import json
from uuid import uuid4

import pytest

from app.agent.context import build_context
from app.discovery import discover
from app.web_views import inventory_view


@pytest.mark.parametrize(("path", "display"), [
    ("/billing/api/v2/user/dashboard", "/billing/api/v2/user/dashboard"),
    ("/api/vehicles/948731", "/api/vehicles/{int}"),
    ("/api/products/1c0a5048-15f8-479c-ab58-0481a65928b7", "/api/products/{uuid}"),
    ("/api/vehicles/AB389C18", "/api/vehicles/{segment}"),
    ("/api/users/dashboard", "/api/users/{segment}"),
    ("/api/user/demo%40example.net", "/api/user/{segment}"),
    ("/api/auth/token/dashboard", "/api/auth/{segment}/{segment}"),
    ("/api/products/%7Bint%7D", "/api/products/{segment}"),
    ("/opaque/api/dashboard", "/{segment}/{segment}/{segment}"),
    ("//billing/api/dashboard", "//{segment}/{segment}/{segment}"),
])
def test_local_inventory_displays_only_recognized_route_text(agent_traffic, path, display):
    traffic = (agent_traffic.model_copy(update={
        "request_url": "http://127.0.0.1:8001" + path + "?secret=fixture-query-value",
        "request_headers": {"authorization": "fixture-token-value"},
        "request_body": {"email": "fixture-email-value"},
    }),)
    row, = inventory_view(discover(traffic), traffic)
    assert row["normalized_path"] == display
    assert row["observed_paths"] == [display]
    assert "fixture-" not in json.dumps(row)


def test_local_inventory_uses_same_endpoint_reference_without_widening_agent_hint(agent_traffic):
    traffic = (agent_traffic.model_copy(update={
        "request_url": "http://127.0.0.1:8001/billing/api/v2/user/dashboard",
    }),)
    discovered = discover(traffic)
    row, = inventory_view(discovered, traffic)
    context = build_context(discovered, traffic=traffic)
    hint = context.endpoints[row["endpoint_ref"]].details.endpoint
    assert row["normalized_path"] == "/billing/api/v2/user/dashboard"
    assert hint.path_hint == "/{segment}/api/v2/user/{segment}"


def test_masked_collision_does_not_merge_fetch_and_xhr_routes(agent_traffic):
    traffic = tuple(agent_traffic.model_copy(update={
        "traffic_id": uuid4(),
        "request_url": f"http://127.0.0.1:8001/api/users/{suffix}",
        "resource_type": resource_type,
    }) for suffix, resource_type in (("private-alpha", "fetch"), ("private-beta", "xhr")))
    rows = inventory_view(discover(traffic), traffic)
    assert [row["endpoint_ref"] for row in rows] == ["ep1", "ep2"]
    assert {row["normalized_path"] for row in rows} == {"/api/users/{segment}"}
    assert all(row["display_path_collision"] for row in rows)
    assert [row["resource_types"] for row in rows] == [("fetch",), ("xhr",)]
    assert "private-" not in json.dumps(rows)
