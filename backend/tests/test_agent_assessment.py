import asyncio
import json
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import TypeAdapter

from app.agent.budget import AgentBudget, AgentLimits
from app.agent.context import build_context
from app.agent.orchestrator import analyze
from app.agent.providers.base import ModelReply
from app.agent.providers.mock import MockProvider
from app.discovery import discover
from app.schemas.traffic import TrafficRecord
from app.schemas.validation import EndpointReference, ExpectedAccessPolicy


def policy_for(endpoint, category, **fields):
    return ExpectedAccessPolicy(
        policy_id=uuid4(), case_id=uuid4(), endpoint=EndpointReference.from_endpoint(endpoint),
        category=category, source="OPERATOR_POLICY", **fields,
    )


def draft_for(context, agent_draft):
    draft_row = agent_draft["endpoints"][0]
    hypothesis = draft_row["hypotheses"][0]
    return {"endpoints": [
        draft_row | {
            "endpoint_ref": alias, "api_function_summary": row.details.endpoint.function_hint,
            "hypotheses": [hypothesis | {"category": category, "missing_evidence": []}
                           for category in ("MISSING_AUTHENTICATION", "BOLA", "BFLA")],
        }
        for alias, row in context.endpoints.items()
    ]}


def analyze_script(context, draft):
    provider = MockProvider([ModelReply(output=json.dumps(draft))])
    return asyncio.run(analyze(context, provider, AgentBudget(AgentLimits())))


def test_public_entrypoint_protected_api_and_unknown_policy(agent_traffic, agent_draft):
    login = agent_traffic.model_copy(update={
        "traffic_id": uuid4(), "method": "POST", "request_url": "http://127.0.0.1:8001/auth/login",
        "response_headers": {"Set-Cookie": "private-cookie"},
    })
    protected = agent_traffic.model_copy(update={
        "traffic_id": uuid4(), "request_url": "http://127.0.0.1:8001/resources",
        "request_headers": {"Authorization": "private-token"},
    })
    unknown = agent_traffic.model_copy(update={
        "traffic_id": uuid4(), "method": "POST", "request_url": "http://127.0.0.1:8001/auth/session",
        "response_headers": {"set-cookie": "private-cookie"},
    })
    traffic = (login, protected, unknown)
    inventory = discover(traffic)
    refs = {row.normalized_path: row for row in inventory.endpoints}
    policies = (
        policy_for(refs["/auth/login"], "MISSING_AUTHENTICATION", public_authentication_entrypoint=True),
        policy_for(refs["/resources"], "MISSING_AUTHENTICATION", authentication_requirement="REQUIRED"),
    )
    context = build_context(inventory, traffic=traffic, policies=policies)
    report = analyze_script(context, draft_for(context, agent_draft))
    rows = {row.endpoint.normalized_path: row for row in report.endpoints}
    entry = rows["/auth/login"]
    assert entry.authentication_policy == "public_authentication_entrypoint"
    assert entry.api_function_summary == "session_management"
    assert entry.observations.session_signals == ("set_cookie_header",)
    assert entry.hypotheses == ()
    protected_row = rows["/resources"]
    assert protected_row.authentication_context == "policy_documented"
    assert protected_row.observations.request_auth_signals == ("authorization_header",)
    hypothesis, = protected_row.hypotheses
    assert hypothesis.category == "MISSING_AUTHENTICATION"
    assert hypothesis.basis == ("authentication_required",)
    assert hypothesis.hypothesis_rationale == "authentication_policy_needs_review"
    assert "HTTP 상태는 200" in hypothesis.security_hypothesis
    unknown_row = rows["/auth/session"]
    assert unknown_row.authentication_policy == "unknown"
    assert unknown_row.authentication_context == "needs_review"
    assert unknown_row.hypotheses == ()
    assert "private" not in report.model_dump_json()
    assert all("private" not in item.details.model_dump_json() for item in context.endpoints.values())


def test_conflicting_authentication_policy_needs_review(agent_traffic, agent_draft):
    inventory = discover([agent_traffic])
    endpoint, = inventory.endpoints
    policies = (
        policy_for(endpoint, "MISSING_AUTHENTICATION", public_authentication_entrypoint=True),
        policy_for(endpoint, "MISSING_AUTHENTICATION", authentication_requirement="REQUIRED"),
    )
    context = build_context(inventory, policies=policies)
    report = analyze_script(context, draft_for(context, agent_draft))
    row, = report.endpoints
    assert row.authentication_policy == "conflicting"
    assert row.authentication_context == "needs_review"
    assert row.hypotheses == ()
    assert row.observations.response_count is None


def test_object_scope_without_path_id_and_role_boundary(agent_traffic, agent_draft):
    def observation(path, **fields):
        return agent_traffic.model_copy(update={
            "traffic_id": uuid4(), "request_url": f"http://127.0.0.1:8001{path}", **fields,
        })

    traffic = (
        observation("/items/4398"),
        observation("/items/9632", response_status_code=403),
        observation("/profile"),
        observation("/resources", request_body={"id": "fixture-object"}),
        observation("/admin"),
        observation("/items"),
    )
    inventory = discover(traffic)
    refs = {row.normalized_path: row for row in inventory.endpoints}
    role_id = uuid4()
    policies = (
        policy_for(refs["/profile"], "BOLA", ownership_requirement="OWNER_ONLY"),
        policy_for(refs["/admin"], "BFLA", allowed_roles=(role_id,)),
    )
    context = build_context(inventory, traffic=traffic, policies=policies)
    report = analyze_script(context, draft_for(context, agent_draft))
    rows = {row.endpoint.normalized_path: row for row in report.endpoints}
    path, = rows["/items/{int}"].hypotheses
    body, = rows["/resources"].hypotheses
    owner, = rows["/profile"].hypotheses
    role, = rows["/admin"].hypotheses
    assert rows["/items"].hypotheses == ()
    assert rows["/items/{int}"].observations.request_count == rows["/items/{int}"].observations.response_count == 2
    assert rows["/items/{int}"].observations.status_codes == (200, 403)
    assert path.category == owner.category == body.category == "BOLA"
    assert path.basis == body.basis == ("object_reference_signal",)
    assert "정규화된 경로 매개변수" in path.security_hypothesis
    assert "요청 본문" in body.security_hypothesis
    assert owner.basis == ("owner_only_policy",)
    assert body.remediation_guidance != path.remediation_guidance
    assert owner.remediation_guidance != path.remediation_guidance
    assert all("ownership_relation" in item.missing_evidence for item in (owner, path, body))
    assert role.category == "BFLA" and role.basis == ("role_policy",)
    assert rows["/admin"].operator_policies[0].allowed_role_count == 1
    for value in ("4398", "9632", "fixture-object", str(role_id)):
        assert value not in report.model_dump_json()
        assert all(value not in item.details.model_dump_json() for item in context.endpoints.values())


def test_policy_free_observations_keep_supported_candidates_without_model_drafts(agent_traffic):
    def observation(path, **fields):
        return agent_traffic.model_copy(update={
            "traffic_id": uuid4(), "request_url": f"http://127.0.0.1:8001{path}", **fields,
        })

    traffic = (
        observation("/profile", response_body={"data": {"user_id": "PRIVATE-USER", "id": "PRIVATE-PROFILE"}},
                    request_headers={"authorization": "PRIVATE-AUTH"}),
        observation("/items/A1b2c3", response_body={"data": [{"id": "PRIVATE-OBJECT"}]}),
        observation("/admin", response_body={"data": {"roles": ["PRIVATE-ROLE"]}}),
        observation("/health", request_headers={"cookie": "PRIVATE-COOKIE"}, response_body={"id": "PRIVATE-HEALTH"}),
        observation("/api/v12345/health", response_body={"status": "ok"}),
    )
    context = build_context(discover(traffic), traffic=traffic)
    budget = AgentBudget(AgentLimits())
    result = asyncio.run(analyze(context, MockProvider(), budget))
    rows = {row.endpoint.normalized_path: row for row in result.endpoints}
    assert len(rows) == len(traffic)
    profile = rows["/profile"]
    assert profile.authentication_policy == "unknown"
    assert {item.category for item in profile.hypotheses} == {"MISSING_AUTHENTICATION", "BOLA"}
    assert all(item.uncertainty == "policy_unknown_or_conflicting" and not item.existing_validation_ids
               for item in profile.hypotheses)
    mixed = rows["/items/{segment}"]
    assert mixed.observations.object_reference_signals == ("opaque_path_segment", "response_body_field")
    assert [item.category for item in mixed.hypotheses] == ["BOLA"]
    role, = rows["/admin"].hypotheses
    assert role.basis == ("possible_role_boundary",)
    assert {"subject_role", "expected_policy"} <= set(role.missing_evidence)
    for row in (rows["/health"], rows["/api/{segment}/health"]):
        assert not row.hypotheses
        assert all(review.disposition == "insufficient_signals" and review.reason for review in row.category_reviews)
    assert "PRIVATE-" not in result.model_dump_json()
    assert "A1b2c3" not in result.model_dump_json()
    assert all("PRIVATE-" not in item.details.model_dump_json() for item in context.endpoints.values())


CRAPI_CAPTURE = Path(__file__).resolve().parents[1] / (
    "artifacts/traffic/adccc0cc-1019-4a20-854b-39ee3850921b-54c3926b-4f85-4470-9aca-47d7e7352490.json"
)


@pytest.mark.skipif(not CRAPI_CAPTURE.is_file(), reason="operator capture is unavailable")
def test_operator_capture_review_is_offline_and_preserves_all_endpoints():
    traffic = TypeAdapter(tuple[TrafficRecord, ...]).validate_json(CRAPI_CAPTURE.read_bytes())
    inventory = discover(traffic)
    assert (len(traffic), inventory.summary.api_candidates, inventory.summary.duplicates_removed) == (54, 37, 25)
    context = build_context(inventory, traffic=traffic)
    report = asyncio.run(analyze(context, MockProvider(), AgentBudget(AgentLimits())))
    assert len(report.endpoints) == inventory.summary.unique_endpoints == 12
    assert any(row.hypotheses for row in report.endpoints)
    assert any(not row.hypotheses for row in report.endpoints)
    assert all(len(row.category_reviews) == 3 and row.existing_validation == () for row in report.endpoints)
    assert report.usage.model_calls == 1
    assert report.usage.tool_calls == 0
    assert report.activity[-1].event_type == "analysis_completed"
    independent = asyncio.run(analyze(context, MockProvider(), AgentBudget(AgentLimits()), independent=True))
    assert len(independent.comparison.endpoints) == 12
    assert sum(item.baseline for item in independent.comparison.metrics) == 4
    assert all(not item.proposed and not item.accepted for item in independent.comparison.metrics)
    assert all(detail.response_body is None and detail.legacy_response_shape is None
               for row in independent.comparison.endpoints for detail in row.observations)
