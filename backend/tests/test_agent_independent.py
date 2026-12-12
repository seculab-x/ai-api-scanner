import asyncio
import json
from collections import Counter
from uuid import uuid4

from app.agent.budget import AgentBudget, AgentLimits
from app.agent.context import build_context
from app.agent.orchestrator import analyze
from app.agent.providers.base import ModelReply, responses_payload
from app.agent.providers.mock import MockProvider
from app.discovery import discover
from app.discovery.engine import normalize_path
from app.schemas.independent import IndependentAnalysisResult
from app.schemas.validation import EndpointReference, ExpectedAccessPolicy


def proposal(category, signal, observations=(1,)):
    risk, defense = {
        "BFLA": ("function_role_unclear", "document_allowed_roles"),
        "BOLA": ("object_scope_unclear", "enforce_object_scope"),
        "MISSING_AUTHENTICATION": ("auth_boundary_unclear", "document_auth_boundary"),
    }[category]
    return {
        "category": category, "observations": observations, "signals": [signal], "counter_signals": [],
        "missing_evidence": [], "priority": "low", "decision": "review", "risk": risk,
        "defense": defense, "uncertainty": "high",
    }


def test_independent_proposals_are_not_gated_by_baseline(agent_traffic):
    paths = {
        "/privateAlpha": {"response_body": {"roles": ["PRIVATE-ROLE"], "PRIVATE-KEY": "PRIVATE-VALUE"}},
        "/privateBeta": {"request_headers": {"Authorization": "PRIVATE-AUTH"}},
        "/items/934734": {},
        "/auth/login": {},
        "/health": {},
    }
    traffic = tuple(agent_traffic.model_copy(update={
        "traffic_id": uuid4(), "request_url": f"http://127.0.0.1:8001{path}", **fields,
    }) for path, fields in paths.items())
    inventory = discover(traffic)
    login = next(row for row in inventory.endpoints if row.normalized_path == "/auth/login")
    policy = ExpectedAccessPolicy(
        policy_id=uuid4(), case_id=uuid4(), endpoint=EndpointReference.from_endpoint(login),
        category="MISSING_AUTHENTICATION", public_authentication_entrypoint=True, source="OPERATOR_POLICY",
    )
    context = build_context(inventory, traffic=traffic, policies=(policy,))
    aliases = {endpoint.reference.normalized_path: alias for alias, endpoint in context.endpoints.items()}
    supplied = {
        "/privateAlpha": [proposal("BFLA", "role_structure")],
        "/privateBeta": [proposal("MISSING_AUTHENTICATION", "authentication_observation")],
        "/auth/login": [proposal("MISSING_AUTHENTICATION", "authentication_observation")],
        "/health": [proposal("BOLA", "object_structure", (99,)), proposal("BFLA", "role_structure")],
    }
    text = json.dumps({"endpoints": [
        {"endpoint_ref": aliases[normalize_path(path)], "function": "unknown", "proposals": supplied.get(path, [])}
        for path in paths
    ]})

    class InspectingMock(MockProvider):
        async def respond(self, request):
            wire = json.dumps(responses_payload(request, self.model_name))
            for value in ("PRIVATE-", "privateAlpha", "privateBeta", "934734", "review_basis"):
                assert value not in wire
            sent = json.loads(request.items[0]["content"])["endpoint_metadata"]
            same_path = [item for item in sent if item["endpoint"]["path_hint"] == "/{segment}"]
            assert len({item["endpoint"]["endpoint_ref"] for item in same_path}) == 2
            assert all(item["observation_details"][0]["number"] == 1 for item in sent)
            return ModelReply(output=text)

    result = asyncio.run(analyze(context, InspectingMock(), AgentBudget(AgentLimits()), independent=True))
    result = IndependentAnalysisResult.model_validate_json(result.model_dump_json())
    rows = {row.endpoint_ref: row for row in result.comparison.endpoints}
    assert rows[aliases["/privateAlpha"]].baseline == ()
    assert rows[aliases["/privateAlpha"]].model_reviews[0].outcome == "accepted"
    assert rows[aliases["/items/{int}"]].model_reviews == ()
    assert not next(row for row in result.endpoints if row.endpoint_ref == aliases["/items/{int}"]).hypotheses
    reasons = Counter(item.reason for row in rows.values() for item in row.model_reviews)
    assert reasons == {"supported": 1, "insufficient_support": 1, "policy_contradiction": 1,
                       "invalid_reference": 1, "unsupported_fact": 1}
    metrics = {row.category: row for row in result.comparison.metrics}
    assert metrics["BFLA"].ai_only == 1
    assert metrics["BOLA"].baseline_only == metrics["BOLA"].invalid_references == 1
    assert "PRIVATE-" not in result.model_dump_json()
    assert result.activity[-1].event_type == "analysis_completed"
