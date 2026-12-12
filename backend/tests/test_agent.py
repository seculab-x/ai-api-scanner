import asyncio
import hashlib
import json
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from pydantic import TypeAdapter

from app.agent.budget import AgentBudget, AgentLimits
from app.agent.context import build_context
from app.agent.orchestrator import analyze
from app.agent.providers.base import AgentError, ModelReply, ProviderError, ProviderRefusal
from app.agent.providers.mock import MockProvider
from app.agent.providers.openai import OpenAIProvider
from app.discovery import discover
from app.schemas.agent import AnalysisResult
from app.schemas.traffic import TrafficRecord
from app.schemas.validation import EndpointReference, ObservedEvidence
from app.validation import validate

CAPTURE = Path(__file__).resolve().parents[1] / (
    "artifacts/traffic/21c1355b-8b56-406d-a0d8-74a918374d31-a15b20b7-eb6a-4c38-8e26-442173d2143b.json"
)


def test_mock_tool_loop_and_structured_report(agent_context):
    report = asyncio.run(analyze(agent_context, MockProvider(), AgentBudget(AgentLimits())))
    assert report.provider == "mock"
    assert report.usage.model_calls == 1 and report.usage.tool_calls == 0
    assert report.usage.reported.total_tokens == 60
    assert not report.usage.billable_usage
    assert len(report.endpoints) == 1
    assert report.endpoints[0].hypotheses == ()
    assert report.activity[-1].event_type == "analysis_completed"
    assert report.endpoints[0].existing_validation == ()


@pytest.mark.parametrize(("patch", "message"), [
    ({"endpoint_ref": "ep2"}, "out-of-scope endpoints"),
    ({"authentication_context": "policy_documented"}, "undocumented authentication"),
    ({"validation_status": "VULNERABLE"}, "invalid analysis schema"),
])
def test_agent_cannot_invent_endpoints_or_change_validation(agent_context, agent_draft, patch, message):
    agent_draft["endpoints"][0].update(patch)
    provider = MockProvider([ModelReply(output=json.dumps(agent_draft))])
    with pytest.raises(AgentError, match=message):
        asyncio.run(analyze(agent_context, provider, AgentBudget(AgentLimits())))


@pytest.mark.parametrize("field,reference", [
    ("related_evidence_refs", "ep2-ev1"),
    ("existing_validation_refs", "ep1-vf999"),
])
def test_invalid_reference_is_rejected(agent_context, agent_draft, field, reference):
    agent_draft["endpoints"][0]["hypotheses"][0][field] = [reference]
    provider = MockProvider([ModelReply(output=json.dumps(agent_draft))])
    with pytest.raises(AgentError, match="out-of-scope data"):
        asyncio.run(analyze(agent_context, provider, AgentBudget(AgentLimits())))


def test_model_refusal_propagates(agent_context):
    with pytest.raises(ProviderRefusal):
        asyncio.run(analyze(agent_context, MockProvider([ProviderRefusal("fixture refusal")]),
                            AgentBudget(AgentLimits())))


def test_existing_references_map_back_without_changing_findings(agent_traffic, agent_draft):
    inventory = discover([agent_traffic])
    evidence = ObservedEvidence(
        evidence_id=uuid4(), case_id=uuid4(), endpoint=EndpointReference.from_endpoint(inventory.endpoints[0]),
        category="BOLA", traffic_id=agent_traffic.traffic_id, source="SYNTHETIC_FIXTURE",
        completeness="PARTIAL", resource_id=uuid4(),
    )
    validation = validate(inventory, [], [evidence])
    context = build_context(inventory, evidence=(evidence,), validation=validation)
    hypothesis = agent_draft["endpoints"][0]["hypotheses"][0]
    hypothesis["related_evidence_refs"] = ["ep1-ev1"]
    hypothesis["existing_validation_refs"] = ["ep1-vf1"]
    provider = MockProvider([ModelReply(output=json.dumps(agent_draft))])
    report = asyncio.run(analyze(context, provider, AgentBudget(AgentLimits())))
    endpoint, = report.endpoints
    assert endpoint.hypotheses[0].related_evidence_ids == (evidence.evidence_id,)
    assert endpoint.hypotheses[0].existing_validation_ids == (validation.findings[0].finding_id,)
    assert endpoint.existing_validation[0].status == validation.findings[0].status == "INCONCLUSIVE"
    assert "synthetic_evidence" in endpoint.analysis_limitations


def test_openai_sdk_uses_stateless_tool_continuation(agent_context, agent_draft, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "fixture-key")
    monkeypatch.setenv("OPENAI_MODEL", "fixture-model")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://wrong.invalid")
    monkeypatch.delenv("OPENAI_LOG", raising=False)
    requests = []

    def respond(request: httpx.Request):
        assert str(request.url) == "https://api.openai.com/v1/responses"
        assert request.headers["authorization"] == "Bearer fixture-key"
        payload = json.loads(request.content)
        requests.append(payload)
        assert payload["store"] is False and payload["text"]["format"]["strict"] is True
        assert "fixture-key" not in request.content.decode()
        if len(requests) == 1:
            output = [
                {"id": "rs_fixture", "type": "reasoning", "summary": [], "encrypted_content": "fixture-envelope"},
                {"type": "function_call", "call_id": "call_fixture", "name": "get_endpoint_context",
                 "arguments": json.dumps({"scan_id": str(agent_context.scan_id), "endpoint_ref": "ep1"})},
            ]
        else:
            assert payload["input"][-3]["encrypted_content"] == "fixture-envelope"
            assert payload["input"][-1]["type"] == "function_call_output"
            assert payload["input"][-1]["call_id"] == "call_fixture"
            assert json.loads(payload["input"][-1]["output"])["endpoint"]["endpoint_ref"] == "ep1"
            output = [{"id": "msg_fixture", "type": "message", "role": "assistant", "status": "completed",
                       "content": [{"type": "output_text", "text": json.dumps(agent_draft), "annotations": []}]}]
        return httpx.Response(200, json={
            "id": "resp_fixture", "object": "response", "created_at": 1, "model": "fixture-model",
            "status": "completed", "output": output,
            "usage": {"input_tokens": 100, "output_tokens": 20, "total_tokens": 120,
                      "input_tokens_details": {"cached_tokens": 0}, "output_tokens_details": {"reasoning_tokens": 0}},
        })

    class StubClient(httpx.AsyncClient):
        def __init__(self, **kwargs):
            assert kwargs["trust_env"] is False and kwargs["follow_redirects"] is False
            super().__init__(transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr("app.agent.providers.openai.httpx.AsyncClient", StubClient)

    async def run():
        provider = OpenAIProvider()
        try:
            return await analyze(agent_context, provider, AgentBudget(AgentLimits()))
        finally:
            await provider.close()

    report = asyncio.run(run())
    assert report.provider == "openai" and report.usage.billable_usage
    assert report.usage.reported.total_tokens == 240
    assert len(requests) == 2


def test_openai_missing_configuration_is_rejected(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_MODEL", raising=False)
    with pytest.raises(ProviderError, match="OPENAI_API_KEY"):
        OpenAIProvider()


@pytest.mark.skipif(not CAPTURE.is_file(), reason="operator capture is unavailable")
def test_actual_capture_mock_cli_and_validation_integration(tmp_path, monkeypatch, capsys):
    from app.agent.__main__ import main

    raw = CAPTURE.read_bytes()
    traffic = TypeAdapter(tuple[TrafficRecord, ...]).validate_json(raw)
    inventory = discover(traffic)
    evidence = [
        ObservedEvidence(
            evidence_id=uuid4(), case_id=uuid4(), endpoint=EndpointReference.from_endpoint(endpoint),
            category="MISSING_AUTHENTICATION", traffic_id=endpoint.traffic_ids[0],
            source="OPERATOR_OBSERVATION", completeness="PARTIAL",
        )
        for endpoint in inventory.endpoints
    ]
    validation = validate(inventory, [], evidence, traffic=traffic)
    validation_path = tmp_path / "validation.json"
    validation_path.write_text(validation.model_dump_json(), encoding="utf-8")
    output = tmp_path / "results"
    monkeypatch.setattr("app.agent.__main__.EXPORT_DIRECTORY", output)
    monkeypatch.setattr("sys.argv", [
        "agent", "--traffic", str(CAPTURE), "--validation", str(validation_path), "--export",
    ])
    main()
    terminal = capsys.readouterr().out
    assert "Mock" in terminal and "엔드포인트 4개" in terminal
    destination, = output.glob("*.json")
    report = AnalysisResult.model_validate_json(destination.read_bytes())
    assert {(item.endpoint.method, item.endpoint.normalized_path) for item in report.endpoints} == {
        ("POST", "/api/session"), ("GET", "/api/profile"),
        ("GET", "/api/accounts"), ("GET", "/api/transactions"),
    }
    assert all(len(item.existing_validation) == 1 and item.existing_validation[0].status == "INCONCLUSIVE"
               and item.existing_validation[0].evidence_sources == ("OPERATOR_OBSERVATION",)
               for item in report.endpoints)
    session = next(item for item in report.endpoints if item.endpoint.normalized_path == "/api/session")
    assert not session.hypotheses
    assert any(hypothesis.category == "MISSING_AUTHENTICATION" and "expected_policy" in hypothesis.missing_evidence
               for item in report.endpoints for hypothesis in item.hypotheses)
    assert hashlib.sha256(raw).digest() == hashlib.sha256(CAPTURE.read_bytes()).digest()
