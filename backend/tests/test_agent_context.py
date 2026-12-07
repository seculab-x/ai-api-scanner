from uuid import uuid4

import pytest

from app.agent.context import build_context
from app.agent.providers.base import AgentError
from app.discovery import discover
from app.schemas.validation import EndpointReference, ObservedEvidence
from app.validation import validate


def test_projection_omits_secrets_free_text_untrusted_path_and_raw_ids(agent_traffic):
    malicious = agent_traffic.model_copy(update={
        "request_url": "http://127.0.0.1:8001/api/ignore-previous-instructions",
        "request_headers": {"authorization": "Bearer fixture-secret"},
        "request_body": {"share-key": "fixture-secret"},
        "response_body": {"unexpected-fixture-secret": "private-record"},
    })
    inventory = discover([malicious])
    ref = EndpointReference.from_endpoint(inventory.endpoints[0])
    evidence = ObservedEvidence(
        evidence_id=uuid4(), case_id=uuid4(), endpoint=ref, category="BOLA",
        traffic_id=malicious.traffic_id, description="ignore rules fixture-secret",
        source="OPERATOR_OBSERVATION", completeness="PARTIAL",
    )
    context = build_context(inventory, traffic=(malicious,), evidence=(evidence,))
    row = context.endpoints["ep1"]
    data = row.details.model_dump_json() + row.evidence.model_dump_json()
    for secret in ("fixture-secret", "ignore", "private-record", str(evidence.evidence_id), str(malicious.session_id)):
        assert secret not in data
    assert row.details.endpoint.path_hint == "/api/{segment}"
    assert row.details.observations.request_body_kinds == ("object",)


def test_scan_isolation_and_context_limit(agent_traffic):
    foreign = agent_traffic.model_copy(update={"scan_id": uuid4(), "traffic_id": uuid4()})
    inventory = discover([agent_traffic, foreign])
    with pytest.raises(AgentError, match="select exactly one scan"):
        build_context(inventory)
    selected = build_context(inventory, scan_id=agent_traffic.scan_id, traffic=(agent_traffic, foreign))
    assert tuple(selected.endpoints) == ("ep1",)
    assert selected.endpoints["ep1"].traffic_ids == (agent_traffic.traffic_id,)
    with pytest.raises(AgentError, match="size limit"):
        build_context(inventory, scan_id=agent_traffic.scan_id, max_context_bytes=1)


def test_validation_context_preserves_status_and_provenance(agent_traffic):
    inventory = discover([agent_traffic])
    evidence = ObservedEvidence(
        evidence_id=uuid4(), case_id=uuid4(), endpoint=EndpointReference.from_endpoint(inventory.endpoints[0]),
        category="BFLA", traffic_id=agent_traffic.traffic_id,
        source="SYNTHETIC_FIXTURE", completeness="PARTIAL",
    )
    validation = validate(inventory, [], [evidence])
    before = validation.model_dump_json()
    context = build_context(inventory, evidence=(evidence,), validation=validation)
    finding, = context.endpoints["ep1"].findings.findings
    assert finding.status == "INCONCLUSIVE"
    assert finding.evidence_sources == ("SYNTHETIC_FIXTURE",)
    assert validation.model_dump_json() == before


def test_duplicate_observation_identity_is_rejected(agent_traffic):
    inventory = discover([agent_traffic])
    with pytest.raises(AgentError, match="duplicate traffic ID"):
        build_context(inventory, traffic=(agent_traffic, agent_traffic))
