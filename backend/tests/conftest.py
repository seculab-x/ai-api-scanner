"""Reusable sanitized agent fixtures."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from app.agent.context import build_context
from app.discovery import discover
from app.schemas.traffic import TrafficRecord


@pytest.fixture
def agent_traffic():
    return TrafficRecord(
        traffic_id=uuid4(), scan_id=uuid4(), session_id=uuid4(), timestamp=datetime.now(UTC),
        page_url=None, request_url="http://127.0.0.1:8001/api/accounts", method="GET", resource_type="fetch",
        request_headers={}, response_status_code=200, response_content_type="application/json",
        duration_ms=1, collection_status="complete",
    )


@pytest.fixture
def agent_context(agent_traffic):
    return build_context(discover([agent_traffic]), traffic=(agent_traffic,))


@pytest.fixture
def agent_draft():
    return {"endpoints": [{
        "endpoint_ref": "ep1", "api_function_summary": "resource_read",
        "authentication_context": "observed_metadata_only", "authorization_context": "needs_review",
        "hypotheses": [{
            "category": "BOLA", "hypothesis_rationale": "object_ownership_policy_needs_review",
            "related_evidence_refs": [], "existing_validation_refs": [],
            "missing_evidence": ["ownership_relation"], "analysis_priority": "low",
        }],
        "analysis_limitations": ["observation_only"],
    }]}
