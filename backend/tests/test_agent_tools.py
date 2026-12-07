import json
from uuid import uuid4

import pytest

from app.agent.providers.base import AgentError, ToolCall
from app.agent.tools import ToolGateway, tool_declarations


def test_tool_allowlist_and_typed_payloads(agent_context):
    gateway = ToolGateway(agent_context, 5000)
    names = {item["name"] for item in tool_declarations()}
    assert names == {"list_discovered_endpoints", "get_endpoint_context",
                     "get_observed_evidence", "get_validation_findings"}
    scope = {"scan_id": str(agent_context.scan_id)}
    endpoint = scope | {"endpoint_ref": "ep1"}
    for name, args, key in [
        ("list_discovered_endpoints", scope, "endpoints"),
        ("get_endpoint_context", endpoint, "observations"),
        ("get_observed_evidence", endpoint, "evidence"),
        ("get_validation_findings", endpoint, "findings"),
    ]:
        assert key in json.loads(gateway.execute(ToolCall("fixture", name, json.dumps(args))))


@pytest.mark.parametrize(("tool", "args", "message"), [
    ("shell", {}, "unregistered"),
    ("get_endpoint_context", {"endpoint_ref": "ep1"}, "invalid tool arguments"),
    ("get_endpoint_context", {"endpoint_ref": 1, "scan_id": "current"}, "invalid tool arguments"),
    ("list_discovered_endpoints", {"scan_id": "current", "extra": "fixture"}, "invalid tool arguments"),
    ("get_endpoint_context", {"endpoint_ref": "ep2", "scan_id": "current"}, "endpoint scope denied"),
    ("get_endpoint_context", {"endpoint_ref": "ep1", "scan_id": str(uuid4())}, "scan scope denied"),
])
def test_invalid_or_out_of_scope_calls_are_rejected(agent_context, tool, args, message):
    data = {key: str(agent_context.scan_id) if value == "current" else value for key, value in args.items()}
    with pytest.raises(AgentError, match=message):
        ToolGateway(agent_context, 5000).execute(ToolCall("fixture", tool, json.dumps(data)))


def test_tool_size_limits(agent_context):
    with pytest.raises(AgentError, match="arguments exceed"):
        ToolGateway(agent_context, 5000).execute(ToolCall("fixture", "list_discovered_endpoints", " " * 2049))
    with pytest.raises(AgentError, match="result exceeds"):
        ToolGateway(agent_context, 1).execute(ToolCall(
            "fixture", "list_discovered_endpoints", json.dumps({"scan_id": str(agent_context.scan_id)}),
        ))
