"""Enforce the read-only tool allowlist and scan/endpoint scoping."""

from pydantic import ValidationError

from app.schemas.agent import AgentModel, EndpointList

from .context import AnalysisContext
from .providers.base import AgentError, ToolCall


class ScanArgs(AgentModel):
    scan_id: str


class EndpointArgs(ScanArgs):
    endpoint_ref: str


TOOL_SPECS = {
    "list_discovered_endpoints": (ScanArgs, "List endpoint aliases for this scan."),
    "get_endpoint_context": (EndpointArgs, "Read observed metadata and operator policy metadata."),
    "get_observed_evidence": (EndpointArgs, "Read redacted operator evidence metadata for an endpoint."),
    "get_validation_findings": (EndpointArgs, "Read existing deterministic validation statuses for an endpoint."),
}


def tool_declarations() -> tuple[dict, ...]:
    return tuple(
        {"type": "function", "name": name, "description": description, "strict": True,
         "parameters": schema.model_json_schema()}
        for name, (schema, description) in TOOL_SPECS.items()
    )


class ToolGateway:
    def __init__(self, context: AnalysisContext, max_result_bytes: int):
        self.context = context
        self.max_result_bytes = max_result_bytes

    def execute(self, call: ToolCall) -> str:
        if call.name not in TOOL_SPECS:
            raise AgentError("model requested an unregistered tool")
        if len(call.arguments.encode("utf-8")) > 2048:
            raise AgentError("tool arguments exceed the size limit")
        try:
            args = TOOL_SPECS[call.name][0].model_validate_json(call.arguments, strict=True)
        except ValidationError:
            raise AgentError("invalid tool arguments") from None
        if args.scan_id != str(self.context.scan_id):
            raise AgentError("tool scan scope denied")
        if isinstance(args, EndpointArgs):
            endpoint = self.context.endpoints.get(args.endpoint_ref)
            if endpoint is None:
                raise AgentError("tool endpoint scope denied")
            if call.name == "get_endpoint_context":
                result = endpoint.details
            elif call.name == "get_observed_evidence":
                result = endpoint.evidence
            else:
                result = endpoint.findings
        else:
            result = EndpointList(endpoints=tuple(item.details.endpoint for item in self.context.endpoints.values()))
        data = result.model_dump_json()
        if len(data.encode("utf-8")) > self.max_result_bytes:
            raise AgentError("tool result exceeds the size limit")
        return data
