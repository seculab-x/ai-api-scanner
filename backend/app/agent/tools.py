"""Enforce the read-only tool allowlist and scan/endpoint scoping."""

from pydantic import ValidationError

from app.schemas.agent import ActivityReason, AgentModel, EndpointList, ToolName

from .context import AnalysisContext
from .providers.base import AgentError, ToolCall


class ScanArgs(AgentModel):
    scan_id: str


class EndpointArgs(ScanArgs):
    endpoint_ref: str


TOOL_SPECS = {
    ToolName.LIST_ENDPOINTS: (ScanArgs, "List endpoint aliases for this scan."),
    ToolName.ENDPOINT_CONTEXT: (EndpointArgs, "Read observed metadata and operator policy metadata."),
    ToolName.OBSERVED_EVIDENCE: (EndpointArgs, "Read redacted operator evidence metadata for an endpoint."),
    ToolName.VALIDATION_FINDINGS: (EndpointArgs, "Read existing deterministic validation statuses for an endpoint."),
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
        self.executions = 0
        self._cache: dict[tuple[str, ScanArgs], str] = {}

    def execute(self, call: ToolCall) -> str:
        result, _ = self.lookup(call)
        return result

    def lookup(self, call: ToolCall) -> tuple[str, bool]:
        if call.name not in TOOL_SPECS:
            raise AgentError("model requested an unregistered tool", reason=ActivityReason.UNREGISTERED_TOOL)
        if len(call.arguments.encode("utf-8")) > 2048:
            raise AgentError("tool arguments exceed the size limit", reason=ActivityReason.INVALID_TOOL_ARGUMENTS)
        try:
            args = TOOL_SPECS[call.name][0].model_validate_json(call.arguments, strict=True)
        except ValidationError:
            raise AgentError("invalid tool arguments", reason=ActivityReason.INVALID_TOOL_ARGUMENTS) from None
        if args.scan_id != str(self.context.scan_id):
            raise AgentError("tool scan scope denied", reason=ActivityReason.TOOL_SCOPE)

        endpoint = None
        if isinstance(args, EndpointArgs):
            endpoint = self.context.endpoints.get(args.endpoint_ref)
            if endpoint is None:
                raise AgentError("tool endpoint scope denied", reason=ActivityReason.TOOL_SCOPE)
        key = (call.name, args)
        if key in self._cache:
            return self._cache[key], True

        self.executions += 1
        if endpoint is not None:
            if call.name == ToolName.ENDPOINT_CONTEXT:
                result = endpoint.details
            elif call.name == ToolName.OBSERVED_EVIDENCE:
                result = endpoint.evidence
            else:
                result = endpoint.findings
        else:
            result = EndpointList(endpoints=tuple(item.details.endpoint for item in self.context.endpoints.values()))
        data = result.model_dump_json()
        if len(data.encode("utf-8")) > self.max_result_bytes:
            raise AgentError("tool result exceeds the size limit", reason=ActivityReason.TOOL_RESULT_LIMIT)
        self._cache[key] = data
        return data, False
