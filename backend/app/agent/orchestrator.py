"""Run bounded model/tool turns and verify the model's output references."""

import asyncio
import re
from datetime import UTC, datetime
from uuid import UUID, uuid4

from pydantic import ValidationError

from app.schemas.agent import (
    AnalysisDraft, AnalysisHypothesis, AnalysisResult, ContextAssessment, EndpointAnalysis, Limitation,
)
from app.schemas.validation import AuthenticationRequirement, EvidenceSource, OwnershipRequirement, PolicySource

from .budget import AgentBudget
from .context import AnalysisContext, json_data
from .prompts import HYPOTHESES, INSTRUCTIONS
from .providers.base import (
    AgentError, ModelProvider, ModelRequest, ProviderError, ProviderRateLimited, ProviderTimeout,
    responses_payload,
)
from .tools import ToolGateway, tool_declarations

CALL_ID = re.compile(r"[A-Za-z0-9_-]{1,128}", re.ASCII)


async def _call(provider: ModelProvider, request: ModelRequest, budget: AgentBudget):
    wire_bytes = len(json_data(responses_payload(request, provider.model_name)).encode("utf-8"))
    for attempt in range(budget.limits.max_retries + 1):
        reserved = budget.reserve_call(request, wire_bytes)
        try:
            async with asyncio.timeout(budget.limits.model_timeout):
                reply = await provider.respond(request)
        except TimeoutError:
            budget.settle(reserved, None)
            raise ProviderTimeout("model request timed out") from None
        except ProviderRateLimited as error:
            budget.settle(reserved, error.usage)
            if attempt == budget.limits.max_retries:
                raise
            await asyncio.sleep(0.25 * (attempt + 1))
        except ProviderError as error:
            budget.settle(reserved, error.usage)
            raise
        else:
            budget.settle(reserved, reply.usage)
            budget.check_running()
            return reply
    raise AssertionError("unreachable retry state")


def _links(aliases: tuple[str, ...], mapping: dict[str, UUID]) -> tuple[UUID, ...]:
    if len(set(aliases)) != len(aliases) or any(alias not in mapping for alias in aliases):
        raise AgentError("model referenced missing or out-of-scope data")
    return tuple(mapping[alias] for alias in aliases)


def _materialize(draft: AnalysisDraft, context: AnalysisContext) -> tuple[EndpointAnalysis, ...]:
    aliases = [item.endpoint_ref for item in draft.endpoints]
    if len(aliases) != len(context.endpoints) or set(aliases) != context.endpoints.keys():
        raise AgentError("model returned missing, duplicate or out-of-scope endpoints")

    results = []
    for row in draft.endpoints:
        selected = context.endpoints[row.endpoint_ref]
        policies = selected.details.operator_policies
        if (row.authentication_context is ContextAssessment.POLICY_DOCUMENTED
                and not any(policy.authentication is not AuthenticationRequirement.UNKNOWN for policy in policies)):
            raise AgentError("model reported undocumented authentication policy")
        if (row.authorization_context is ContextAssessment.POLICY_DOCUMENTED
                and not any(policy.has_allowed_roles or policy.ownership is not OwnershipRequirement.UNKNOWN
                            for policy in policies)):
            raise AgentError("model reported undocumented authorization policy")
        if len({item.category for item in row.hypotheses}) != len(row.hypotheses):
            raise AgentError("model returned duplicate hypothesis categories")

        hypotheses = []
        for hypothesis in row.hypotheses:
            text, guidance = HYPOTHESES[hypothesis.category]
            hypotheses.append(AnalysisHypothesis(
                category=hypothesis.category, security_hypothesis=text,
                hypothesis_rationale=hypothesis.hypothesis_rationale,
                related_evidence_ids=_links(hypothesis.related_evidence_refs, selected.evidence_ids),
                existing_validation_ids=_links(hypothesis.existing_validation_refs, selected.finding_ids),
                missing_evidence=hypothesis.missing_evidence, analysis_priority=hypothesis.analysis_priority,
                remediation_guidance=guidance,
            ))
        hint = selected.details.endpoint
        limitations = set(row.analysis_limitations) | {Limitation.OBSERVATION_ONLY}
        if hint.path_hint != selected.reference.normalized_path:
            limitations.add(Limitation.PATH_HINT_LOSS)
        if any(policy.source is PolicySource.SYNTHETIC_FIXTURE for policy in policies):
            limitations.add(Limitation.SYNTHETIC_POLICY)
        if (any(row.source is EvidenceSource.SYNTHETIC_FIXTURE for row in selected.evidence.evidence)
                or any(EvidenceSource.SYNTHETIC_FIXTURE in row.evidence_sources
                       for row in selected.findings.findings)):
            limitations.add(Limitation.SYNTHETIC_EVIDENCE)
        results.append(EndpointAnalysis(
            endpoint_ref=row.endpoint_ref, inventory_traffic_ids=selected.traffic_ids,
            endpoint=selected.reference.model_copy(update={"normalized_path": hint.path_hint, "method": hint.method}),
            api_function_summary=row.api_function_summary, authentication_context=row.authentication_context,
            authorization_context=row.authorization_context, hypotheses=tuple(hypotheses),
            analysis_limitations=tuple(sorted(limitations)), existing_validation=selected.findings.findings,
            existing_validation_ids=tuple(selected.finding_ids.values()),
        ))
    return tuple(results)


async def analyze(context: AnalysisContext, provider: ModelProvider, budget: AgentBudget) -> AnalysisResult:
    if context.size() > budget.limits.max_context_bytes:
        raise AgentError("analysis context exceeds the configured size limit")
    items = [{
        "role": "user",
        "content": json_data({
            "scan_id": str(context.scan_id),
            "endpoint_metadata": [endpoint.details.model_dump(mode="json") for endpoint in context.endpoints.values()],
        }),
    }]
    gateway = ToolGateway(context, budget.limits.max_tool_result_bytes)
    declarations = tool_declarations()
    used_ids = set()
    while True:
        budget.begin_loop()
        reply = await _call(
            provider, ModelRequest(INSTRUCTIONS, tuple(items), declarations, budget.limits.max_output_tokens), budget,
        )
        if reply.tool_calls:
            if reply.output is not None:
                raise AgentError("model mixed a final analysis with tool calls")
            items.extend(reply.reasoning)
            for call in reply.tool_calls:
                budget.use_tool()
                if not CALL_ID.fullmatch(call.call_id) or call.call_id in used_ids:
                    raise AgentError("invalid or duplicate model tool call ID")
                used_ids.add(call.call_id)
                result = gateway.execute(call)
                items.append({"type": "function_call", "call_id": call.call_id,
                              "name": call.name, "arguments": call.arguments})
                items.append({"type": "function_call_output", "call_id": call.call_id, "output": result})
            continue

        if reply.output is None or len(reply.output.encode("utf-8")) > budget.limits.max_context_bytes:
            raise AgentError("model returned no usable final analysis")
        try:
            draft = AnalysisDraft.model_validate_json(reply.output)
        except ValidationError:
            raise AgentError("model returned an invalid analysis schema") from None
        return AnalysisResult(
            analysis_id=uuid4(), scan_id=context.scan_id, provider=provider.kind, model_name=provider.model_name,
            usage=budget.report(provider.kind), created_at=datetime.now(UTC),
            endpoints=_materialize(draft, context),
        )
