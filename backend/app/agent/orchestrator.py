"""Run bounded model/tool turns and record sanitized run activity."""

import asyncio
import re
from datetime import UTC, datetime
from time import monotonic
from time import monotonic

from pydantic import ValidationError

from app.schemas.agent import ActivityOutcome, ActivityReason, ActivityType, AnalysisDraft, AnalysisResult, ToolName
from app.schemas.independent import IndependentAnalysisResult, IndependentDraft

from .assessment import materialize, review_basis
from .budget import AgentBudget
from .context import AnalysisContext, json_data
from .independent import compare, model_metadata
from .prompts import INDEPENDENT_INSTRUCTIONS, INSTRUCTIONS
from .providers.base import (
    AgentError, ModelProvider, ModelRequest, ProviderError, ProviderRateLimited, ProviderTimeout, ToolCall,
    responses_payload,
)
from .tools import TOOL_SPECS, ToolGateway, tool_declarations


CALL_ID = re.compile(r"[A-Za-z0-9_-]{1,128}", re.ASCII)


async def _model_attempt(provider: ModelProvider, request: ModelRequest, budget: AgentBudget, wire_bytes: int):
    reserved = budget.reserve_call(request, wire_bytes)
    attempt = budget.model_calls
    budget.record(ActivityType.MODEL_ATTEMPT, model_attempt=attempt, request_bytes=wire_bytes,
                  estimated_input_tokens=reserved - request.max_output_tokens, reserved_tokens=reserved)
    started = monotonic()
    usage = None
    reason = None
    try:
        async with asyncio.timeout(budget.limits.model_timeout):
            reply = await provider.respond(request)
        usage = reply.usage
        return reply
    except TimeoutError:
        reason = ActivityReason.TIMEOUT
        raise ProviderTimeout("model request timed out") from None
    except asyncio.CancelledError:
        reason = ActivityReason.CANCELLED
        raise
    except ProviderError as error:
        reason = error.reason
        usage = error.usage
        raise
    except Exception:
        reason = ActivityReason.INTERNAL_ERROR
        raise
    finally:
        elapsed_ms = round((monotonic() - started) * 1000)
        try:
            budget.settle(reserved, usage)
        except AgentError as error:
            reason = error.reason
            raise
        finally:
            outcome = ActivityOutcome.SUCCEEDED if reason is None else ActivityOutcome.FAILED
            if reason is ActivityReason.CANCELLED:
                outcome = ActivityOutcome.CANCELLED
            budget.record(ActivityType.MODEL_RESULT, model_attempt=attempt, elapsed_ms=elapsed_ms,
                          reported_usage=usage, outcome=outcome, reason=reason)


async def _call(provider: ModelProvider, request: ModelRequest, budget: AgentBudget):
    wire_bytes = len(json_data(responses_payload(request, provider.model_name)).encode("utf-8"))
    for retry in range(budget.limits.max_retries + 1):
        try:
            reply = await _model_attempt(provider, request, budget, wire_bytes)
        except ProviderRateLimited:
            if retry == budget.limits.max_retries:
                raise
            await asyncio.sleep(0.25 * (retry + 1))
        else:
            budget.check_running()
            return reply
    raise AssertionError("unreachable retry state")


def _tool_name(call: ToolCall) -> ToolName | None:
    return ToolName(call.name) if call.name in TOOL_SPECS else None


def _read_tool(call: ToolCall, request_number: int, used_ids: set[str], gateway: ToolGateway,
               budget: AgentBudget) -> str:
    fields = {"tool_request": request_number, "tool_name": _tool_name(call)}
    try:
        budget.use_tool()
        if not CALL_ID.fullmatch(call.call_id):
            raise AgentError("invalid model tool call ID", reason=ActivityReason.INVALID_TOOL_ID)
        if call.call_id in used_ids:
            raise AgentError("duplicate model tool call ID", reason=ActivityReason.DUPLICATE_TOOL_ID)
        used_ids.add(call.call_id)
        result, reused = gateway.lookup(call)
    except AgentError as error:
        budget.record(ActivityType.TOOL_RESULT, **fields, outcome=ActivityOutcome.FAILED, reason=error.reason)
        raise
    finally:
        budget.tool_executions = gateway.executions
    budget.record(ActivityType.TOOL_RESULT, **fields,
                  outcome=ActivityOutcome.REUSED if reused else ActivityOutcome.SUCCEEDED)
    return result


async def _draft(context: AnalysisContext, provider: ModelProvider, budget: AgentBudget,
                 independent: bool = False) -> AnalysisDraft | IndependentDraft:
    if context.size() > budget.limits.max_context_bytes:
        raise AgentError("analysis context exceeds the configured size limit", reason=ActivityReason.CONTEXT_LIMIT)
    items = [{
        "role": "user",
        "content": json_data({
            "scan_id": str(context.scan_id),
            "endpoint_metadata": [
                model_metadata(endpoint) if independent else endpoint.details.model_dump(mode="json") | {
                    "review_basis": {category: basis for category, basis in review_basis(endpoint).items() if basis},
                }
                for endpoint in context.endpoints.values()
            ],
        }),
    }]
    gateway = ToolGateway(context, budget.limits.max_tool_result_bytes)
    declarations = tool_declarations()
    used_ids: set[str] = set()
    while True:
        budget.begin_loop()
        reply = await _call(
            provider, ModelRequest(INDEPENDENT_INSTRUCTIONS if independent else INSTRUCTIONS, tuple(items),
                                   declarations, budget.limits.max_output_tokens, independent), budget,
        )
        if reply.tool_calls:
            start = budget.tool_requests + 1
            for call in reply.tool_calls:
                budget.tool_requests += 1
                budget.record(ActivityType.TOOL_REQUEST, tool_request=budget.tool_requests, tool_name=_tool_name(call))
            if reply.output is not None:
                raise AgentError("model mixed a final analysis with tool calls", reason=ActivityReason.INVALID_ANALYSIS)
            items.extend(reply.reasoning)
            for request_number, call in enumerate(reply.tool_calls, start):
                result = _read_tool(call, request_number, used_ids, gateway, budget)
                items.append({"type": "function_call", "call_id": call.call_id,
                              "name": call.name, "arguments": call.arguments})
                items.append({"type": "function_call_output", "call_id": call.call_id, "output": result})
            continue

        if reply.output is None or len(reply.output.encode("utf-8")) > budget.limits.max_context_bytes:
            raise AgentError("model returned no usable final analysis", reason=ActivityReason.INVALID_ANALYSIS)
        try:
            return (IndependentDraft if independent else AnalysisDraft).model_validate_json(reply.output)
        except ValidationError:
            raise AgentError("model returned an invalid analysis schema", reason=ActivityReason.INVALID_ANALYSIS) from None


async def analyze(context: AnalysisContext, provider: ModelProvider, budget: AgentBudget, *,
                  independent: bool = False) -> AnalysisResult:
    budget.scan_id = context.scan_id
    budget.start()
    started = monotonic()
    comparison = None
    try:
        draft = await _draft(context, provider, budget, independent)
        if isinstance(draft, IndependentDraft):
            endpoints, comparison = compare(draft, context)
            comparison = comparison.model_copy(update={"elapsed_ms": round((monotonic() - started) * 1000)})
        else:
            endpoints = materialize(draft, context)
    except asyncio.CancelledError:
        budget.finish(ActivityReason.CANCELLED)
        raise
    except AgentError as error:
        budget.finish(error.reason)
        raise
    except Exception:
        budget.finish(ActivityReason.INTERNAL_ERROR)
        raise
    budget.finish(ActivityReason.COMPLETED)
    activity = budget.activity_log(provider.kind)
    fields = dict(
        analysis_id=activity.analysis_id, scan_id=context.scan_id, provider=provider.kind, model_name=provider.model_name,
        usage=activity.usage, created_at=datetime.now(UTC), endpoints=endpoints, activity=activity.events,
    )
    if comparison is not None:
        return IndependentAnalysisResult(**fields, comparison=comparison)
    return AnalysisResult(**fields)
