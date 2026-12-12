import asyncio
import json
from uuid import uuid4

import pytest

from app.agent.budget import AgentBudget, AgentLimits
from app.agent.orchestrator import analyze
from app.agent.providers.base import AgentError, ModelReply, ProviderRateLimited, ProviderTimeout, ToolCall
from app.agent.providers.mock import MockProvider
from app.schemas.agent import AgentActivityLog, ProviderKind, TokenUsage


USAGE = TokenUsage(input_tokens=80, output_tokens=25, total_tokens=105)


def lookup(context, call_id, *, tool="get_endpoint_context", arguments=None):
    if arguments is None:
        arguments = json.dumps({"scan_id": str(context.scan_id), "endpoint_ref": "ep1"})
    return ModelReply(tool_calls=(ToolCall(call_id, tool, arguments),), usage=USAGE)


def test_default_loop_boundary_with_valid_continuations(agent_context, agent_draft):
    script = [lookup(agent_context, f"call_{number}") for number in range(4)]
    script.append(ModelReply(output=json.dumps(agent_draft), usage=USAGE))
    budget = AgentBudget(AgentLimits())
    report = asyncio.run(analyze(agent_context, MockProvider(script), budget))
    assert budget.loops == report.usage.model_calls == 5
    assert report.usage.tool_requests == report.usage.tool_calls == 4
    assert report.usage.tool_executions == 1
    assert [event.outcome for event in report.activity if event.event_type == "tool_result"] == [
        "succeeded", "reused", "reused", "reused",
    ]
    assert [event.sequence for event in report.activity] == list(range(1, len(report.activity) + 1))
    assert all(event.occurred_at.utcoffset().total_seconds() == 0 for event in report.activity)
    assert report.activity[-1].reason == "completed"
    attempts = [event for event in report.activity if event.event_type == "model_attempt"]
    assert [event.model_attempt for event in attempts] == [1, 2, 3, 4, 5]
    assert all(event.reserved_tokens == event.estimated_input_tokens + budget.limits.max_output_tokens
               for event in attempts)
    assert attempts[0].request_bytes < attempts[-1].request_bytes
    assert report.activity[-1].cumulative_usage.total_tokens == 5 * USAGE.total_tokens


def test_repeat_by_normalized_arguments_still_uses_tool_budget(agent_context):
    reordered = json.dumps({"endpoint_ref": "ep1", "scan_id": str(agent_context.scan_id)}, indent=2)
    script = [
        lookup(agent_context, "first"), lookup(agent_context, "second", arguments=reordered),
        lookup(agent_context, "third"),
    ]
    budget = AgentBudget(AgentLimits(max_tool_calls=2))
    with pytest.raises(AgentError, match="tool call limit"):
        asyncio.run(analyze(agent_context, MockProvider(script), budget))
    log = budget.activity_log(ProviderKind.MOCK)
    assert (log.usage.tool_requests, log.usage.tool_calls, log.usage.tool_executions) == (3, 2, 1)
    assert [event.outcome for event in log.events if event.event_type == "tool_result"] == [
        "succeeded", "reused", "failed",
    ]
    assert log.events[-1].reason == "tool_limit"
    assert log.usage.reported.total_tokens == 3 * USAGE.total_tokens


@pytest.mark.parametrize("reason", ["duplicate_tool_id", "tool_scope", "unregistered_tool"])
def test_rejected_calls_preserve_metadata_without_untrusted_tool_data(agent_context, reason):
    first = lookup(agent_context, "fixture-private-id")
    if reason == "duplicate_tool_id":
        second = first
    elif reason == "tool_scope":
        second = lookup(agent_context, "second", arguments=json.dumps({
            "scan_id": str(uuid4()), "endpoint_ref": "private-endpoint",
        }))
    else:
        second = lookup(agent_context, "second", tool="private-tool", arguments="private-arguments")
    budget = AgentBudget(AgentLimits())
    with pytest.raises(AgentError):
        asyncio.run(analyze(agent_context, MockProvider([first, second]), budget))
    log = budget.activity_log(ProviderKind.MOCK)
    assert log.usage.tool_calls == log.usage.tool_requests == 2
    assert log.usage.tool_executions == 1
    assert log.events[-2].reason == log.events[-1].reason == reason
    assert log.events[-2].tool_name == (None if reason == "unregistered_tool" else "get_endpoint_context")
    assert "private" not in log.model_dump_json()


def test_actual_task_cancellation_is_preserved(agent_context):
    async def run():
        entered = asyncio.Event()

        class BlockingProvider(MockProvider):
            async def respond(self, request):
                entered.set()
                await asyncio.Future()

        budget = AgentBudget(AgentLimits())
        task = asyncio.create_task(analyze(agent_context, BlockingProvider(), budget))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return budget.activity_log(ProviderKind.MOCK)

    log = asyncio.run(run())
    assert log.usage.calls_without_usage == log.usage.model_calls == 1
    assert log.usage.accounted_tokens == log.usage.estimated_reserved_tokens
    assert [event.outcome for event in log.events[-2:]] == ["cancelled", "cancelled"]
    assert log.events[-1].reason == "cancelled"


def test_rate_limit_attempt_and_timeout_are_separate_from_loop(agent_context):
    budget = AgentBudget(AgentLimits(max_retries=1))
    script = [ProviderRateLimited("private-rate-error", usage=USAGE), ProviderTimeout("private-timeout")]
    with pytest.raises(ProviderTimeout):
        asyncio.run(analyze(agent_context, MockProvider(script), budget))
    log = budget.activity_log(ProviderKind.OPENAI)
    results = [event for event in log.events if event.event_type == "model_result"]
    assert [(event.loop, event.model_attempt, event.reason) for event in results] == [
        (1, 1, "rate_limited"), (1, 2, "timeout"),
    ]
    assert results[0].reported_usage == USAGE and results[1].reported_usage is None
    assert all(event.elapsed_ms >= 0 for event in results)
    assert log.usage.cost_unavailable_reasons == ("prices_not_configured", "usage_missing")
    assert "private" not in log.model_dump_json()


def test_usage_overrun_keeps_model_result_and_stops(agent_context, agent_draft):
    usage = TokenUsage(input_tokens=60000, output_tokens=1, total_tokens=60001)
    provider = MockProvider([ModelReply(output=json.dumps(agent_draft), usage=usage)])
    budget = AgentBudget(AgentLimits())
    with pytest.raises(AgentError, match="reported usage"):
        asyncio.run(analyze(agent_context, provider, budget))
    log = budget.activity_log(ProviderKind.MOCK)
    assert log.events[-2].reported_usage == log.usage.reported == usage
    assert log.events[-2].reason == log.events[-1].reason == "reported_token_overrun"
    assert log.usage.accounted_tokens == usage.total_tokens


def test_cli_failure_exports_activity_with_usage(agent_traffic, tmp_path, monkeypatch, capsys):
    from app.agent.__main__ import main

    input_path = tmp_path / "capture.json"
    input_path.write_text("[" + agent_traffic.model_dump_json() + "]", encoding="utf-8")
    output = tmp_path / "exports"
    monkeypatch.setattr("app.agent.__main__.EXPORT_DIRECTORY", output)
    monkeypatch.setattr("sys.argv", [
        "agent", "--traffic", str(input_path), "--max-tool-calls", "0", "--activity", "--export",
    ])
    monkeypatch.setattr("app.agent.__main__.MockProvider", lambda: MockProvider([
        ModelReply(tool_calls=(ToolCall("tool", "private-name", "private-args"),), usage=USAGE,
                   reasoning=({"encrypted_content": "private-reasoning"},)),
    ]))
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 1
    stderr = capsys.readouterr().err
    assert "private" not in stderr
    destination, = output.glob("*.activity.json")
    log = AgentActivityLog.model_validate_json(destination.read_bytes())
    assert log.scan_id == agent_traffic.scan_id
    assert log.usage.reported == USAGE
    assert log.events[-1].reason == "tool_limit"
    assert AgentActivityLog.model_validate_json(stderr.splitlines()[0]) == log
