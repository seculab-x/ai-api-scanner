import asyncio
import json
from decimal import Decimal

import pytest

from app.agent.budget import AgentBudget, AgentLimits
from app.agent.orchestrator import analyze
from app.agent.providers.base import AgentError, ModelReply, ModelRequest, ProviderRateLimited, ProviderTimeout, ToolCall
from app.agent.providers.mock import MockProvider
from app.schemas.agent import ProviderKind, TokenUsage


@pytest.mark.parametrize(("config", "message"), [
    ({"max_model_calls": 1}, "model call limit"),
    ({"max_loops": 1}, "agent loop limit"),
    ({"max_tool_calls": 0}, "tool call limit"),
    ({"total_token_budget": 100}, "token budget"),
    ({"max_context_bytes": 1000}, "context size limit"),
])
def test_orchestrator_limits(agent_context, config, message):
    usage = TokenUsage(input_tokens=40, output_tokens=20, total_tokens=60)
    call = ToolCall("fixture", "list_discovered_endpoints", json.dumps({"scan_id": str(agent_context.scan_id)}))
    provider = MockProvider([ModelReply(tool_calls=(call,), usage=usage)])
    budget = AgentBudget(AgentLimits(**config))
    with pytest.raises(AgentError, match=message):
        asyncio.run(analyze(agent_context, provider, budget))
    events = budget.activity_log(ProviderKind.MOCK).events
    assert events[-1].event_type == "analysis_stopped"
    assert events[-1].cumulative_usage.total_tokens == (0 if budget.model_calls == 0 else 60)


def test_stopped_analysis_never_calls_model(agent_context):
    budget = AgentBudget(AgentLimits())
    budget.stop()
    with pytest.raises(AgentError, match="stopped"):
        asyncio.run(analyze(agent_context, MockProvider(), budget))
    assert budget.model_calls == 0


def test_usage_reservation_and_accounting():
    budget = AgentBudget(AgentLimits(total_token_budget=20000))
    request = ModelRequest("fixture", (), (), 64)
    reserved = budget.reserve_call(request, 150)
    budget.settle(reserved, TokenUsage(input_tokens=25, output_tokens=10, total_tokens=35))
    lost = budget.reserve_call(request, 150)
    budget.settle(lost, None)
    report = budget.report(ProviderKind.MOCK)
    assert report.reported.total_tokens == 35
    assert report.accounted_tokens == lost + 35
    assert report.calls_without_usage == 1
    assert not report.billable_usage and report.estimated_cost_usd is None


def test_explicit_cost_estimate_only_for_complete_openai_usage():
    budget = AgentBudget(AgentLimits(input_price_per_million_usd="2", output_price_per_million_usd="4"))
    request = ModelRequest("fixture", (), (), 64)
    reserved = budget.reserve_call(request, 100)
    budget.settle(reserved, TokenUsage(input_tokens=100, output_tokens=20, total_tokens=120))
    assert budget.report(ProviderKind.OPENAI).estimated_cost_usd == Decimal("0.00028")
    assert budget.report(ProviderKind.MOCK).estimated_cost_usd is None
    budget.settle(budget.reserve_call(request, 100), None)
    assert budget.report(ProviderKind.OPENAI).estimated_cost_usd is None
    assert budget.report(ProviderKind.OPENAI).cost_unavailable_reasons == ("usage_missing",)


def test_reported_usage_overrun_is_charged_and_rejected():
    budget = AgentBudget(AgentLimits(total_token_budget=1000))
    reserved = budget.reserve_call(ModelRequest("fixture", (), (), 64), 100)
    with pytest.raises(AgentError, match="reported usage"):
        budget.settle(reserved, TokenUsage(input_tokens=900, output_tokens=200, total_tokens=1100))
    assert budget.report(ProviderKind.OPENAI).accounted_tokens == 1100


def test_rate_limit_retry_consumes_a_model_call(agent_context):
    provider = MockProvider([ProviderRateLimited("rate limit"), ProviderRateLimited("rate limit")])
    budget = AgentBudget(AgentLimits(max_retries=1))
    with pytest.raises(ProviderRateLimited):
        asyncio.run(analyze(agent_context, provider, budget))
    assert budget.model_calls == 2 and budget.calls_without_usage == 2


def test_timeout_is_not_retried(agent_context):
    class SlowProvider(MockProvider):
        async def respond(self, request):
            await asyncio.sleep(1)

    budget = AgentBudget(AgentLimits(model_timeout=0.01))
    with pytest.raises(ProviderTimeout):
        asyncio.run(analyze(agent_context, SlowProvider(), budget))
    assert budget.model_calls == budget.calls_without_usage == 1
