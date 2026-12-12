"""Per-analysis counters and conservative pre-call reservations."""

from datetime import UTC, datetime
from decimal import Decimal
from uuid import UUID, uuid4

from pydantic import Field, model_validator

from app.schemas.agent import (
    ActivityOutcome, ActivityReason, ActivityType, AgentActivityEvent, AgentActivityLog, AgentModel,
    CostUnavailableReason, ProviderKind, TokenUsage, UsageReport,
)

from .providers.base import AgentError, ModelRequest

TOKEN_ESTIMATE_OVERHEAD = 256


class AgentLimits(AgentModel):
    max_model_calls: int = Field(default=6, ge=1, le=25)
    max_tool_calls: int = Field(default=12, ge=0, le=100)
    max_loops: int = Field(default=5, ge=1, le=25)
    max_context_bytes: int = Field(default=24000, ge=1, le=262144)
    max_tool_result_bytes: int = Field(default=6000, ge=1, le=65536)
    max_output_tokens: int = Field(default=2400, ge=16, le=16000)
    total_token_budget: int = Field(default=60000, ge=1, le=1000000)
    model_timeout: float = Field(default=25, gt=0, le=120)
    max_retries: int = Field(default=1, ge=0, le=2)
    input_price_per_million_usd: Decimal | None = Field(default=None, ge=0, allow_inf_nan=False)
    output_price_per_million_usd: Decimal | None = Field(default=None, ge=0, allow_inf_nan=False)

    @model_validator(mode="after")
    def validate_prices(self):
        if (self.input_price_per_million_usd is None) != (self.output_price_per_million_usd is None):
            raise ValueError("configure both token prices or leave both unset")
        return self


class AgentBudget:
    def __init__(self, limits: AgentLimits):
        self.limits = limits
        self.stopped = False
        self.model_calls = 0
        self.loops = 0
        self.tool_calls = 0
        self.tool_requests = 0
        self.tool_executions = 0
        self.estimated_input_tokens = 0
        self.estimated_reserved_tokens = 0
        self.accounted_tokens = 0
        self.reported_input = 0
        self.reported_output = 0
        self.reported_total = 0
        self.calls_without_usage = 0
        self.analysis_id = uuid4()
        self.scan_id: UUID | None = None
        self._events: list[AgentActivityEvent] = []

    def record(self, event_type: ActivityType, **fields) -> None:
        self._events.append(AgentActivityEvent(
            sequence=len(self._events) + 1, occurred_at=datetime.now(UTC), event_type=event_type,
            loop=self.loops, cumulative_usage=self.reported_usage(), accounted_tokens=self.accounted_tokens,
            **fields,
        ))

    def start(self) -> None:
        if not self._events:
            self.record(ActivityType.ANALYSIS_STARTED)

    def finish(self, reason: ActivityReason) -> None:
        self.start()
        if self._events[-1].event_type in {ActivityType.ANALYSIS_COMPLETED, ActivityType.ANALYSIS_STOPPED}:
            return
        if reason is ActivityReason.COMPLETED:
            self.record(ActivityType.ANALYSIS_COMPLETED, outcome=ActivityOutcome.SUCCEEDED, reason=reason)
        else:
            cancelled = reason in {ActivityReason.STOP_REQUESTED, ActivityReason.CANCELLED}
            self.record(ActivityType.ANALYSIS_STOPPED, reason=reason,
                        outcome=ActivityOutcome.CANCELLED if cancelled else ActivityOutcome.FAILED)

    def activity_log(self, kind: ProviderKind) -> AgentActivityLog:
        return AgentActivityLog(analysis_id=self.analysis_id, scan_id=self.scan_id, provider=kind,
                                events=tuple(self._events), usage=self.report(kind))

    def stop(self) -> None:
        self.stopped = True

    def check_running(self) -> None:
        if self.stopped:
            raise AgentError("analysis stopped", reason=ActivityReason.STOP_REQUESTED)

    def begin_loop(self) -> None:
        self.check_running()
        if self.loops >= self.limits.max_loops:
            raise AgentError("agent loop limit reached", reason=ActivityReason.LOOP_LIMIT)
        self.loops += 1
        self.record(ActivityType.LOOP_STARTED)

    def use_tool(self) -> None:
        self.check_running()
        if self.tool_calls >= self.limits.max_tool_calls:
            raise AgentError("tool call limit reached", reason=ActivityReason.TOOL_LIMIT)
        self.tool_calls += 1

    def reserve_call(self, request: ModelRequest, wire_bytes: int) -> int:
        self.check_running()
        if wire_bytes > self.limits.max_context_bytes:
            raise AgentError("model request exceeds the context size limit", reason=ActivityReason.CONTEXT_LIMIT)
        if self.model_calls >= self.limits.max_model_calls:
            raise AgentError("model call limit reached", reason=ActivityReason.MODEL_LIMIT)
        estimated = wire_bytes + TOKEN_ESTIMATE_OVERHEAD
        cost = estimated + request.max_output_tokens
        if self.accounted_tokens + cost > self.limits.total_token_budget:
            raise AgentError("token budget would be exceeded", reason=ActivityReason.TOKEN_BUDGET)
        self.model_calls += 1
        self.estimated_input_tokens += estimated
        self.estimated_reserved_tokens += cost
        self.accounted_tokens += cost
        return cost

    def settle(self, reserved: int, usage: TokenUsage | None) -> None:
        if usage is None:
            self.calls_without_usage += 1
            return
        self.reported_input += usage.input_tokens
        self.reported_output += usage.output_tokens
        self.reported_total += usage.total_tokens
        self.accounted_tokens += max(usage.total_tokens, usage.input_tokens + usage.output_tokens) - reserved
        if self.accounted_tokens > self.limits.total_token_budget:
            raise AgentError("reported usage exceeded the token budget", reason=ActivityReason.REPORTED_TOKEN_OVERRUN)

    def reported_usage(self) -> TokenUsage:
        return TokenUsage(input_tokens=self.reported_input, output_tokens=self.reported_output,
                          total_tokens=self.reported_total)

    def report(self, kind: ProviderKind) -> UsageReport:
        estimated_cost = None
        input_price = self.limits.input_price_per_million_usd
        output_price = self.limits.output_price_per_million_usd
        reasons = []
        if kind is ProviderKind.MOCK:
            reasons.append(CostUnavailableReason.NON_BILLABLE_PROVIDER)
        else:
            if not self.model_calls:
                reasons.append(CostUnavailableReason.NO_MODEL_CALLS)
            if input_price is None or output_price is None:
                reasons.append(CostUnavailableReason.PRICES_NOT_CONFIGURED)
            if self.calls_without_usage:
                reasons.append(CostUnavailableReason.USAGE_MISSING)
            if not reasons:
                estimated_cost = (self.reported_input * input_price + self.reported_output * output_price) / 1000000
        return UsageReport(
            model_calls=self.model_calls, tool_calls=self.tool_calls,
            estimated_input_tokens=self.estimated_input_tokens,
            estimated_reserved_tokens=self.estimated_reserved_tokens,
            accounted_tokens=self.accounted_tokens, calls_without_usage=self.calls_without_usage,
            reported=self.reported_usage(),
            billable_usage=kind is ProviderKind.OPENAI,
            estimated_cost_usd=estimated_cost,
            tool_requests=self.tool_requests, tool_executions=self.tool_executions,
            cost_unavailable_reasons=tuple(reasons),
        )
