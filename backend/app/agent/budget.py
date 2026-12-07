"""Per-analysis counters and conservative pre-call reservations."""

from decimal import Decimal

from pydantic import Field, model_validator

from app.schemas.agent import AgentModel, ProviderKind, TokenUsage, UsageReport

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
        self.estimated_input_tokens = 0
        self.estimated_reserved_tokens = 0
        self.accounted_tokens = 0
        self.reported_input = 0
        self.reported_output = 0
        self.reported_total = 0
        self.calls_without_usage = 0

    def stop(self) -> None:
        self.stopped = True

    def check_running(self) -> None:
        if self.stopped:
            raise AgentError("analysis stopped")

    def begin_loop(self) -> None:
        self.check_running()
        if self.loops >= self.limits.max_loops:
            raise AgentError("agent loop limit reached")
        self.loops += 1

    def use_tool(self) -> None:
        self.check_running()
        if self.tool_calls >= self.limits.max_tool_calls:
            raise AgentError("tool call limit reached")
        self.tool_calls += 1

    def reserve_call(self, request: ModelRequest, wire_bytes: int) -> int:
        self.check_running()
        if wire_bytes > self.limits.max_context_bytes:
            raise AgentError("model request exceeds the context size limit")
        if self.model_calls >= self.limits.max_model_calls:
            raise AgentError("model call limit reached")
        estimated = wire_bytes + TOKEN_ESTIMATE_OVERHEAD
        cost = estimated + request.max_output_tokens
        if self.accounted_tokens + cost > self.limits.total_token_budget:
            raise AgentError("token budget would be exceeded")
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
            raise AgentError("reported usage exceeded the token budget")

    def report(self, kind: ProviderKind) -> UsageReport:
        estimated_cost = None
        input_price = self.limits.input_price_per_million_usd
        output_price = self.limits.output_price_per_million_usd
        if (kind is ProviderKind.OPENAI and self.model_calls and not self.calls_without_usage
                and input_price is not None and output_price is not None):
            estimated_cost = (self.reported_input * input_price + self.reported_output * output_price) / 1000000
        return UsageReport(
            model_calls=self.model_calls, tool_calls=self.tool_calls,
            estimated_input_tokens=self.estimated_input_tokens,
            estimated_reserved_tokens=self.estimated_reserved_tokens,
            accounted_tokens=self.accounted_tokens, calls_without_usage=self.calls_without_usage,
            reported=TokenUsage(input_tokens=self.reported_input, output_tokens=self.reported_output,
                                total_tokens=self.reported_total),
            billable_usage=kind is ProviderKind.OPENAI,
            estimated_cost_usd=estimated_cost,
        )
