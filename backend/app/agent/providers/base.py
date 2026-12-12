"""Provider-neutral asynchronous model request and response contract."""

from dataclasses import dataclass
from typing import Protocol

from app.schemas.agent import ActivityReason, AnalysisDraft, ProviderKind, TokenUsage
from app.schemas.independent import IndependentDraft


class AgentError(RuntimeError):
    """Agent failure containing a fixed, safe diagnostic."""

    reason = ActivityReason.INVALID_CONFIGURATION_OR_INPUT

    def __init__(self, message: str, *, reason: ActivityReason | None = None):
        super().__init__(message)
        if reason is not None:
            self.reason = reason


class ProviderError(AgentError):
    reason = ActivityReason.PROVIDER_ERROR

    def __init__(self, message: str, usage: TokenUsage | None = None):
        super().__init__(message)
        self.usage = usage


class ProviderTimeout(ProviderError):
    reason = ActivityReason.TIMEOUT


class ProviderRefusal(ProviderError):
    reason = ActivityReason.PROVIDER_REFUSAL


class ProviderRateLimited(ProviderError):
    reason = ActivityReason.RATE_LIMITED


@dataclass(frozen=True)
class ToolCall:
    call_id: str
    name: str
    arguments: str


@dataclass(frozen=True)
class ModelRequest:
    instructions: str
    items: tuple[dict, ...]
    tools: tuple[dict, ...]
    max_output_tokens: int
    independent: bool = False


@dataclass(frozen=True)
class ModelReply:
    output: str | None = None
    tool_calls: tuple[ToolCall, ...] = ()
    reasoning: tuple[dict, ...] = ()
    usage: TokenUsage | None = None


class ModelProvider(Protocol):
    kind: ProviderKind
    model_name: str

    async def respond(self, request: ModelRequest) -> ModelReply:
        ...


def responses_payload(request: ModelRequest, model_name: str) -> dict:
    return {
        "model": model_name,
        "instructions": request.instructions,
        "input": list(request.items),
        "tools": list(request.tools),
        "parallel_tool_calls": False,
        "max_output_tokens": request.max_output_tokens,
        "store": False,
        "include": ["reasoning.encrypted_content"],
        "text": {"format": {
            "type": "json_schema", "name": "api_hypotheses", "strict": True,
            "schema": (IndependentDraft if request.independent else AnalysisDraft).model_json_schema(),
        }},
    }
