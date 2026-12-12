"""Deterministic fixture provider with support for scripted replies and errors."""

import json
from collections import deque
from collections.abc import Iterable

from app.schemas.agent import ProviderKind, TokenUsage

from .base import ModelReply, ModelRequest, ProviderError


class MockProvider:
    kind = ProviderKind.MOCK
    model_name = "deterministic-mock"

    def __init__(self, script: Iterable[ModelReply | ProviderError] | None = None):
        self._script = deque(script) if script is not None else None

    async def respond(self, request: ModelRequest) -> ModelReply:
        if self._script is not None:
            if not self._script:
                raise ProviderError("mock reply script exhausted")
            step = self._script.popleft()
            if isinstance(step, ProviderError):
                raise step
            return step
        usage = TokenUsage(input_tokens=40, output_tokens=20, total_tokens=60)
        initial = json.loads(request.items[0]["content"])
        if request.independent:
            return ModelReply(output=json.dumps({"endpoints": [
                {"endpoint_ref": item["endpoint"]["endpoint_ref"],
                 "function": item["endpoint"]["function_hint"], "proposals": []}
                for item in initial["endpoint_metadata"]
            ]}), usage=usage)
        return ModelReply(
            output=json.dumps({"endpoints": [
                {
                    "endpoint_ref": item["endpoint"]["endpoint_ref"],
                    "api_function_summary": item["endpoint"]["function_hint"],
                    "authentication_context": "observed_metadata_only",
                    "authorization_context": "needs_review",
                    "hypotheses": [],
                    "analysis_limitations": ["observation_only", "evidence_gaps"],
                }
                for item in initial["endpoint_metadata"]
            ]}),
            usage=usage,
        )
