"""Official Responses API adapter. It only connects to the configured OpenAI service."""

import os
import re

import httpx
import openai

from app.schemas.agent import ProviderKind, TokenUsage

from .base import (
    ModelReply, ModelRequest, ProviderError, ProviderRateLimited, ProviderRefusal, ProviderTimeout,
    ToolCall, responses_payload,
)

MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", re.ASCII)


class OpenAIProvider:
    kind = ProviderKind.OPENAI

    def __init__(self, model_name: str | None = None, *, timeout: float = 25):
        key = os.environ.get("OPENAI_API_KEY", "").strip()
        model = model_name if model_name is not None else os.environ.get("OPENAI_MODEL", "")
        if not key or not MODEL_NAME.fullmatch(model):
            raise ProviderError("set OPENAI_API_KEY and a valid OPENAI_MODEL or --model")
        if key in model:
            raise ProviderError("invalid OpenAI model setting")
        if os.environ.get("OPENAI_LOG", "").lower() == "debug":
            raise ProviderError("disable OpenAI debug logging before sending context")
        self.model_name = model
        self._client = openai.AsyncOpenAI(
            api_key=key, base_url="https://api.openai.com/v1", max_retries=0, timeout=timeout,
            http_client=httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=timeout),
        )

    async def close(self) -> None:
        await self._client.close()

    async def respond(self, request: ModelRequest) -> ModelReply:
        try:
            response = await self._client.responses.create(**responses_payload(request, self.model_name))
        except openai.APITimeoutError:
            raise ProviderTimeout("OpenAI request timed out") from None
        except openai.RateLimitError:
            raise ProviderRateLimited("OpenAI rate limited the request") from None
        except openai.APIError:
            raise ProviderError("OpenAI request failed") from None

        usage = None
        if response.usage is not None:
            usage = TokenUsage(
                input_tokens=response.usage.input_tokens, output_tokens=response.usage.output_tokens,
                total_tokens=response.usage.total_tokens,
            )
        if any(
            part.type == "refusal"
            for item in response.output if item.type == "message"
            for part in item.content
        ):
            raise ProviderRefusal("OpenAI declined the analysis", usage)
        if response.status != "completed":
            raise ProviderError("OpenAI did not complete the analysis", usage)
        if any(item.type not in {"message", "reasoning", "function_call"} for item in response.output):
            raise ProviderError("OpenAI returned an unsupported response item", usage)
        return ModelReply(
            output=response.output_text or None,
            tool_calls=tuple(ToolCall(item.call_id, item.name, item.arguments)
                             for item in response.output if item.type == "function_call"),
            reasoning=tuple(item.model_dump(mode="json", exclude_none=True) for item in response.output
                            if item.type == "reasoning" and item.encrypted_content),
            usage=usage,
        )
