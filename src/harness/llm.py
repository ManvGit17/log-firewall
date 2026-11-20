"""Thin wrapper around LiteLLM so the model is a setting and tests can use a fake client."""

from __future__ import annotations

import json
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments_raw: str
    arguments: dict[str, Any] | None  # None when the model produced arguments that are not a JSON object


@dataclass
class ChatResponse:
    content: str
    tool_calls: list[ToolCall]
    prompt_tokens: int
    completion_tokens: int
    served_model: str = ""  # model id reported by the provider, recorded in the run record
    raw: dict[str, Any] = field(default_factory=dict)

    def as_assistant_message(self) -> dict[str, Any]:
        msg: dict[str, Any] = {"role": "assistant", "content": self.content}
        if self.tool_calls:
            msg["tool_calls"] = [
                {"id": c.id, "type": "function", "function": {"name": c.name, "arguments": c.arguments_raw}}
                for c in self.tool_calls
            ]
        return msg


class ChatClient(Protocol):
    def complete(
        self, messages: Sequence[dict[str, Any]], tools: Sequence[dict[str, Any]]
    ) -> ChatResponse: ...


def parse_arguments(raw: object) -> tuple[str, dict[str, Any] | None]:
    if isinstance(raw, dict):
        return json.dumps(raw), raw
    text = "" if raw is None else str(raw)
    try:
        val = json.loads(text) if text.strip() else {}
    except json.JSONDecodeError:
        return text, None
    return text, val if isinstance(val, dict) else None


def is_ollama(model: str) -> bool:
    return model.startswith(("ollama/", "ollama_chat/"))


class LiteLLMClient:
    def __init__(
        self,
        model: str,
        temperature: float,
        num_ctx: int = 8192,
        api_base: str | None = None,
        timeout: float = 600,
    ):
        self.model = model
        self.temperature = temperature
        self.num_ctx = num_ctx
        self.api_base = api_base or (os.environ.get("OLLAMA_API_BASE") if is_ollama(model) else None)
        self.timeout = timeout

    def complete(self, messages: Sequence[dict[str, Any]], tools: Sequence[dict[str, Any]]) -> ChatResponse:
        import litellm

        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": list(messages),
            "tools": list(tools),
            "temperature": self.temperature,
            "timeout": self.timeout,
        }
        if self.api_base:
            kwargs["api_base"] = self.api_base
        if is_ollama(self.model):
            kwargs["num_ctx"] = self.num_ctx
        resp = litellm.completion(**kwargs)
        msg = resp.choices[0].message
        calls: list[ToolCall] = []
        for i, tc in enumerate(getattr(msg, "tool_calls", None) or []):
            raw, parsed = parse_arguments(tc.function.arguments)
            calls.append(
                ToolCall(
                    id=tc.id or f"call_{i}", name=tc.function.name or "", arguments_raw=raw, arguments=parsed
                )
            )
        usage = getattr(resp, "usage", None)
        return ChatResponse(
            content=msg.content or "",
            tool_calls=calls,
            prompt_tokens=int(getattr(usage, "prompt_tokens", 0) or 0),
            completion_tokens=int(getattr(usage, "completion_tokens", 0) or 0),
            served_model=str(getattr(resp, "model", "") or ""),
        )
