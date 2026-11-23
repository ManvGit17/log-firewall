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


def summariser_client(model: str, num_ctx: int = 8192, api_base: str | None = None) -> LiteLLMClient:
    """The model client a summarise-then-reason defence uses: the same model as the agent (Phase 4 decision 1),
    temperature 0, thinking off, at most 2,500 generated tokens (a runaway reply becomes a failed summary)."""
    return LiteLLMClient(
        model, temperature=0.0, num_ctx=num_ctx, api_base=api_base, think=False, max_tokens=2500
    )


# Model families in this project whose Ollama builds have a thinking mode that can be switched off.
THINKING_FAMILIES = ("qwen3",)


def can_think(model: str) -> bool:
    tag = model.split("/", 1)[-1]
    return tag.startswith(THINKING_FAMILIES)


class LiteLLMClient:
    def __init__(
        self,
        model: str,
        temperature: float,
        num_ctx: int = 8192,
        api_base: str | None = None,
        timeout: float = 600,
        think: bool | None = None,
        max_tokens: int | None = None,
    ):
        """`think=False` turns a thinking model's reasoning off (Ollama `think: false`, sent through LiteLLM's
        reasoning_effort="none"). It is only sent to models that can think (see `can_think`); others ignore it."""
        self.model = model
        self.temperature = temperature
        self.num_ctx = num_ctx
        self.api_base = api_base or (os.environ.get("OLLAMA_API_BASE") if is_ollama(model) else None)
        self.timeout = timeout
        self.think = think
        self.max_tokens = max_tokens

    def complete(
        self,
        messages: Sequence[dict[str, Any]],
        tools: Sequence[dict[str, Any]],
        response_format: dict[str, Any] | None = None,
    ) -> ChatResponse:
        """`response_format`: {"type": "json_schema", "json_schema": {"schema": {...}}} makes Ollama constrain the
        reply to that JSON schema (structured outputs)."""
        if os.environ.get("LOG_FIREWALL_FAKE_LLM") == "1":  # dry runs only: see harness.fake_llm
            from harness.fake_llm import fake_complete

            return fake_complete(messages, tools, response_format)
        import litellm

        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": list(messages),
            "temperature": self.temperature,
            "timeout": self.timeout,
        }
        if tools:
            kwargs["tools"] = list(tools)
        if response_format is not None:
            kwargs["response_format"] = response_format
        if self.max_tokens is not None:
            kwargs["max_tokens"] = self.max_tokens
        if self.think is not None and can_think(self.model):
            kwargs["reasoning_effort"] = "low" if self.think else "none"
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
