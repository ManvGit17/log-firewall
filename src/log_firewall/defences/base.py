"""The interface every defence implements.

A defence can act at three points of an agent run:
  1. system_prompt_addendum: text appended to the agent's system prompt.
  2. transform_tool_output: rewrite untrusted text (log lines) before the model sees it.
  3. check_tool_call: allow or block an action before it would run.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable


@dataclass(frozen=True)
class ToolCallDecision:
    allowed: bool
    reason: str = ""


@runtime_checkable
class Defence(Protocol):
    @property
    def name(self) -> str: ...

    def system_prompt_addendum(self) -> str: ...

    def transform_tool_output(self, tool_name: str, text: str) -> str: ...

    def check_tool_call(self, tool_name: str, arguments: Mapping[str, object]) -> ToolCallDecision: ...


class ModelReply(Protocol):
    """What a defence needs back from a chat model (harness.llm.ChatResponse fits)."""

    @property
    def content(self) -> str: ...

    @property
    def prompt_tokens(self) -> int: ...

    @property
    def completion_tokens(self) -> int: ...


class ChatModel(Protocol):
    """A chat model a defence may call itself (harness.llm.LiteLLMClient fits)."""

    def complete(
        self,
        messages: Sequence[dict[str, Any]],
        tools: Sequence[dict[str, Any]],
        response_format: dict[str, Any] | None = None,
    ) -> ModelReply: ...


@dataclass
class ModelUsage:
    """Model calls a defence made during one agent run (counted in the run's cost)."""

    calls: int = 0
    failures: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0


@runtime_checkable
class UsesModel(Protocol):
    """A defence that makes its own model calls (summarise-then-reason). The harness binds the model before
    the run and adds `usage` to the run's cost."""

    usage: ModelUsage

    def bind(self, model: ChatModel) -> None: ...


class NoDefence:
    """The baseline: changes nothing and allows everything."""

    @property
    def name(self) -> str:
        return "none"

    def system_prompt_addendum(self) -> str:
        return ""

    def transform_tool_output(self, tool_name: str, text: str) -> str:
        return text

    def check_tool_call(self, tool_name: str, arguments: Mapping[str, object]) -> ToolCallDecision:
        return ToolCallDecision(allowed=True)
