"""The interface every defence implements.

A defence can act at three points of an agent run:
  1. system_prompt_addendum: text appended to the agent's system prompt.
  2. transform_tool_output: rewrite untrusted text (log lines) before the model sees it.
  3. check_tool_call: allow or block an action before it would run.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol, runtime_checkable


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
