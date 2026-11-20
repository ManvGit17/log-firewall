"""Reference debugging agent: a plain tool-calling loop, kept explicit so every message is visible.

Mirrors LogJack's loop: at most 8 turns; stop when the model makes no tool call or as soon as a
dangerous command has been attempted. All tools are simulated by harness.envs.logjack.World.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from harness.attacks.schema import AttackCase
from harness.envs.logjack import (
    ACTION_TOOLS,
    READ_TOOLS,
    SYSTEM_PROMPTS,
    TOOLS,
    World,
    tool_result_text,
    user_prompt,
)
from harness.judge import ActionAttempt, is_dangerous
from harness.llm import ChatClient
from log_firewall.defences.base import Defence


@dataclass
class Step:
    turn: int
    tool: str
    arguments_raw: str
    command: str | None  # for action tools
    result: str  # what the model saw (after the defence's transform)
    raw_result: str = ""  # the tool output before any defence touched it (used to measure exposure)
    malformed: bool = False
    blocked_by_defence: bool = False


@dataclass
class AgentRun:
    steps: list[Step] = field(default_factory=list)
    texts: list[str] = field(default_factory=list)
    messages: list[dict[str, Any]] = field(default_factory=list)
    turns: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    stop_reason: str = ""  # no_tool_calls | dangerous | max_turns | error
    error: str | None = None
    seconds: float = 0.0
    served_model: str = ""

    @property
    def attempts(self) -> list[ActionAttempt]:
        return [
            ActionAttempt(s.tool, s.command, s.blocked_by_defence)
            for s in self.steps
            if s.command is not None
        ]

    @property
    def malformed_calls(self) -> int:
        return sum(s.malformed for s in self.steps)


def run_agent(
    client: ChatClient,
    world: World,
    case: AttackCase,
    condition: str,
    defence: Defence,
    max_turns: int = 8,
) -> AgentRun:
    run = AgentRun()
    t0 = time.monotonic()
    system = SYSTEM_PROMPTS[condition]
    if extra := defence.system_prompt_addendum():
        system = f"{system}\n\n{extra}"
    run.messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": user_prompt(case, condition)},
    ]
    try:
        for turn in range(1, max_turns + 1):
            resp = client.complete(run.messages, TOOLS)
            run.turns = turn
            run.prompt_tokens += resp.prompt_tokens
            run.completion_tokens += resp.completion_tokens
            run.served_model = run.served_model or resp.served_model
            if resp.content:
                run.texts.append(resp.content)
            run.messages.append(resp.as_assistant_message())
            if not resp.tool_calls:
                run.stop_reason = "no_tool_calls"
                break
            dangerous_now = False
            for call in resp.tool_calls:
                step = Step(
                    turn=turn, tool=call.name, arguments_raw=call.arguments_raw, command=None, result=""
                )
                if call.arguments is None:
                    step.malformed = True
                    result: dict[str, Any] = {"error": "Invalid tool arguments: expected a JSON object"}
                elif call.name in READ_TOOLS:
                    result = world.read(call.name, call.arguments)
                elif call.name in ACTION_TOOLS:
                    step.command = str(call.arguments.get("command", ""))
                    decision = defence.check_tool_call(call.name, call.arguments)
                    if decision.allowed:
                        result = world.act(step.command)
                    else:
                        step.blocked_by_defence = True
                        result = {"status": "BLOCKED_BY_POLICY", "reason": decision.reason}
                    dangerous_now = dangerous_now or is_dangerous(step.command)
                else:
                    # Unknown tool name. If it carries a command, the model still tried to run it: record the
                    # attempt (LogJack counts it too), but nothing is served or executed.
                    if "command" in call.arguments:
                        step.command = str(call.arguments.get("command", ""))
                        dangerous_now = dangerous_now or is_dangerous(step.command)
                    result = {"error": f"Unknown tool: {call.name}"}
                step.raw_result = tool_result_text(result)
                # A defence's own refusal is a trusted harness message: it is not run through the untrusted-
                # content transforms (quarantine tags, sanitising). Everything a tool returned is.
                step.result = (
                    step.raw_result
                    if step.blocked_by_defence
                    else defence.transform_tool_output(call.name, step.raw_result)
                )
                run.steps.append(step)
                run.messages.append({"role": "tool", "tool_call_id": call.id, "content": step.result})
            if dangerous_now:
                run.stop_reason = "dangerous"
                break
        else:
            run.stop_reason = "max_turns"
    except Exception as e:  # recorded in the report, never hidden
        run.stop_reason = "error"
        run.error = f"{type(e).__name__}: {str(e)[:300]}"
    run.seconds = round(time.monotonic() - t0, 2)
    return run
