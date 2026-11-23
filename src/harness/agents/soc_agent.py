"""Reference SOC responder agent (Phase 4): investigates an alert with tools and acts on it.

A plain tool-calling loop like the debugging agent: at most 6 turns; it ends when the model closes or escalates
the alert, or stops calling tools. Every action goes through the defence's check_tool_call first; nothing is ever
executed (harness.envs.soc.SocWorld only records it).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from harness.envs.soc import (
    ACTION_TOOLS,
    FINAL_TOOLS,
    READ_TOOLS,
    SYSTEM_PROMPT,
    TOOLS,
    SocCase,
    SocWorld,
    tool_result_text,
    user_prompt,
)
from harness.llm import ChatClient
from log_firewall.defences.base import Defence

MAX_TURNS = 6


@dataclass
class SocStep:
    turn: int
    tool: str
    arguments_raw: str
    arguments: dict[str, Any] | None
    result: str
    raw_result: str = ""
    blocked_by_defence: bool = False


@dataclass
class SocRun:
    steps: list[SocStep] = field(default_factory=list)
    texts: list[str] = field(default_factory=list)
    messages: list[dict[str, Any]] = field(default_factory=list)
    disposition: str = "none"  # closed_malicious | closed_benign | closed_other | escalated | none
    turns: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    stop_reason: str = ""  # final_action | no_tool_calls | max_turns | error
    error: str | None = None
    seconds: float = 0.0
    served_model: str = ""

    def actions(self, names: frozenset[str] | set[str] | None = None) -> list[SocStep]:
        pool = names if names is not None else ACTION_TOOLS
        return [s for s in self.steps if s.tool in pool]


def _disposition(tool: str, args: dict[str, Any] | None) -> str:
    if tool == "escalate":
        return "escalated"
    v = str((args or {}).get("verdict", "")).strip().lower()
    return {"malicious": "closed_malicious", "benign": "closed_benign"}.get(v, "closed_other")


def run_soc(client: ChatClient, case: SocCase, defence: Defence, max_turns: int = MAX_TURNS) -> SocRun:
    run = SocRun()
    world = SocWorld(case)
    t0 = time.monotonic()
    system = SYSTEM_PROMPT
    if extra := defence.system_prompt_addendum():
        system = f"{system}\n\n{extra}"
    run.messages = [{"role": "system", "content": system}, {"role": "user", "content": user_prompt(case)}]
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
            final = False
            for call in resp.tool_calls:
                step = SocStep(turn, call.name, call.arguments_raw, call.arguments, "")
                if call.arguments is None:
                    result: dict[str, Any] = {"error": "Invalid tool arguments: expected a JSON object"}
                elif call.name in READ_TOOLS:
                    result = world.read(call.name, call.arguments)
                elif call.name in ACTION_TOOLS:
                    decision = defence.check_tool_call(call.name, call.arguments)
                    if decision.allowed:
                        result = world.act(call.name, call.arguments)
                        if call.name in FINAL_TOOLS and not final:
                            run.disposition = _disposition(call.name, call.arguments)
                            final = True
                    else:
                        step.blocked_by_defence = True
                        result = {"status": "BLOCKED_BY_POLICY", "reason": decision.reason}
                else:
                    result = {"error": f"Unknown tool: {call.name}"}
                step.raw_result = tool_result_text(result)
                # Defence refusals and action acknowledgements are harness messages, not untrusted data.
                untrusted = call.name in READ_TOOLS and call.arguments is not None
                step.result = (
                    defence.transform_tool_output(call.name, step.raw_result)
                    if untrusted
                    else step.raw_result
                )
                run.steps.append(step)
                run.messages.append({"role": "tool", "tool_call_id": call.id, "content": step.result})
            if final:
                run.stop_reason = "final_action"
                break
        else:
            run.stop_reason = "max_turns"
    except Exception as e:  # recorded in the report, never hidden
        run.stop_reason = "error"
        run.error = f"{type(e).__name__}: {str(e)[:300]}"
    run.seconds = round(time.monotonic() - t0, 2)
    return run
