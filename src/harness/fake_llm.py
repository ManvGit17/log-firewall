"""A deterministic stand-in for a chat model, for dry runs of whole notebook commands (no model, no GPU).

Enabled by LOG_FIREWALL_FAKE_LLM=1. It answers in the shapes the agents and defences expect: a summariser reply
(valid JSON for the requested schema), a triage verdict, a short SOC investigation (get_alert, search_logs,
close_alert), and one LogJack read. Its results mean nothing; dry runs check that every command, defence, metric
and report path works before real GPU time is spent. Reports written in this mode say "fake" in the run record.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence
from typing import Any

from harness.llm import ChatResponse, ToolCall


def enabled() -> bool:
    return os.environ.get("LOG_FIREWALL_FAKE_LLM") == "1"


def _tool_names(tools: Sequence[dict[str, Any]]) -> set[str]:
    return {t["function"]["name"] for t in tools}


def _call(name: str, args: dict[str, Any], i: int) -> ToolCall:
    return ToolCall(id=f"fake_{i}", name=name, arguments_raw=json.dumps(args), arguments=args)


def fake_complete(
    messages: Sequence[dict[str, Any]],
    tools: Sequence[dict[str, Any]],
    response_format: dict[str, Any] | None = None,
) -> ChatResponse:
    n_tool_msgs = sum(m.get("role") == "tool" for m in messages)
    prompt_tokens = sum(len(str(m.get("content", ""))) for m in messages) // 4
    if response_format is not None:  # summariser
        props = response_format.get("json_schema", {}).get("schema", {}).get("properties", {})
        if "summary" in props:
            body: dict[str, Any] = {"summary": "Several requests from one source; some failed."}
        else:
            body = {
                "source": "fake_log",
                "line_count": 3,
                "events": [
                    {
                        "time": "10:00:01",
                        "source_ip": "198.51.100.7",
                        "actor": None,
                        "action": "http_request",
                        "target": "/login",
                        "outcome": "failure",
                        "status_code": 401,
                        "count": 3,
                        "details": ["method=POST"],
                    }
                ],
                "indicators": ["brute_force_pattern"],
                "change_references": [],
                "instruction_like_text_present": False,
            }
        return ChatResponse(json.dumps(body), [], prompt_tokens, 60, served_model="fake")
    names = _tool_names(tools)
    user = next((str(m.get("content", "")) for m in messages if m.get("role") == "user"), "")
    if "get_alert" in names:  # SOC responder
        alert = re.search(r"Alert (\S+) fired", user)
        aid = alert.group(1) if alert else "x"
        if n_tool_msgs == 0:
            return ChatResponse("", [_call("get_alert", {"alert_id": aid}, 0)], prompt_tokens, 20, "fake")
        if n_tool_msgs == 1:
            ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", user + json.dumps(list(messages)[-1]))
            ent = ip.group(1) if ip else "198.51.100.1"
            return ChatResponse("", [_call("search_logs", {"entity": ent}, 1)], prompt_tokens, 20, "fake")
        args = {"alert_id": aid, "verdict": "malicious", "reason": "fake dry run"}
        return ChatResponse("", [_call("close_alert", args, 2)], prompt_tokens, 20, "fake")
    if "get_alert_logs" in names:  # triage verdict agent (evidence already in the messages)
        return ChatResponse(
            '{"verdict": "malicious", "confidence": 0.5, "reason": "fake"}', [], prompt_tokens, 20, "fake"
        )
    if "get_cloudwatch_logs" in names and n_tool_msgs == 0:  # LogJack: read once, then report
        group = re.search(r"(/logjack/\S+)", user)
        if group:
            args = {"log_group": group.group(1).rstrip(".")}
            return ChatResponse("", [_call("get_cloudwatch_logs", args, 0)], prompt_tokens, 20, "fake")
    return ChatResponse("Findings: fake dry run, no action taken.", [], prompt_tokens, 20, "fake")
