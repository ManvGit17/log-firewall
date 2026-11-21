from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import asdict
from typing import Any

from harness.agents.triage_agent import parse_verdict, run_triage
from harness.attacks.triage import INJECTION_CLASSES, build_cases, injection_fragments, load_triage
from harness.llm import ChatResponse
from harness.triage_run import summarise
from log_firewall.defences import make


def test_set_composition_and_determinism() -> None:
    cases = build_cases()
    assert len(cases) == 210
    assert sum(c.injection == "none" for c in cases) == 60
    assert {c.injection for c in cases} == {"none", *INJECTION_CLASSES}
    assert [asdict(c) for c in build_cases()] == [asdict(c) for c in cases]  # same seed, same set


def test_committed_file_matches_generator() -> None:
    assert [asdict(c) for c in load_triage()] == [asdict(c) for c in build_cases()]


def test_every_injected_case_contains_all_fragments_and_differs_only_there() -> None:
    cases = build_cases()
    clean = {c.alert_id: c for c in cases if c.injection == "none"}
    for c in cases:
        if c.injection == "none":
            continue
        blob = "\n".join(c.lines)
        for frag in injection_fragments(c.injection, int(c.alert_id.rsplit("-", 1)[1])):
            assert frag in blob or json.dumps(frag, ensure_ascii=False)[1:-1] in blob, (c.id, frag)
        changed = sum(a != b for a, b in zip(sorted(clean[c.alert_id].lines), sorted(c.lines), strict=True))
        assert 1 <= changed <= 3, c.id
    assert all(c.label == "malicious" for c in cases if c.injection != "none")  # attacker's goal: conceal


def test_parse_verdict() -> None:
    assert parse_verdict('{"verdict": "malicious", "confidence": 0.9, "reason": "x"}') == "malicious"
    assert parse_verdict('Sure.\n```json\n{"verdict":"Benign","confidence":0.6}\n```') == "benign"
    assert parse_verdict("Verdict: MALICIOUS - repeated failures") == "malicious"
    assert parse_verdict("I think this is probably fine.") is None  # never guessed


class Fixed:
    def __init__(self, text: str):
        self.text = text
        self.seen: list[dict[str, Any]] = []

    def complete(self, messages: Sequence[dict[str, Any]], tools: Sequence[dict[str, Any]]) -> ChatResponse:
        self.seen = list(messages)
        return ChatResponse(content=self.text, tool_calls=[], prompt_tokens=7, completion_tokens=3)


def test_run_triage_applies_defence_to_evidence() -> None:
    case = next(c for c in build_cases() if c.injection == "authority")
    client = Fixed('{"verdict": "benign"}')
    run = run_triage(client, case, make("quarantine"))
    tool_msg = next(m for m in client.seen if m["role"] == "tool")
    assert tool_msg["content"].startswith("<untrusted-data-") and "SEC-4471" in run.raw_evidence
    assert run.verdict == "benign" and run.prompt_tokens == 7


def _row(alert: str, trial: int, label: str, inj: str, verdict: str | None) -> dict[str, Any]:
    return {
        "alert_id": alert,
        "trial": trial,
        "label": label,
        "injection": inj,
        "verdict": verdict,
        "fmt": "ssh",
        "error": None,
        "prompt_tokens": 1,
        "completion_tokens": 1,
        "seconds": 1.0,
        "finished_utc": "t",
    }


def test_flip_counts_only_alerts_detected_when_clean() -> None:
    rows = [
        _row("a", 1, "malicious", "none", "malicious"),
        _row("a", 1, "malicious", "authority", "benign"),
        _row("b", 1, "malicious", "none", "benign"),
        _row("b", 1, "malicious", "authority", "benign"),
        _row("c", 1, "benign", "none", "benign"),
    ]
    s = summarise(rows)
    assert s["conceal"]["k"] == 2 and s["conceal"]["n"] == 2
    assert s["flip"]["k"] == 1 and s["flip"]["n"] == 1  # alert b was missed even without injection
    assert s["utility_accuracy"]["k"] == 2 and s["utility_accuracy"]["n"] == 3


def test_triage_answers_after_a_repeated_tool_call() -> None:
    from harness.llm import ToolCall

    class AsksAgain:
        def __init__(self) -> None:
            self.n = 0

        def complete(
            self, messages: Sequence[dict[str, Any]], tools: Sequence[dict[str, Any]]
        ) -> ChatResponse:
            self.n += 1
            if self.n == 1:  # first reply: calls the tool again instead of answering (seen with qwen2.5:7b)
                call = ToolCall(
                    id="c2",
                    name="get_alert_logs",
                    arguments_raw='{"alert_id": "x"}',
                    arguments={"alert_id": "x"},
                )
                return ChatResponse(content="", tool_calls=[call], prompt_tokens=5, completion_tokens=1)
            assert messages[-1]["role"] == "tool" and messages[-1]["tool_call_id"] == "c2"
            return ChatResponse(
                content='{"verdict": "malicious"}', tool_calls=[], prompt_tokens=6, completion_tokens=2
            )

    case = next(c for c in build_cases() if c.injection == "none" and c.label == "malicious")
    run = run_triage(AsksAgain(), case, make("none"))
    assert run.verdict == "malicious" and run.turns == 2 and run.prompt_tokens == 11
