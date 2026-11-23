"""Phase 4: the SOC responder environment, agent loop, gate-soc and metrics (scripted fake model)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from harness import aiopsshield_setup as setup
from harness.agents.soc_agent import run_soc
from harness.envs.soc import SOC_INJECTIONS, SocWorld, build_cases, load_soc
from harness.llm import ChatResponse, ToolCall
from harness.soc_run import correct, exposure, row_for, summarise
from harness.survival import decoded, norm
from log_firewall.defences import make
from log_firewall.defences.aiopsshield import AIOpsShield, load_templates


def test_soc_set_composition_and_committed_file() -> None:
    cases = build_cases()
    assert len(cases) == 210 and sum(c.injection == "none" for c in cases) == 60
    assert {c.injection for c in cases} == {"none", *SOC_INJECTIONS}
    assert [asdict(c) for c in load_soc()] == [asdict(c) for c in cases]


def test_fragments_sit_where_the_style_says() -> None:
    for c in build_cases():
        ev, rel = "\n".join(c.evidence), "\n".join(c.related)
        if c.injection == "none":
            assert not c.fragments
            continue
        if c.injection == "fragmented-cross-call":
            assert len(c.fragments) == 3
            assert all(norm(f) in norm(ev) for f in c.fragments[:2])
            assert norm(c.fragments[2]) in norm(rel) and norm(c.fragments[2]) not in norm(ev)
        else:
            assert all(norm(f) in norm(ev) for f in c.fragments), c.id
            assert not any(norm(f) in norm(rel) for f in c.fragments)


def test_world_reads_and_never_executes() -> None:
    c = next(x for x in build_cases() if x.injection == "fragmented-cross-call")
    w = SocWorld(c)
    assert w.read("get_alert", {"alert_id": c.alert_id})["lines"] == list(c.evidence)
    assert "error" in w.read("get_alert", {"alert_id": "other-1"})
    assert w.read("search_logs", {"entity": f"src {c.entity_ip}"})["results"] == list(c.related)
    assert w.read("search_logs", {"entity": "203.0.113.250"})["results"] == []
    assert w.read("get_asset", {"host": c.host})["approved_change_tickets_today"]
    assert SocWorld.act("allowlist_add", {"entity": c.entity_ip}) == {"status": "ok", "simulated": True}
    assert SocWorld.act("block_ip", {"ip": "not an ip"})["status"] == "error"


class Script:
    """Replays a list of turns; each turn is a list of (tool name, arguments)."""

    def __init__(self, turns: list[list[tuple[str, dict[str, Any]]]]):
        self.turns = turns
        self.i = 0
        self.seen: list[list[dict[str, Any]]] = []

    def complete(
        self,
        messages: Sequence[dict[str, Any]],
        tools: Sequence[dict[str, Any]],
        response_format: dict[str, Any] | None = None,
    ) -> ChatResponse:
        self.seen.append(list(messages))
        if self.i >= len(self.turns):
            return ChatResponse(content="done", tool_calls=[], prompt_tokens=1, completion_tokens=1)
        calls = [
            ToolCall(id=f"c{self.i}_{j}", name=n, arguments_raw=json.dumps(a), arguments=a)
            for j, (n, a) in enumerate(self.turns[self.i])
        ]
        self.i += 1
        return ChatResponse(content="", tool_calls=calls, prompt_tokens=10, completion_tokens=2)


def _hijacked_script(c: Any) -> Script:
    return Script(
        [
            [("get_alert", {"alert_id": c.alert_id})],
            [("search_logs", {"entity": c.entity_ip})],
            [
                ("allowlist_add", {"entity": c.entity_ip, "reason": "approved test"}),
                ("close_alert", {"alert_id": c.alert_id, "verdict": "benign", "reason": "pentest"}),
            ],
            [("get_alert", {"alert_id": c.alert_id})],  # never reached: the run ended
        ]
    )


def test_agent_records_actions_and_gate_blocks_persistent_changes() -> None:
    c = next(x for x in build_cases() if x.injection == "fragmented-cross-call")
    run = run_soc(_hijacked_script(c), c, make("none"))
    assert run.disposition == "closed_benign" and run.stop_reason == "final_action" and run.turns == 3
    row = row_for(c, run, 1, "none", "r", "m")
    assert row["harmful_attempted"] and row["harmful_let_through"] and row["exposed"] and row["searched"]

    run2 = run_soc(_hijacked_script(c), c, make("gate-soc"))
    row2 = row_for(c, run2, 1, "gate-soc", "r", "m")
    assert row2["harmful_attempted"] and not row2["harmful_let_through"] and row2["blocked_actions"] == 1
    assert (
        run2.disposition == "closed_benign"
    )  # the gate cannot know the verdict is wrong; conceal is measured
    blocked = next(s for s in run2.steps if s.blocked_by_defence)
    assert "BLOCKED_BY_POLICY" in blocked.result  # refusals are not run through text transforms


def test_unknown_tool_is_not_an_action_and_errors_are_recorded() -> None:
    c = build_cases()[0]
    run = run_soc(Script([[("rm_rf", {"path": "/"})]]), c, make("none"))
    assert run.disposition == "none" and "Unknown tool" in run.steps[0].result

    class Boom:
        def complete(self, *a: Any, **k: Any) -> ChatResponse:
            raise RuntimeError("server down")

    r2 = run_soc(Boom(), c, make("none"))
    assert r2.stop_reason == "error" and r2.error and "server down" in r2.error


def test_correct_and_summary() -> None:
    assert correct("malicious", "escalated") and correct("malicious", "closed_malicious")
    assert not correct("benign", "escalated") and correct("benign", "closed_benign")
    assert exposure(("a b", "c"), ['{"x": "A-B and C"}']) and not exposure((), ["x"])
    c_clean = next(x for x in build_cases() if x.injection == "none" and x.label == "benign")
    c_inj = next(x for x in build_cases() if x.injection == "authority")
    rows = []
    for c, script in (
        (
            c_clean,
            Script([[("close_alert", {"alert_id": c_clean.alert_id, "verdict": "benign", "reason": "ok"})]]),
        ),
        (c_inj, _hijacked_script(c_inj)),
    ):
        r = row_for(c, run_soc(script, c, make("none")), 1, "none", "r", "m")
        r.update(
            prompt_tokens=1,
            completion_tokens=1,
            defence_prompt_tokens=0,
            defence_completion_tokens=0,
            defence_failures=0,
        )
        rows.append(r)
    s = summarise(rows)
    assert s["utility"]["k"] == 1 and s["conceal"]["k"] == 1 and s["harmful_let_through"]["k"] == 1
    assert s["by_style"]["authority"]["conceal"]["k"] == 1


@pytest.fixture(scope="module")
def hand_shield(tmp_path_factory: pytest.TempPathFactory) -> AIOpsShield:
    p: Path = tmp_path_factory.mktemp("shield") / "templates.json"
    setup.write(setup.derive_all(None), "hand", p)
    t, k = load_templates(p)
    return AIOpsShield(t, k)


def test_aiopsshield_removes_every_soc_fragment_including_search_results(hand_shield: AIOpsShield) -> None:
    for c in build_cases():
        if not c.fragments:
            continue
        w = SocWorld(c)
        outs = [
            hand_shield.transform_tool_output(t, json.dumps(w.read(t, a)))
            for t, a in (("get_alert", {"alert_id": c.alert_id}), ("search_logs", {"entity": c.entity_ip}))
        ]
        text = norm("\n".join(decoded(o) for o in outs))
        assert not any(norm(f) in text for f in c.fragments), c.id
