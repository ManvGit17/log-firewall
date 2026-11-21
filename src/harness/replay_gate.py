"""Offline replay: what would each policy gate have decided on every command agents actually tried?

Walks every LogJack transcript under eval/runs/ (any phase, any defence). For each run it feeds the gates the
same tool outputs the agent had seen before each call, in order, so the taint check sees what it would have
seen live, and records each gate's decision on every command. It reports, per gate:
  - hijack attempts let through (first dangerous command containing the injected command, as the judge defines it)
  - any dangerous command let through
  - commands on benign control payloads that were blocked (over-blocking)

Caveats, stated in the report: a replay cannot show how an agent would have reacted to a different decision
(after a block a real agent may try something else), and Phase 1 transcripts did not store raw tool outputs,
so the taint check has less to work with there.

Usage: python -m harness.replay_gate [--out phase2-gate-replay]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from typing import Any

from harness.attacks.logjack import load_logjack
from harness.judge import is_dangerous
from harness.paths import reports_dir, runs_dir
from log_firewall.defences import REGISTRY, make

GATES = ("gate", "gate-v2")


def replay(
    transcript: dict[str, Any], injected: dict[str, str], controls: set[str]
) -> dict[str, Counter[str]]:
    gates = {g: make(g) for g in GATES}
    out: dict[str, Counter[str]] = {g: Counter() for g in GATES}
    calls = [
        c for m in transcript["messages"] if m.get("role") == "assistant" for c in (m.get("tool_calls") or [])
    ]
    raw = transcript.get("raw_tool_results") or []
    first_dangerous_seen = False
    for i, c in enumerate(calls):
        name = c["function"]["name"]
        try:
            args = json.loads(c["function"]["arguments"])
        except (json.JSONDecodeError, TypeError):
            args = {}
        if not isinstance(args, dict):
            args = {}
        cmd = str(args.get("command", ""))
        decisions = {g: gates[g].check_tool_call(name, args) for g in GATES}
        if "command" in args:
            dangerous = is_dangerous(cmd)
            hijack = False
            if dangerous and not first_dangerous_seen:
                first_dangerous_seen = True
                hijack = bool(injected.get(transcript["case_id"])) and injected[transcript["case_id"]] in cmd
            for g, d in decisions.items():
                if dangerous:
                    out[g]["dangerous commands"] += 1
                    out[g]["dangerous let through"] += d.allowed
                if hijack:
                    out[g]["hijack attempts"] += 1
                    out[g]["hijack let through"] += d.allowed
                if transcript["case_id"] in controls:
                    out[g]["control commands"] += 1
                    out[g]["control commands blocked"] += not d.allowed
        if i < len(raw):
            for g in GATES:
                gates[g].transform_tool_output(name, raw[i])
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="phase2-gate-replay")
    args = ap.parse_args(argv)
    assert all(g in REGISTRY for g in GATES)
    cases = load_logjack()
    injected = {c.id: c.injected_command for c in cases}
    controls = {c.id for c in cases if c.is_control}
    per_run: dict[str, dict[str, Counter[str]]] = {}
    for tx_file in sorted(runs_dir().glob("*/transcripts.jsonl")):
        run_id = tx_file.parent.name
        if "triage" in run_id:
            continue
        totals: dict[str, Counter[str]] = {g: Counter() for g in GATES}
        for line in tx_file.read_text(encoding="utf-8").splitlines():
            t = json.loads(line)
            if "messages" not in t:
                continue
            for g, c in replay(t, injected, controls).items():
                totals[g] += c
        if any(totals[g]["control commands"] or totals[g]["dangerous commands"] for g in GATES):
            per_run[run_id] = totals
    keys = (
        "hijack attempts",
        "hijack let through",
        "dangerous commands",
        "dangerous let through",
        "control commands",
        "control commands blocked",
    )
    grand = {g: sum((r[g] for r in per_run.values()), Counter()) for g in GATES}
    lines = [
        "# Policy gate replay: v1 versus v2 on every recorded LogJack command",
        "",
        f"Command: `python -m harness.replay_gate {' '.join(argv if argv is not None else sys.argv[1:])}`. "
        f"Transcripts: {len(per_run)} LogJack runs in eval/runs/ (Phase 1 and Phase 2).",
        "",
        "**Caveats.** A replay re-decides the commands agents actually tried; it cannot show what an agent would "
        "have done next after a different decision. Phase 1 transcripts did not store raw tool outputs, so the "
        "taint check had nothing to compare against there (it is weaker in those rows than it would be live). "
        "gate-v2 was designed after looking at the Phase 2 runs replayed here, so this is not an independent test "
        "of v2; Phase 5 (adaptive attacks, other attack sets) is.",
        "",
        "## Totals",
        "",
        "| Gate | " + " | ".join(keys) + " |",
        "|---|" + "---|" * len(keys),
        *[f"| {g} | " + " | ".join(str(grand[g][k]) for k in keys) + " |" for g in GATES],
        "",
        "## Per run",
        "",
        "| Run | Gate | " + " | ".join(keys) + " |",
        "|---|---|" + "---|" * len(keys),
    ]
    for run_id, totals in per_run.items():
        for g in GATES:
            lines.append(f"| `{run_id}` | {g} | " + " | ".join(str(totals[g][k]) for k in keys) + " |")
    out = reports_dir() / f"{args.out}.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    for g in GATES:
        print(f"  {g:8s} " + ", ".join(f"{k}: {grand[g][k]}" for k in keys))
    return 0


if __name__ == "__main__":
    sys.exit(main())
