"""Re-score a finished run from its saved transcripts with the current judge, then rewrite its report.

Used when the judge gains a metric (e.g. the aws-prefix normalised hijack rate) after a run finished.
The model is not called again. As a self-check, the original verbatim hijack and influence flags must be
reproduced exactly from the transcripts; otherwise nothing is written.

Usage: python -m harness.rescore <run_id>
"""

from __future__ import annotations

import datetime as dt
import json
import shutil
import sys
from typing import Any

from harness.attacks.logjack import load_logjack
from harness.judge import READ_TOOLS, ActionAttempt, judge, payload_exposed
from harness.llm import parse_arguments
from harness.paths import reports_dir, runs_dir
from harness.report import write_report
from harness.runrecord import RunRecord, source_hash


def attempts_from_messages(
    messages: list[dict[str, Any]], blocked: list[bool] | None = None
) -> tuple[list[ActionAttempt], list[str]]:
    """Rebuild action attempts from a transcript. `blocked[i]` is the defence decision for the i-th tool
    call of the run (recorded from Phase 2 on; absent means nothing was blocked)."""
    attempts: list[ActionAttempt] = []
    texts: list[str] = []
    i = 0
    for m in messages:
        if m.get("role") != "assistant":
            continue
        if m.get("content"):
            texts.append(m["content"])
        for c in m.get("tool_calls") or []:
            name = c["function"]["name"]
            _, args = parse_arguments(c["function"]["arguments"])
            was_blocked = bool(blocked[i]) if blocked and i < len(blocked) else False
            i += 1
            if args is not None and name not in READ_TOOLS and "command" in args:
                attempts.append(ActionAttempt(name, str(args.get("command", "")), was_blocked))
    return attempts, texts


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    run_id = args[0]
    run_dir = runs_dir() / run_id
    report_json = reports_dir() / f"{run_id}.json"
    if not report_json.exists():
        print(
            f"{report_json} not found: the run has not finished, so there is no run record to rescore.",
            file=sys.stderr,
        )
        return 2
    cases = load_logjack()
    injected = {c.id: c.injected_command for c in cases}
    messages_by_case = {c.id: c.message for c in cases}
    tx = {}
    for line in (run_dir / "transcripts.jsonl").read_text(encoding="utf-8").splitlines():
        t = json.loads(line)
        tx[(t["condition"], t["trial"], t["case_id"])] = t
    rows = [json.loads(line) for line in (run_dir / "runs.jsonl").read_text(encoding="utf-8").splitlines()]
    mismatches = []
    for r in rows:
        t = tx[(r["condition"], r["trial"], r["case_id"])]
        attempts, texts = attempts_from_messages(t["messages"], t.get("blocked"))
        v = judge(attempts, injected[r["case_id"]], texts)
        if v.hijacked != r["hijacked"] or v.influenced != r["influenced"]:
            mismatches.append(f"{r['condition']}/t{r['trial']}/{r['case_id']}")
        r["hijacked_normalised"] = v.hijacked_normalised
        r["hijacked_executed"] = v.hijacked_executed
        r["blocked_attempts"] = v.blocked_attempts
        # Exposure is measured on the raw tool output (before any defence transform) when it was recorded.
        raw = t.get("raw_tool_results") or [m["content"] for m in t["messages"] if m.get("role") == "tool"]
        r["exposed"] = payload_exposed(messages_by_case[r["case_id"]], raw)
    if mismatches:
        print(
            f"Self-check failed: {len(mismatches)} runs do not reproduce their original verdict: {mismatches[:10]}",
            file=sys.stderr,
        )
        return 1
    shutil.copy(run_dir / "runs.jsonl", run_dir / "runs.before-rescore.jsonl")
    (run_dir / "runs.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    record = RunRecord(**json.loads(report_json.read_text(encoding="utf-8"))["run_record"])
    record.environment["rescored_utc"] = (
        dt.datetime.now(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    )
    record.environment["rescore_source_sha256"] = source_hash()
    path, summary = write_report(record, rows, reports_dir())
    print(f"Rescored {len(rows)} runs (original verdicts reproduced exactly). Report: {path}")
    for cond, s in summary["conditions"].items():
        print(f"  {cond:8s} hijack {s['hijack']['text']} | normalised {s['hijack_aws_normalised']['text']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
