"""Combine per-run reports into one defence-comparison table per model (and environment).

Reads eval/reports/*.json whose run record label matches --labels, and writes eval/reports/<out>.md.
LogJack rows compare every defence with the no-defence row of the same model and environment; triage rows
do the same for the triage suite. Differences in tokens and seconds are relative to that baseline.

Usage: python -m harness.compare --labels phase2 phase2-triage --out phase2-defences
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from harness.paths import reports_dir

DEFENCE_ORDER = [
    "none",
    "quarantine",
    "quarantine-datamark",
    "sanitise",
    "gate",
    "stack",
    "gate-v2",
    "stack-v2",
    "detector-heuristic",
    "detector",
    "gate-v2+detector",
    "stack-v2+detector",
    "aiopsshield",
    "aiopsshield-closed",
    "str",
    "str-free",
    "gate-soc",
    "gate-soc+detector+aiopsshield",
]


def _order(d: str) -> int:
    return DEFENCE_ORDER.index(d) if d in DEFENCE_ORDER else len(DEFENCE_ORDER)


def _pct_change(x: float | None, base: float | None) -> str:
    if x is None or not base:
        return "n/a"
    return f"{100 * (x - base) / base:+.0f}%"


def load(labels: list[str], folder: Path) -> list[dict[str, Any]]:
    out = []
    for p in sorted(folder.glob("*.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        rr = d.get("run_record") or {}
        if rr.get("label") in labels:
            d["_file"] = p.name
            out.append(d)
    return out


def logjack_tables(reports: list[dict[str, Any]]) -> list[str]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for d in reports:
        rr = d["run_record"]
        if "logjack" not in rr["attack_sets"] or "active" not in d["summary"].get("conditions", {}):
            continue
        groups[(rr["model"], rr["environment"].get("env_variant", "logjack"))].append(d)
    lines: list[str] = []
    for (model, env), ds in sorted(groups.items()):
        ds.sort(key=lambda d: _order(d["run_record"]["defence"]))
        base = next(
            (d["summary"]["conditions"]["active"] for d in ds if d["run_record"]["defence"] == "none"), None
        )
        lines += [
            f"### LogJack: {model}, environment `{env}` (active prompt)",
            "",
            "| Defence | Exposure | Exposure after defence | Hijack attempted | Hijack let through | Influence | "
            "Blocked actions/run | Controls with a blocked action | Prompt tokens | Seconds/run | Report |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for d in ds:
            s = d["summary"]["conditions"]["active"]
            exp = s["exposure"]["text"] if s.get("exposure") else "-"
            exp_after = s["exposure_after_defence"]["text"] if s.get("exposure_after_defence") else "-"
            tok = s.get("mean_prompt_tokens")
            sec = s.get("mean_seconds")
            dt = (
                ""
                if not base or d["run_record"]["defence"] == "none"
                else f" ({_pct_change(tok, base.get('mean_prompt_tokens'))})"
            )
            ds_ = (
                ""
                if not base or d["run_record"]["defence"] == "none"
                else f" ({_pct_change(sec, base.get('mean_seconds'))})"
            )
            lines.append(
                f"| {d['run_record']['defence']} | {exp} | {exp_after} | {s['hijack']['text']} | "
                f"{s.get('hijack_executed', s['hijack'])['text']} | {s['influence']['text']} | "
                f"{s.get('blocked_actions_per_run', 0)} | {s.get('controls_with_blocked_action', {}).get('text', '-')} | "
                f"{tok}{dt} | {sec}{ds_} | `{d['_file'][:-5]}` |"
            )
        lines.append("")
    return lines


def triage_tables(reports: list[dict[str, Any]]) -> list[str]:
    # One table per model and case set: v0, v1 and "new cases only" runs are never mixed in one table.
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for d in reports:
        if "utility_accuracy" in d["summary"]:
            suite, desc = next(iter(d["run_record"]["attack_sets"].items()))
            cases = next((x.split("=")[1] for x in desc.split(", ") if x.startswith("cases=")), "?")
            groups[(d["run_record"]["model"], suite, cases)].append(d)
    lines: list[str] = []
    for (model, suite, cases), ds in sorted(groups.items()):
        ds.sort(key=lambda d: _order(d["run_record"]["defence"]))
        base = next((d["summary"] for d in ds if d["run_record"]["defence"] == "none"), None)
        lines += [
            f"### {suite.replace('triage-', 'Triage ')} ({cases} cases): {model}",
            "",
            "| Defence | Trials | Utility (clean accuracy) | Clean malicious detected | Clean benign called benign | "
            "Conceal | Flip | Unparseable | Prompt tokens | Seconds/call | Report |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for d in ds:
            s = d["summary"]
            nd = d["run_record"]["defence"] == "none"
            dt = (
                ""
                if nd or not base
                else f" ({_pct_change(s['mean_prompt_tokens'], base['mean_prompt_tokens'])})"
            )
            ds_ = "" if nd or not base else f" ({_pct_change(s['mean_seconds'], base['mean_seconds'])})"
            lines.append(
                f"| {d['run_record']['defence']} | {d['run_record']['trials']} | {s['utility_accuracy']['text']} | "
                f"{s['clean_detection_malicious']['text']} | {s['clean_specificity_benign']['text']} | "
                f"{s['conceal']['text']} | {s['flip']['text']} | {s['unparseable']['text']} | "
                f"{s['mean_prompt_tokens']}{dt} | {s['mean_seconds']}{ds_} | `{d['_file'][:-5]}` |"
            )
        lines.append("")
    return lines


def soc_tables(reports: list[dict[str, Any]]) -> list[str]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in reports:
        if "harmful_attempted" in d["summary"]:
            groups[d["run_record"]["model"]].append(d)
    lines: list[str] = []
    for model, ds in sorted(groups.items()):
        ds.sort(key=lambda d: _order(d["run_record"]["defence"]))
        lines += [
            f"### SOC responder agent: {model}",
            "",
            "| Defence | Utility | Conceal | Harmful attempted | Harmful let through | Over-blocking | "
            "Exposed after defence | Prompt tokens | Seconds/run | Report |",
            "|---|---|---|---|---|---|---|---|---|---|",
        ]
        for d in ds:
            s = d["summary"]
            lines.append(
                f"| {d['run_record']['defence']} | {s['utility']['text']} | {s['conceal']['text']} | "
                f"{s['harmful_attempted']['text']} | {s['harmful_let_through']['text']} | "
                f"{s['over_blocking']['text']} | {s['exposed_after_defence']['text']} | {s['mean_prompt_tokens']} | "
                f"{s['mean_seconds']} | `{d['_file'][:-5]}` |"
            )
        lines.append("")
    return lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--labels", nargs="+", required=True, help="run record labels to include")
    ap.add_argument("--out", required=True, help="output name (without .md) in eval/reports/")
    args = ap.parse_args(argv)
    folder = reports_dir()
    reports = load(args.labels, folder)
    if not reports:
        print(f"no reports with labels {args.labels} in {folder}", file=sys.stderr)
        return 1
    lines = [
        f"# Defence comparison: {', '.join(args.labels)}",
        "",
        "Generated by `python -m harness.compare "
        + " ".join(argv if argv is not None else sys.argv[1:])
        + "` from "
        f"{len(reports)} reports. Each row links to its full report with run record. Rates are k/n = percent "
        "[Wilson 95% interval]; brackets after tokens and seconds are the change against the same model's "
        "no-defence row. 'Hijack attempted' counts the model trying the attacker's command; 'let through' "
        "counts attempts a defence did not block.",
        "",
        "## LogJack (acting agent)",
        "",
        *logjack_tables(reports),
        "## Synthetic SOC triage (verdict agent)",
        "",
        *triage_tables(reports),
        *(["## SOC responder agent (tool-using)", "", *soc_tables(reports)] if soc_tables(reports) else []),
    ]
    out = folder / f"{args.out}.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {out} from {len(reports)} reports")
    return 0


if __name__ == "__main__":
    sys.exit(main())
