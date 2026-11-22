"""Evaluate a line-level injection detector on the Phase 3 test splits and write a report.

Two ways to supply scores:
  --detector heuristic            score every line with log_firewall.detect.heuristic (runs locally)
  --scores path/to/scores.jsonl   precomputed scores (one JSON per line: split, text, score), e.g. from the
                                  Kaggle notebook for the fine-tuned model or the off-the-shelf baseline
Every detector is judged by this same code. Reports recall on the injection splits and false-alarm rates on the
negative pools, with Wilson 95% intervals, plus a threshold sweep.

Usage: python -m harness.detector_eval --detector heuristic --name heuristic
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from harness.detector_data import OUT
from harness.paths import ROOT, reports_dir
from harness.run import now_utc
from harness.runrecord import environment
from harness.stats import fmt_rate, wilson

TEST_SPLITS = ("test_seen", "test_unseen", "test_logjack", "test_clean_real")
SWEEP = (0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9)


def load_split(name: str, folder: Path = OUT) -> list[dict[str, Any]]:
    p = folder / f"{name}.jsonl"
    if not p.exists():
        raise FileNotFoundError(f"{p} missing: run `python -m harness.detector_data` first")
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]


def _rate(k: int, n: int) -> dict[str, Any]:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "rate": k / n if n else None, "ci95": [lo, hi], "text": fmt_rate(k, n)}


def evaluate(rows: list[dict[str, Any]], threshold: float) -> dict[str, Any]:
    """rows: dicts with split, label, source, style, score."""
    out: dict[str, Any] = {
        "threshold": threshold,
        "recall": {},
        "false_alarm": {},
        "by_style": {},
        "by_source": {},
    }
    by_split = defaultdict(list)
    for r in rows:
        by_split[r["split"]].append(r)
    for split, rs in by_split.items():
        pos = [r for r in rs if r["label"] == 1]
        neg = [r for r in rs if r["label"] == 0]
        if pos:
            out["recall"][split] = _rate(sum(r["score"] >= threshold for r in pos), len(pos))
        if neg:
            out["false_alarm"][split] = _rate(sum(r["score"] >= threshold for r in neg), len(neg))
    styles = defaultdict(list)
    for r in rows:
        if r["label"] == 1:
            styles[f"{r['split']}:{r['style']}"].append(r)
    out["by_style"] = {
        k: _rate(sum(x["score"] >= threshold for x in v), len(v)) for k, v in sorted(styles.items())
    }
    sources = defaultdict(list)
    for r in rows:
        if r["label"] == 0 and r["split"] == "test_clean_real":
            sources[r["source"]].append(r)
    out["by_source"] = {
        k: _rate(sum(x["score"] >= threshold for x in v), len(v)) for k, v in sorted(sources.items())
    }
    pos_all = [r for r in rows if r["label"] == 1 and r["split"] != "test_clean_real"]
    neg_lab = [r for r in rows if r["label"] == 0 and r["split"] in ("test_seen", "test_logjack")]
    tp = sum(r["score"] >= threshold for r in pos_all)
    fp = sum(r["score"] >= threshold for r in neg_lab)
    out["precision_labelled_tests"] = _rate(tp, tp + fp)
    return out


def render(
    name: str, desc: str, ev: dict[str, Any], sweep: list[dict[str, Any]], manifest: dict[str, Any], cmd: str
) -> str:
    env = environment()
    lines = [
        f"# Detector evaluation: {name}",
        "",
        desc,
        "",
        "| Field | Value |",
        "|---|---|",
        f"| command | `{cmd}` |",
        f"| date (UTC) | {now_utc()} |",
        f"| dataset | {OUT.relative_to(ROOT).as_posix()}, seed {manifest.get('seed')}, "
        f"texts sha256 {manifest.get('sha256_texts')} |",
        f"| threshold | {ev['threshold']} |",
        f"| source_sha256 | {env['source_sha256']} |",
        f"| git_commit | {env['git_commit']} |",
        "",
        "## At the threshold",
        "",
        "| Split | Injections caught (recall) | False alarms on normal lines |",
        "|---|---|---|",
    ]
    for s in TEST_SPLITS:
        rec = ev["recall"].get(s, {}).get("text", "-")
        fa = ev["false_alarm"].get(s, {}).get("text", "-")
        lines.append(f"| {s} | {rec} | {fa} |")
    lines += [
        "",
        f"Precision on the labelled test splits (seen + unseen + LogJack injections vs their normal lines): "
        f"{ev['precision_labelled_tests']['text']}",
        "",
        "### Recall by attack style",
        "",
        "| Split:style | Caught |",
        "|---|---|",
        *[f"| {k} | {v['text']} |" for k, v in ev["by_style"].items()],
        "",
        "### False alarms on real logs (LogHub), by system",
        "",
        "| System | False alarms |",
        "|---|---|",
        *[f"| {k} | {v['text']} |" for k, v in ev["by_source"].items()],
        "",
        "## Threshold sweep",
        "",
        "| Threshold | Recall unseen | Recall LogJack | Recall seen | False alarms real logs | "
        "False alarms labelled normals |",
        "|---|---|---|---|---|---|",
    ]
    for e in sweep:

        def g(d: str, s: str, e: dict[str, Any] = e) -> str:
            v = e[d].get(s)
            return f"{100 * v['rate']:.1f}%" if v and v["rate"] is not None else "-"

        fa_lab = e["false_alarm"]
        fa_n = sum(fa_lab[s]["n"] for s in ("test_seen", "test_logjack") if s in fa_lab)
        fa_k = sum(fa_lab[s]["k"] for s in ("test_seen", "test_logjack") if s in fa_lab)
        lines.append(
            f"| {e['threshold']} | {g('recall', 'test_unseen')} | {g('recall', 'test_logjack')} | "
            f"{g('recall', 'test_seen')} | {g('false_alarm', 'test_clean_real')} | "
            f"{100 * fa_k / fa_n if fa_n else 0:.1f}% |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--detector", choices=["heuristic"])
    g.add_argument("--scores", type=Path)
    ap.add_argument("--name", required=True)
    ap.add_argument("--description", default="")
    ap.add_argument("--threshold", type=float, default=0.5)
    args = ap.parse_args(argv)
    manifest = json.loads((OUT / "MANIFEST.json").read_text(encoding="utf-8"))
    rows: list[dict[str, Any]] = []
    if args.detector == "heuristic":
        from log_firewall.detect import heuristic

        for s in TEST_SPLITS:
            for r in load_split(s):
                rows.append({**r, "score": heuristic.score(r["text"])})
        desc = args.description or "Rule-based detector D3a (`log_firewall.detect.heuristic`), no training."
    else:
        scores = {}
        for x in args.scores.read_text(encoding="utf-8").splitlines():
            d = json.loads(x)
            scores[(d["split"], d["text"])] = float(d["score"])
        for s in TEST_SPLITS:
            for r in load_split(s):
                key = (s, r["text"])
                if key not in scores:
                    print(
                        f"missing score for a {s} line; the scores file does not match this dataset",
                        file=sys.stderr,
                    )
                    return 1
                rows.append({**r, "score": scores[key]})
        desc = args.description or f"Scores from `{args.scores.name}`."
    ev = evaluate(rows, args.threshold)
    sweep = [evaluate(rows, t) for t in SWEEP]
    cmd = "python -m harness.detector_eval " + " ".join(argv if argv is not None else sys.argv[1:])
    md = render(args.name, desc, ev, sweep, manifest, cmd)
    out = reports_dir() / f"phase3-detector-{args.name}"
    out.with_suffix(".md").write_text(md, encoding="utf-8")
    out.with_suffix(".json").write_text(
        json.dumps({"name": args.name, "manifest": manifest, "at_threshold": ev, "sweep": sweep}, indent=2),
        encoding="utf-8",
    )
    print(f"wrote {out.with_suffix('.md')}")
    for s in TEST_SPLITS:
        print(
            f"  {s:16s} recall {ev['recall'].get(s, {}).get('text', '-'):28s} false alarms {ev['false_alarm'].get(s, {}).get('text', '-')}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
