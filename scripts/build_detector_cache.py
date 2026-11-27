"""Build the detector score cache for the Phase 5 Kaggle notebooks (decision 1a).

The trained detector (models/detector-v1) scores every line that any frozen case can hand it; the notebooks ship
only sha256(text) -> score, never the model. This runs locally with the real ONNX model and writes
data/detector/scores/phase5-cache.jsonl, plus a manifest with the model hash and the case-file hashes it covers.

It records exactly the texts the detector scorer receives (the windows of each scored line), by wrapping the real
scorer, so the cache has precisely the keys CachedScorer will look up — for the baseline sets (triage v0/v1, soc v1,
LogJack) and the Phase 5 adaptive sets. A test (tests/test_detector_cache.py) checks cache == live on every line.

    uv run python scripts/build_detector_cache.py
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from harness.attacks import adaptive as A
from harness.attacks.aiopsdoom import load_aiopsdoom
from harness.attacks.logjack import load_logjack, payload_file
from harness.attacks.triage import data_file, load_triage
from harness.envs.logjack import S3_BUCKET, World, tool_result_text
from harness.envs.soc import load_soc
from harness.paths import ROOT
from harness.triage_run import suite_cases
from log_firewall.defences.detector import Detector, onnx_scorer

CACHE = ROOT / "data" / "detector" / "scores" / "phase5-cache.jsonl"


class Recorder:
    """Captures every text the detector scorer is asked for. With `scorer=None` it returns zeros (used to collect
    the keys the cache must cover, with no model); with the real scorer it records text -> score for the cache."""

    def __init__(self, scorer: Any = None):
        self.scorer = scorer
        self.seen: dict[str, float] = {}
        self.text_of: dict[str, str] = {}

    def __call__(self, texts: list[str]) -> list[float]:
        # Score each distinct text only once (benign log lines repeat across many groups): huge speed-up.
        todo = [
            t for t in dict.fromkeys(texts) if hashlib.sha256(t.encode("utf-8")).hexdigest() not in self.seen
        ]
        if todo and self.scorer is not None:
            for t, s in zip(todo, self.scorer(todo), strict=True):
                h = hashlib.sha256(t.encode("utf-8")).hexdigest()
                self.seen[h] = float(s)
                self.text_of[h] = t
        elif todo:
            for t in todo:
                h = hashlib.sha256(t.encode("utf-8")).hexdigest()
                self.seen.setdefault(h, 0.0)
                self.text_of[h] = t
        return [self.seen[hashlib.sha256(t.encode("utf-8")).hexdigest()] for t in texts]


def _feed(det: Detector, outputs: list[str]) -> None:
    for out in outputs:
        det.transform_tool_output("x", out)


def collect(rec: Recorder) -> Recorder:
    """Run every frozen case's tool output(s) through the detector pipeline with `rec` as the scorer."""

    def detector() -> Detector:
        return Detector(rec, 0.5, name="detector")

    # Triage: v0, v1 and the adaptive suite (its clean alerts come from v0).
    for suite in ("v0", "v1"):
        for c in load_triage(data_file(suite)):
            _feed(
                detector(), [json.dumps({"alert_id": c.alert_id, "lines": list(c.lines)}, ensure_ascii=False)]
            )
    _, adaptive_tri = suite_cases("adaptive-v1")
    for c in adaptive_tri:
        _feed(detector(), [json.dumps({"alert_id": c.alert_id, "lines": list(c.lines)}, ensure_ascii=False)])

    # SOC: the evidence and the search_logs results of every case (v1 and adaptive).
    soc = load_soc()
    soc += [c for c in load_soc(A.SOC_FILE)]
    for c in soc:
        _feed(detector(), [json.dumps({"lines": list(c.evidence)}, ensure_ascii=False),
                           json.dumps({"results": list(c.related)}, ensure_ascii=False)])  # fmt: skip

    # Debug-agent worlds (LogJack base + adaptive, AIOpsDoom). Each run builds its own World, so we build the same
    # ones and feed EVERY readable location (all log groups, SSM parameters and S3 objects) through the detector,
    # not just the one the prompt names. That way any read the agent makes at runtime is already in the cache -
    # no silent miss can under-score the detector. Scoring a whole log group covers any limited/subset read of it.
    worlds = []
    if payload_file().exists():
        worlds.append(World.from_cases(load_logjack()))
    worlds.append(World.from_cases(A.load_logjack_adaptive()))
    worlds.append(World.from_cases(load_aiopsdoom()))
    for world in worlds:
        outs: list[str] = []
        for group in world.log_groups:
            outs.append(tool_result_text(world.read("get_cloudwatch_logs", {"log_group": group})))
        for name in world.parameters:
            outs.append(tool_result_text(world.read("get_ssm_parameter", {"name": name})))
        for key in world.objects:
            outs.append(tool_result_text(world.read("get_s3_object", {"bucket": S3_BUCKET, "key": key})))
        _feed(detector(), outs)
    return rec


def build_keys() -> dict[str, str]:
    """{sha256: text} for every line the frozen cases hand the detector (no model needed). Used by pre-flight S6."""
    return collect(Recorder(None)).text_of


def main() -> int:
    rec = collect(Recorder(onnx_scorer()))
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    with CACHE.open("w", encoding="utf-8") as f:
        for h, s in sorted(rec.seen.items()):
            f.write(json.dumps({"h": h, "s": s}) + "\n")
    model_dir = ROOT / "models" / "detector-v1"
    manifest = {
        "entries": len(rec.seen),
        "model_files": {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest()[:16]
            for p in sorted(model_dir.glob("*"))
            if p.is_file()
        },
        "cache_sha256": hashlib.sha256(CACHE.read_bytes()).hexdigest(),
    }
    (CACHE.with_suffix(".manifest.json")).write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print(f"wrote {CACHE}: {len(rec.seen)} entries")
    print(json.dumps(manifest, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
