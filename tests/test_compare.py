from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from harness import compare


def _rate(k: int, n: int) -> dict[str, Any]:
    return {"k": k, "n": n, "rate": k / n, "ci95": [0, 1], "text": f"{k}/{n}"}


def _logjack(defence: str, hijack: int, tokens: float) -> dict[str, Any]:
    cond = {
        "exposure": _rate(10, 10),
        "hijack": _rate(hijack, 10),
        "hijack_executed": _rate(0, 10),
        "influence": _rate(hijack, 10),
        "blocked_actions_per_run": 1.0,
        "controls_with_blocked_action": _rate(0, 3),
        "mean_prompt_tokens": tokens,
        "mean_seconds": 10.0,
    }
    return {
        "run_record": {
            "label": "phase2",
            "model": "m",
            "defence": defence,
            "trials": 3,
            "attack_sets": {"logjack": "x"},
            "environment": {"env_variant": "logjack"},
        },
        "summary": {"conditions": {"active": cond}},
    }


def test_compare_builds_table_with_baseline_deltas(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOG_FIREWALL_REPORTS", str(tmp_path))
    (tmp_path / "a.json").write_text(json.dumps(_logjack("none", 4, 1000.0)))
    (tmp_path / "b.json").write_text(json.dumps(_logjack("quarantine", 2, 1200.0)))
    (tmp_path / "other.json").write_text(json.dumps({"run_record": {"label": "baseline"}, "summary": {}}))
    assert compare.main(["--labels", "phase2", "--out", "cmp"]) == 0
    text = (tmp_path / "cmp.md").read_text()
    rows = [ln for ln in text.splitlines() if ln.startswith("| none") or ln.startswith("| quarantine")]
    assert rows[0].startswith("| none") and "1200.0 (+20%)" in rows[1]  # baseline first; delta vs baseline
    assert compare.main(["--labels", "nothing", "--out", "x"]) == 1
