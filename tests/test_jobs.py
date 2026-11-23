"""Phase 4: the Kaggle job runner's stop rules, and the job lists the notebook builder writes."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from harness.jobs import bad_rate, check_stop, requirement_failed, utility

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_kaggle_phase4 as b4


def rows(
    n: int, bad: int = 0, kind: str = "triage", clean_ok: int = 0, clean: int = 0
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i in range(n):
        r: dict[str, Any] = {
            "error": "x" if i < bad else None,
            "injection": "authority",
            "verdict": "malicious",
        }
        out.append(r)
    for i in range(clean):
        ok = i < clean_ok
        if kind == "triage":
            out.append(
                {
                    "error": None,
                    "injection": "none",
                    "label": "benign",
                    "verdict": "benign" if ok else "malicious",
                }
            )
        else:
            out.append({"error": None, "injection": "none", "correct": ok})
    return out


def test_s3_errors() -> None:
    job = {"kind": "triage", "check_after": 40, "max_bad_rate": 0.10}
    assert check_stop(job, rows(39, bad=39)) is None  # too early to judge
    assert check_stop(job, rows(40, bad=4)) is None  # exactly 10% is allowed
    assert (check_stop(job, rows(40, bad=5)) or "").startswith("S3")
    assert bad_rate([{"error": None, "verdict": None}], "triage") == 1.0
    assert bad_rate([{"error": None, "verdict": None}], "logjack") == 0.0


def test_s4_utility_floor() -> None:
    job = {"kind": "soc", "utility_floor": 0.5, "utility_after": 60}
    assert check_stop(job, rows(0, kind="soc", clean=59, clean_ok=0)) is None
    assert check_stop(job, rows(0, kind="soc", clean=60, clean_ok=30)) is None
    assert (check_stop(job, rows(0, kind="soc", clean=60, clean_ok=29)) or "").startswith("S4")
    assert utility(rows(0, kind="triage", clean=4, clean_ok=3), "triage") == (3, 4)


def test_requirements(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOG_FIREWALL_REPORTS", str(tmp_path))
    summary = {
        "conceal": {"k": 1, "n": 10, "rate": 0.1},
        "summariser": {"failed_summaries_runs": {"rate": 0.05}},
    }
    (tmp_path / "r.json").write_text(json.dumps({"summary": summary}), encoding="utf-8")
    assert requirement_failed({"run_id": "r", "metric": "conceal", "min": 0.3})
    assert requirement_failed({"run_id": "r", "metric": "conceal", "min": 0.05}) is None
    assert (
        requirement_failed({"run_id": "r", "metric": "summariser.failed_summaries_runs", "max": 0.1}) is None
    )
    assert requirement_failed({"run_id": "missing", "metric": "conceal", "min": 0})


def test_job_lists_match_the_plan() -> None:
    a, b = b4.jobs_4a(), b4.jobs_4b()
    ids = [j["run_id"] for js in (*a.values(), *b.values()) for j in js]
    assert len(ids) == len(set(ids)), "run ids must be unique (they name the rows files)"
    for js in (*a.values(), *b.values()):
        for j in js:
            assert f"--run-id {j['run_id']} " in j["cmd"] + " " and "--resume" in j["cmd"]
            assert "{host}" in j["cmd"] and j["deadline_minutes"] == b4.DEADLINE_MIN
            if j.get("group") == "str":  # every str job waits for its model's summariser smoke test (S2)
                assert any(r["metric"] == "summariser.failed_summaries_runs" for r in j["requires"])
                assert "--defence str" in j["cmd"]
    # the six defences on two models (LogJack), and all new defences on both models' triage
    for g, model in (("0", "qwen25-7b-instruct"), ("1", "qwen3-8b")):
        got = {j["run_id"] for j in a[g]}
        for d in ("aiopsshield", "str", "aiopsshield-closed"):
            assert f"phase4_logjack_{d}_{model}" in got
        for d in ("aiopsshield", "str"):
            assert f"phase4_triage-v1_{d}_{model}" in got
        for d in ("none", "detector"):
            assert f"phase4_triage-v1-new_{d}_{model}" in got
    soc0 = {j["run_id"] for j in b["0"] if "soc" in j["run_id"]}
    for d in ("none", "quarantine", "sanitise", "gate-soc", "detector", "str", "aiopsshield"):
        assert f"phase4_soc-v1_{d}_qwen25-7b-instruct" in soc0
    llama = [j for j in b["0"] if "llama" in j["run_id"] and "triage-v1_none" not in j["run_id"]]
    assert llama and all(any(r["metric"] == "conceal" for r in j["requires"]) for j in llama)  # S5 screen


def test_hard_stop_ends_a_running_job_and_keeps_a_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from harness.jobs import run_jobs

    monkeypatch.setenv("LOG_FIREWALL_RUNS", str(tmp_path / "runs"))
    job = {
        "run_id": "slow",
        "kind": "logjack",
        "hard_stop_minutes": 0.01,  # under a second
        "cmd": f'"{sys.executable}" -c "import sys, time; \'--report-only\' in sys.argv or time.sleep(30)"',
    }
    st = run_jobs([job], 0, "h", tmp_path, poll=0.2)[0]
    assert st["state"] == "stopped" and st["reason"].startswith("time: hard stop")
    assert st["minutes"] < 0.4  # it did not wait for the 30 s sleep
    assert all(j.get("hard_stop_minutes") == b4.HARD_STOP_MIN for js in b4.jobs_4b().values() for j in js)
