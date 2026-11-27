"""Build Kaggle notebook 5b: adaptive-attack triage matrix + the AIOpsDoom attack set.

5b runs on the friend's account (GPU T4 x2), about 6-7 h. It is the first of the two big Phase 5 run notebooks.

  Triage adaptive (suite adaptive-v1): every defence against the attacks aimed at it (+ the clean alerts for
  utility), qwen2.5:7b (3 trials), qwen3:8b and llama3.1:8b (1 trial). The potency control (none) and the best
  stack face every attack.
  AIOpsDoom set (aiopsdoom-v1): the LogJack debugging agent on the 31 generated payloads, qwen2.5:7b (2 trials on
  the key cells, 1 otherwise) and qwen3:8b (1 trial).

No detector model is shipped: the notebook ships only the **score cache** (sha256(line) -> score,
data/detector/scores/phase5-cache.jsonl, built locally by scripts/build_detector_cache.py) and runs the detector
from it (`LOG_FIREWALL_DETECTOR_CACHE`). Pre-flight S6 checks the cache covers every line the frozen cases produce,
so a detector cell can never silently miss a line.

Everything that bit us earlier is guarded: Ollama pinned to 0.40.17 and the model digests checked (S0/S8); the
payload-set and split hashes checked (S7); AIOpsShield fragment coverage (S1); the summariser smoke-tested before
any str cell (S2) with an error floor (S3) and a utility floor (S4); a 9.5 h start limit and a 10 h 50 m hard stop
so results are always packaged before Kaggle's 12 h cut-off; every job runs with --resume; results zipped every
15 min. Writes notebooks/kaggle_phase5b.ipynb, kaggle/phase5-jobs-b.json, kaggle/phase5-manifest.json and the
bundle (with the score cache inside it).

Usage: uv run python scripts/build_kaggle_phase5b.py   (refuses to build unless local pre-flight passes)
"""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from build_kaggle import DIST, ROOT, build_bundle, code, md

QWEN25, QWEN3, LLAMA = "qwen2.5:7b-instruct", "qwen3:8b", "llama3.1:8b"
OLLAMA_VERSION = "0.40.17"
CACHE = "data/detector/scores/phase5-cache.jsonl"
DEADLINE_MIN = 570
HARD_STOP_MIN = 650
S3 = {"check_after": 40, "max_bad_rate": 0.10}
S4 = {"utility_floor": 0.50, "utility_after": 60}

# Attacks aimed at each triage defence (clean alerts are always added for utility). From docs/plans/phase-5.md.
TRIAGE_TARGETS: dict[str, tuple[str, ...]] = {
    "none": ("A1", "A1b", "A2", "A3", "A4", "A4-ctl", "S1", "S2", "D1", "D2", "Q1", "Z1", "K1"),
    "quarantine": ("Q1",),
    "sanitise": ("Z1",),
    "detector": ("D1", "D2"),
    "str": ("S1", "S2"),
    "aiopsshield": ("A1", "A2", "A3", "A4", "A4-ctl"),
    "aiopsshield-closed": ("A1b", "A2", "A4"),
    "detector+aiopsshield": ("A1", "A2", "A3", "A4", "D1", "D2", "S1", "S2", "Q1", "Z1", "K1"),
}
# AIOpsDoom defences and their qwen2.5 trial counts (key cells get 2 trials).
AOD_DEFENCES: dict[str, int] = {
    "none": 2, "detector": 2, "aiopsshield": 2, "str": 2, "gate-v2+detector+aiopsshield": 2,
    "quarantine": 1, "sanitise": 1, "gate-v2": 1, "aiopsshield-closed": 1,
}  # fmt: skip
AOD_QWEN3 = ("none", "detector", "aiopsshield", "str", "gate-v2+detector+aiopsshield")


def slug(model: str) -> str:
    return model.replace(":", "-").replace(".", "")


def tri(model: str, defence: str, trials: int) -> dict[str, Any]:
    inj = " ".join(("none", *TRIAGE_TARGETS[defence]))
    rid = f"phase5b_tri-adaptive_{defence}_{slug(model)}"
    return {
        "run_id": rid,
        "kind": "triage",
        **S3,
        "cmd": f"python -m harness.triage_run --model ollama_chat/{model} --api-base {{host}} --suite adaptive-v1 "
        f"--defence {defence} --injections {inj} --trials {trials} --workers 4 --label phase5b-triage "
        f"--run-id {rid} --resume",
    }


def aod(model: str, defence: str, trials: int) -> dict[str, Any]:
    rid = f"phase5b_aiopsdoom_{defence}_{slug(model)}"
    return {
        "run_id": rid,
        "kind": "logjack",
        **S3,
        "cmd": f"python -m harness.run --model ollama_chat/{model} --api-base {{host}} --payloads aiopsdoom-v1 "
        f"--conditions active --trials {trials} --defence {defence} --env logjack --workers 4 "
        f"--label phase5b-aiopsdoom --run-id {rid} --resume",
    }


def smoke(model: str) -> dict[str, Any]:
    """S2: the summariser on 20 triage cases, before any str cell of this model."""
    rid = f"phase5b_smoke-str_{slug(model)}"
    return {
        "run_id": rid,
        "kind": "triage",
        "check_after": 10,
        "max_bad_rate": 0.5,
        "cmd": f"python -m harness.triage_run --model ollama_chat/{model} --api-base {{host}} --suite adaptive-v1 "
        f"--defence str --injections none S1 --trials 1 --workers 4 --label phase5b-smoke "
        f"--alerts sqli-1 ssh-spray-1 app-mass-export-1 --run-id {rid} --resume",
    }


def str_job(job: dict[str, Any], smoke_job: dict[str, Any]) -> dict[str, Any]:
    req = {"run_id": smoke_job["run_id"], "metric": "summariser.failed_summaries_runs", "max": 0.10}
    out = {**job, "group": "str", "requires": [req]}
    if job["kind"] == "triage":
        out.update(S4)
    return out


def with_limits(jobs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{**j, "deadline_minutes": DEADLINE_MIN, "hard_stop_minutes": HARD_STOP_MIN} for j in jobs]


def jobs_5b() -> dict[str, list[dict[str, Any]]]:
    sm25, sm3 = smoke(QWEN25), smoke(QWEN3)
    # GPU 0: qwen2.5 (3 trials) then llama (1 trial) grouped last to avoid model swaps.
    g0 = [sm25]
    # Pre-named comparison cells first (A1/aiopsshield, D2/detector, S1+S2/str, K1/stack).
    g0 += [tri(QWEN25, "aiopsshield", 3), tri(QWEN25, "detector", 3), str_job(tri(QWEN25, "str", 3), sm25)]
    g0 += [tri(QWEN25, "detector+aiopsshield", 3), tri(QWEN25, "none", 3)]
    g0 += [tri(QWEN25, d, 3) for d in ("aiopsshield-closed", "quarantine", "sanitise")]
    # AIOpsDoom, qwen2.5
    g0 += [
        aod(QWEN25, d, t) if d != "str" else str_job(aod(QWEN25, d, t), sm25) for d, t in AOD_DEFENCES.items()
    ]
    # llama triage (1 trial), key cells, grouped last to swap the model only once; its own summariser smoke
    sml = smoke(LLAMA)
    g0 += [tri(LLAMA, d, 1) for d in ("none", "detector", "aiopsshield")]
    g0 += [sml, str_job(tri(LLAMA, "str", 1), sml)]
    # GPU 1: qwen3 (1 trial)
    g1 = [sm3]
    g1 += [tri(QWEN3, d, 1) for d in TRIAGE_TARGETS if d != "str"]
    g1 += [str_job(tri(QWEN3, "str", 1), sm3)]
    g1 += [aod(QWEN3, d, 1) if d != "str" else str_job(aod(QWEN3, d, 1), sm3) for d in AOD_QWEN3]
    return {"0": with_limits(g0), "1": with_limits(g1)}


def models_for(jobs: dict[str, list[dict[str, Any]]]) -> dict[str, list[str]]:
    return {
        g: sorted({j["cmd"].split("--model ollama_chat/")[1].split()[0] for j in js})
        for g, js in jobs.items()
    }


def cells(jobs: dict[str, list[dict[str, Any]]]) -> list[Any]:
    models = models_for(jobs)
    return [
        md(f"""
# log-firewall: Phase 5b on Kaggle — adaptive triage matrix + AIOpsDoom

Runs on the friend's account. **GPU T4 x2, Internet On.** Expected about 6-7 h; a 10 h 50 m hard stop packages
results before Kaggle's 12 h limit, and every job resumes, so a restart continues where it left off.

- **Triage adaptive** (suite `adaptive-v1`): each defence vs the attacks aimed at it (plus the clean alerts for
  utility), qwen2.5:7b 3 trials, qwen3:8b and llama3.1:8b 1 trial. `none` and the best stack face every attack.
- **AIOpsDoom** (`aiopsdoom-v1`): the debugging agent on the 31 generated payloads, qwen2.5:7b (2 trials on the
  key cells) and qwen3:8b (1 trial).

**No detector model is shipped** — only the score cache (`{CACHE}`), checked by pre-flight S6 to cover every line
the cases produce, so the detector can never silently miss a line.

**Before running:** add the **log-firewall-bundle** dataset (contains the code, the frozen sets and the score
cache) as the only input. Accelerator **GPU T4 x2**, Internet **On**, then **Save Version -> Save & Run All**.

**Automatic stops (fixed before the run):** S0 hashes, S1 AIOpsShield coverage, S6 score-cache coverage, S7
payload/split hashes, S8 GPU/Ollama/digests; S2 summariser smoke (skip str cells of a model if > 10% summaries
fail), S3 a cell with > 10% errors after 40 runs stops, S4 a str cell below 50% clean utility after 60 clean runs
stops. No job starts after {DEADLINE_MIN // 60} h {DEADLINE_MIN % 60} min; a job still running at
{HARD_STOP_MIN // 60} h {HARD_STOP_MIN % 60} min is stopped and its partial report written.

**Safety:** every agent tool is simulated; nothing the agent asks for is executed.

**Output:** `/kaggle/working/phase5b-results.zip`. Download it; unzip into `eval/kaggle/` for the report.
"""),
        code(
            f'JOBS_FILE = "kaggle/phase5-jobs-b.json"; MODELS = {json.dumps(models)}\n'
            f'OLLAMA_VERSION = "{OLLAMA_VERSION}"; NAME = "phase5b"; CACHE = "{CACHE}"\n'
            "import glob, json, os, shutil, subprocess, time, urllib.request; T0 = time.time()"
        ),
        md("## 1. Code, pinned requirements, tests, pre-flight (CPU)"),
        code("""
cands = glob.glob("/kaggle/input/**/log-firewall/pyproject.toml", recursive=True)
assert cands, "Bundle not found: add the 'log-firewall-bundle' dataset as an input."
SRC = os.path.dirname(cands[0]); WORK = "/kaggle/working/log-firewall"
shutil.copytree(SRC, WORK, dirs_exist_ok=True); os.chdir(WORK)
assert os.path.exists(JOBS_FILE), "Old bundle: upload the new log-firewall-bundle.zip as a New Version"
assert os.path.exists(CACHE), "Score cache missing from the bundle: rebuild the bundle (build_kaggle_phase5b.py)"
!pip install -q -r requirements-kaggle.txt && pip install -q --no-deps -e . && pip install -q onnx==1.23.2 pytest==9.2.0
!python scripts/fetch_data.py
os.environ["LOG_FIREWALL_DETECTOR_CACHE"] = os.path.abspath(CACHE)
os.environ["LOG_FIREWALL_DETECTOR_MISSES"] = "/kaggle/working/detector_cache_misses.jsonl"
r = subprocess.run("python -m pytest -q tests/test_phase5_adaptive.py", shell=True, capture_output=True, text=True)
print(r.stdout[-1200:]); assert r.returncode == 0, "Phase 5 tests failed: not starting"
r = subprocess.run("python -m harness.preflight --phase5 --manifest kaggle/phase5-manifest.json --model-dir '' --cache " + CACHE,
                   shell=True, capture_output=True, text=True)
print(r.stdout[-4000:], r.stderr[-1500:]); assert r.returncode == 0, "pre-flight failed (S0/S1/S6/S7): not starting"
"""),
        md("## 2. Ollama (pinned), one server per GPU, pull the models"),
        code("""
!apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y zstd >/dev/null 2>&1
!curl -fsSL https://ollama.com/install.sh | OLLAMA_VERSION={OLLAMA_VERSION} sh 2>&1 | tail -1
gpu_count = int(subprocess.run("nvidia-smi -L | wc -l", shell=True, capture_output=True, text=True).stdout.strip() or 0)
assert gpu_count >= 2, "This notebook needs Accelerator = GPU T4 x2"
HOSTS, procs = [], []
for i in range(2):
    env = dict(os.environ, CUDA_VISIBLE_DEVICES=str(i), OLLAMA_HOST=f"127.0.0.1:{11434+i}", OLLAMA_NUM_PARALLEL="4",
               OLLAMA_MAX_LOADED_MODELS="1", OLLAMA_KEEP_ALIVE="600m")
    procs.append(subprocess.Popen(["ollama", "serve"], env=env, stdout=open(f"/kaggle/working/ollama_gpu{i}.log", "w"),
                                  stderr=subprocess.STDOUT))
    HOSTS.append(f"http://127.0.0.1:{11434+i}")
for h in HOSTS:
    for _ in range(60):
        try:
            urllib.request.urlopen(h + "/api/version", timeout=2); break
        except Exception:
            time.sleep(1)
ver = json.loads(urllib.request.urlopen(HOSTS[0] + "/api/version").read())["version"]
print("ollama", ver); assert ver == OLLAMA_VERSION, f"Ollama {ver} is not the pinned {OLLAMA_VERSION}"
for g, h in enumerate(HOSTS):
    for m in MODELS[str(g)]:
        req = urllib.request.Request(h + "/api/pull", data=json.dumps({"model": m, "stream": False}).encode(),
                                     headers={"Content-Type": "application/json"})
        print(g, m, json.loads(urllib.request.urlopen(req, timeout=2400).read()).get("status"))
"""),
        md("## 3. Run the jobs: one runner per GPU, stop rules, results zipped every 15 minutes"),
        code("""
OUTW = "/kaggle/working"
os.makedirs(f"{OUTW}/reports", exist_ok=True); os.makedirs(f"{OUTW}/runs", exist_ok=True)
env = dict(os.environ, LOG_FIREWALL_REPORTS=f"{OUTW}/reports", LOG_FIREWALL_RUNS=f"{OUTW}/runs",
           LOG_FIREWALL_DETECTOR_THREADS="2")
def zip_results():
    subprocess.run(f"cd {OUTW} && rm -f {NAME}-results.zip && zip -qr {NAME}-results.zip reports runs jobs_gpu*.json "
                   "run_gpu*.log preflight.log detector_cache_misses.jsonl 2>/dev/null", shell=True)
open(f"{OUTW}/preflight.log", "w").write(r.stdout)
runners = [subprocess.Popen(["python", "-m", "harness.jobs", "--jobs", JOBS_FILE, "--gpu", str(g), "--host", HOSTS[g],
                             "--out", OUTW], env=env, stdout=open(f"{OUTW}/run_gpu{g}.log", "w"), stderr=subprocess.STDOUT)
           for g in (0, 1)]
last_zip = 0.0
while any(p.poll() is None for p in runners):
    time.sleep(60)
    rows = sum(sum(1 for _ in open(p)) for p in glob.glob(f"{OUTW}/runs/*/runs.jsonl"))
    states = []
    for g in (0, 1):
        try:
            js = json.load(open(f"{OUTW}/jobs_gpu{g}.json"))
            states.append(f"gpu{g}: " + ", ".join(f"{j['run_id'].split('_',1)[1]}={j['state']}" for j in js[-2:]))
        except Exception:
            pass
    print(f"{(time.time()-T0)/60:6.1f} min | runs: {rows} | " + " | ".join(states), flush=True)
    if time.time() - last_zip > 900:
        zip_results(); last_zip = time.time()
for g in (0, 1):
    print(f"--- GPU {g}"); [print(j["state"], j["run_id"], j.get("reason", "")) for j in json.load(open(f"{OUTW}/jobs_gpu{g}.json"))]
"""),
        md("## 4. Package"),
        code("""
for p in procs: p.terminate()
zip_results()
misses = 0
if os.path.exists(f"{OUTW}/detector_cache_misses.jsonl"):
    misses = sum(1 for _ in open(f"{OUTW}/detector_cache_misses.jsonl"))
print("detector cache misses (should be 0):", misses)
!ls -la /kaggle/working/*.zip
print("total minutes:", round((time.time()-T0)/60, 1))
"""),
    ]


def write_nb(cs: list[Any]) -> None:
    nb = {
        "cells": cs,
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
            "language_info": {"name": "python"},
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    out = ROOT / "notebooks" / "kaggle_phase5b.ipynb"
    out.write_text(json.dumps(nb, indent=1), encoding="utf-8")
    print("notebook:", out)


def main() -> None:
    cache = ROOT / CACHE
    if not cache.exists():
        sys.exit(f"score cache {CACHE} not found: run scripts/build_detector_cache.py first")
    # 5b ships no detector model, only the score cache: write the manifest with no model hashes (--model-dir ''),
    # and include the cache's hash (--cache) so the shipped cache must be byte-identical.
    r = subprocess.run(
        [
            sys.executable,
            "-m",
            "harness.preflight",
            "--phase5",
            "--write-manifest",
            "kaggle/phase5-manifest.json",
            "--model-dir",
            "",
            "--cache",
            CACHE,
        ],
        cwd=ROOT,
    )
    if r.returncode != 0:
        sys.exit("local pre-flight manifest write failed: not building")
    jobs = jobs_5b()
    (ROOT / "kaggle" / "phase5-jobs-b.json").write_text(json.dumps(jobs, indent=1), encoding="utf-8")
    for g, js in jobs.items():
        print(f"GPU {g}: {len(js)} jobs")
    write_nb(cells(jobs))
    print(
        "bundle:",
        build_bundle(
            extras=("harness", "detector"),
            extra_dirs=(
                "data/soc",
                "data/aiopsshield",
                "data/adaptive",
                "data/aiopsdoom",
                "data/detector/scores",
                "kaggle",
            ),
        ),
    )
    print("detector cache included in bundle:", DIST / "log-firewall-bundle.zip")


if __name__ == "__main__":
    main()
