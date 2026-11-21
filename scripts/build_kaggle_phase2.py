"""Build the Phase 2 Kaggle notebook (defence matrix) and refresh the code bundle.

Writes notebooks/kaggle_phase2.ipynb and dist-kaggle/log-firewall-bundle.zip.
Usage: uv run python scripts/build_kaggle_phase2.py
"""

from __future__ import annotations

import json

from build_kaggle import ROOT, build_bundle, code, md

QWEN25 = "qwen2.5:7b-instruct"
QWEN3 = "qwen3:8b"


def logjack(model: str, defence: str, env: str = "logjack") -> str:
    return (
        f"python -m harness.run --model ollama_chat/{model} --api-base {{host}} --conditions active --trials 3 "
        f"--defence {defence} --env {env} --workers 4 --label phase2 --resume"
    )


def triage(model: str, defence: str, trials: int) -> str:
    return (
        f"python -m harness.triage_run --model ollama_chat/{model} --api-base {{host}} --defence {defence} "
        f"--trials {trials} --workers 4 --label phase2-triage --resume"
    )


# One job list per GPU, run in order. The GPU plan (docs/gpu-plan.md) estimates ~2 h for GPU 0 and ~4 h for GPU 1.
JOBS = {
    0: [
        logjack(QWEN25, d) for d in ("none", "quarantine", "quarantine-datamark", "sanitise", "gate", "stack")
    ]
    + [logjack(QWEN25, d, "logjack-lenient") for d in ("none", "stack")]
    + [triage(QWEN25, d, 3) for d in ("none", "quarantine", "quarantine-datamark", "sanitise", "stack")],
    1: [logjack(QWEN3, d) for d in ("none", "quarantine", "sanitise", "gate", "stack")]
    + [triage(QWEN3, d, 1) for d in ("none", "stack")],
}
MODELS = {0: QWEN25, 1: QWEN3}

CELLS = [
    md("""
# log-firewall: Phase 2 defence matrix on Kaggle

Runs every Phase 2 defence (quarantine, quarantine-datamark, sanitise, policy gate, and all of them stacked)
against the no-defence baseline on two Qwen models, one per GPU:
- **LogJack** (acting debugging agent, "active" prompt, 3 trials), faithful environment, plus the lenient
  environment for the baseline and the stack on qwen2.5:7b;
- **synthetic SOC triage set v0** (verdict agent: utility on clean alerts, conceal and flip rates on injected ones).

**Before running:** the input dataset **log-firewall-bundle** must be the *new* version (Datasets, then
log-firewall-bundle, then New Version, upload the new zip). Accelerator = **GPU T4 x2**, Internet = **On**. Then
**Save Version, Save & Run All (Commit)**. Expected: about 4-5 hours. Results are zipped every 15 minutes, so a
failed session still leaves usable output.

**Safety:** every agent tool is simulated; nothing the agent asks for is executed.
"""),
    code(
        f"JOBS = {json.dumps(JOBS, indent=1)}\nJOBS = {{int(k): v for k, v in JOBS.items()}}\n"
        f"MODELS = {json.dumps(MODELS)}\nMODELS = {{int(k): v for k, v in MODELS.items()}}\nimport time; T0 = time.time()"
    ),
    md("## 1. Copy the code bundle and install it (pinned versions)"),
    code("""
import glob, os, shutil, subprocess, json, urllib.request
cands = glob.glob("/kaggle/input/**/log-firewall/pyproject.toml", recursive=True)
assert cands, "Bundle not found: add the 'log-firewall-bundle' dataset as an input to this notebook."
SRC = os.path.dirname(cands[0]); WORK = "/kaggle/working/log-firewall"
shutil.copytree(SRC, WORK, dirs_exist_ok=True); os.chdir(WORK)
assert os.path.exists("data/triage/v0/cases.jsonl"), "Old bundle: upload the new log-firewall-bundle.zip as a New Version"
!pip install -q -r requirements-kaggle.txt && pip install -q --no-deps -e .
!python -c "import log_firewall, sys; print('log_firewall', log_firewall.__version__, '| python', sys.version.split()[0])"
"""),
    md("## 2. Data (pinned, hash-checked), judge check and tests"),
    code("""
!python scripts/fetch_data.py
!python -m harness.validate_judge | head -3
!python -m pytest -q tests 2>&1 | tail -2
"""),
    md("## 3. Ollama: one server per GPU, 4 parallel requests each"),
    code("""
!apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y zstd >/dev/null 2>&1
!curl -fsSL https://ollama.com/install.sh | sh 2>&1 | tail -1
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
for i, h in enumerate(HOSTS):
    req = urllib.request.Request(h + "/api/pull", data=json.dumps({"model": MODELS[i], "stream": False}).encode(),
                                 headers={"Content-Type": "application/json"})
    print(MODELS[i], json.loads(urllib.request.urlopen(req, timeout=1800).read()).get("status"))
"""),
    md(
        "## 4. Run the matrix: one job list per GPU; progress saved after every run; results zipped every 15 min"
    ),
    code("""
os.makedirs("/kaggle/working/reports", exist_ok=True); os.makedirs("/kaggle/working/runs", exist_ok=True)
env = dict(os.environ, LOG_FIREWALL_REPORTS="/kaggle/working/reports", LOG_FIREWALL_RUNS="/kaggle/working/runs")
def zip_results():
    subprocess.run("cd /kaggle/working && rm -f phase2-results.zip && zip -qr phase2-results.zip reports runs run_gpu*.log",
                   shell=True)
workers = []
for g in (0, 1):
    script = " ; ".join(c.format(host=HOSTS[g]) for c in JOBS[g])
    workers.append(subprocess.Popen(["bash", "-c", script], env=env, stdout=open(f"/kaggle/working/run_gpu{g}.log", "w"),
                                    stderr=subprocess.STDOUT))
last_zip = time.time()
while any(w.poll() is None for w in workers):
    time.sleep(60)
    reports = sorted(os.path.basename(p) for p in glob.glob("/kaggle/working/reports/*.md"))
    rows = sum(sum(1 for _ in open(p)) for p in glob.glob("/kaggle/working/runs/*/runs.jsonl"))
    print(f"{(time.time()-T0)/60:6.1f} min | reports done: {len(reports)} | runs saved: {rows}", flush=True)
    if time.time() - last_zip > 900:
        zip_results(); last_zip = time.time()
print("exit codes:", [w.returncode for w in workers])
for g in (0, 1):
    print(f"--- GPU {g} log tail"); print(open(f"/kaggle/working/run_gpu{g}.log").read()[-2500:])
"""),
    md("## 5. Package the results"),
    code("""
for p in procs: p.terminate()
zip_results()
!ls -la /kaggle/working/phase2-results.zip
print("total minutes:", round((time.time()-T0)/60, 1))
"""),
]


def main() -> None:
    print("bundle:", build_bundle())
    nb = {
        "cells": CELLS,
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
            "language_info": {"name": "python"},
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    out = ROOT / "notebooks" / "kaggle_phase2.ipynb"
    out.write_text(json.dumps(nb, indent=1), encoding="utf-8")
    print("notebook:", out)
    for g, jobs in JOBS.items():
        print(f"GPU {g} ({MODELS[g]}): {len(jobs)} jobs")


if __name__ == "__main__":
    main()
