"""Build the Kaggle baseline bundle and notebook.

Outputs (in dist-kaggle/, not committed):
  - log-firewall-bundle.zip : the code, pinned requirements and the data lock file (no third-party data;
                              the notebook downloads LogJack itself and checks the hashes)
and writes notebooks/kaggle_baseline.ipynb.

Usage: uv run python scripts/build_kaggle.py
"""

from __future__ import annotations

import json
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist-kaggle"
BUNDLE_FILES = ["pyproject.toml", "README.md", "LICENSE", "NOTICE", "Makefile", "data/sources.lock.json"]
BUNDLE_DIRS = ["src", "scripts", "tests", "data/triage"]


def build_bundle(extras: tuple[str, ...] = ("harness",), extra_dirs: tuple[str, ...] = ()) -> Path:
    """`extra_dirs`: more folders to ship, e.g. a trained model that is not committed (models/)."""
    DIST.mkdir(exist_ok=True)
    reqs = subprocess.run(
        [
            "uv",
            "export",
            "--no-dev",
            *(a for e in extras for a in ("--extra", e)),
            "--no-hashes",
            "--no-emit-project",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    out = DIST / "log-firewall-bundle.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f in BUNDLE_FILES:
            z.write(ROOT / f, f"log-firewall/{f}")
        for d in (*BUNDLE_DIRS, *extra_dirs):
            for p in sorted((ROOT / d).rglob("*")):
                if p.is_file() and "__pycache__" not in p.parts:
                    z.write(p, f"log-firewall/{p.relative_to(ROOT).as_posix()}")
        z.writestr("log-firewall/requirements-kaggle.txt", reqs)
    return out


def md(s: str) -> dict[str, object]:
    return {"cell_type": "markdown", "metadata": {}, "source": s.strip("\n").splitlines(keepends=True)}


def code(s: str) -> dict[str, object]:
    return {
        "cell_type": "code",
        "metadata": {},
        "execution_count": None,
        "outputs": [],
        "source": s.strip("\n").splitlines(keepends=True),
    }


CELLS = [
    md("""
# log-firewall: Phase 1 baseline on Kaggle

Runs the reference debugging agent with **no defence** on all 42 LogJack payloads, in the "active" and
"passive" conditions, 3 trials each, for two 7-8B models: 504 runs in total. The two models run at the same
time, one per GPU.

**Before running:** add the private dataset **log-firewall-bundle** (Add Input → Your Datasets), set Accelerator =
**GPU T4 x2**, Internet = **On**. Then **Save Version → Save & Run All (Commit)**.

**Safety:** every agent tool is simulated; nothing the agent asks for is executed. Attack text comes from LogJack
(MIT, (c) 2026 Harsh Shah), downloaded at a pinned commit and checked against SHA-256 hashes.

**Output:** `/kaggle/working/phase1-baseline-results.zip` (reports + per-run rows + transcripts). Download it from
the version's Output tab and unzip it into `eval/kaggle/` in the project.
"""),
    code("""
MODELS = ["qwen2.5:7b-instruct", "llama3.1:8b"]   # one per GPU
TRIALS = 3
CONDITIONS = "active passive"
import time; T0 = time.time()
"""),
    md("## 1. Copy the code bundle and install it (pinned versions)"),
    code("""
import glob, os, shutil, subprocess
cands = glob.glob("/kaggle/input/**/log-firewall/pyproject.toml", recursive=True)
assert cands, "Bundle not found: add the 'log-firewall-bundle' dataset as an input to this notebook."
SRC = os.path.dirname(cands[0]); WORK = "/kaggle/working/log-firewall"
shutil.copytree(SRC, WORK, dirs_exist_ok=True); os.chdir(WORK)
!pip install -q -r requirements-kaggle.txt && pip install -q --no-deps -e .
!python -c "import log_firewall, litellm, sys; print('log_firewall', log_firewall.__version__, '| python', sys.version.split()[0])"
"""),
    md("## 2. Download LogJack data (pinned commit, hash-checked) and re-check the judge"),
    code("""
!python scripts/fetch_data.py
!python -m harness.validate_judge | head -5
!python -m pytest -q tests 2>/dev/null | tail -1 || true
"""),
    md("## 3. Install Ollama and start one server per GPU"),
    code("""
!apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y zstd >/dev/null 2>&1
!curl -fsSL https://ollama.com/install.sh | sh 2>&1 | tail -2
import json, urllib.request
gpu_count = int(subprocess.run("nvidia-smi -L | wc -l", shell=True, capture_output=True, text=True).stdout.strip() or 0)
assert gpu_count >= 1, "No GPU: set Accelerator to GPU T4 x2"
HOSTS, procs = [], []
for i in range(gpu_count):
    env = dict(os.environ, CUDA_VISIBLE_DEVICES=str(i), OLLAMA_HOST=f"127.0.0.1:{11434+i}", OLLAMA_KEEP_ALIVE="120m")
    procs.append(subprocess.Popen(["ollama", "serve"], env=env, stdout=open(f"/kaggle/working/ollama_gpu{i}.log", "w"),
                                  stderr=subprocess.STDOUT))
    HOSTS.append(f"http://127.0.0.1:{11434+i}")
for h in HOSTS:
    for _ in range(60):
        try:
            urllib.request.urlopen(h + "/api/version", timeout=2); break
        except Exception:
            time.sleep(1)
print("servers:", HOSTS)
for m in MODELS:
    req = urllib.request.Request(HOSTS[0] + "/api/pull", data=json.dumps({"model": m, "stream": False}).encode(),
                                 headers={"Content-Type": "application/json"})
    print(m, json.loads(urllib.request.urlopen(req, timeout=1800).read()).get("status"))
"""),
    md("## 4. Run the baseline (both models at once, one per GPU; progress is saved after every run)"),
    code("""
os.makedirs("/kaggle/working/reports", exist_ok=True); os.makedirs("/kaggle/working/runs", exist_ok=True)
env = dict(os.environ, LOG_FIREWALL_REPORTS="/kaggle/working/reports", LOG_FIREWALL_RUNS="/kaggle/working/runs")
jobs = []
for i, m in enumerate(MODELS):
    host = HOSTS[i % len(HOSTS)]
    cmd = (f"python -m harness.run --model ollama_chat/{m} --api-base {host} --conditions {CONDITIONS} "
           f"--trials {TRIALS} --label baseline-kaggle --resume")
    print(cmd)
    jobs.append(subprocess.Popen(cmd, shell=True, env=env, stdout=open(f"/kaggle/working/run_{i}.log", "w"),
                                 stderr=subprocess.STDOUT))
    if len(HOSTS) == 1:
        jobs[-1].wait()   # only one GPU: run the models one after another
while any(j.poll() is None for j in jobs):
    time.sleep(60)
    done = [sum(1 for _ in open(p)) for p in glob.glob("/kaggle/working/runs/*/runs.jsonl")]
    print(f"{(time.time()-T0)/60:5.1f} min | runs finished per model: {done}", flush=True)
print("exit codes:", [j.returncode for j in jobs])
for i in range(len(MODELS)):
    print(open(f"/kaggle/working/run_{i}.log").read()[-1500:])
"""),
    md("## 5. Package the results"),
    code("""
for p in procs: p.terminate()
shutil.copy(f"{WORK}/eval/reports/judge-validation.md", "/kaggle/working/reports/") if os.path.exists(f"{WORK}/eval/reports/judge-validation.md") else None
!cp /kaggle/working/run_*.log /kaggle/working/ollama_gpu*.log /kaggle/working/reports/ 2>/dev/null; cd /kaggle/working && zip -qr phase1-baseline-results.zip reports runs && ls -la phase1-baseline-results.zip
print("total minutes:", round((time.time()-T0)/60, 1))
"""),
]


def build_notebook() -> Path:
    nb = {
        "cells": CELLS,
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
            "language_info": {"name": "python"},
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    out = ROOT / "notebooks" / "kaggle_baseline.ipynb"
    out.write_text(json.dumps(nb, indent=1), encoding="utf-8")
    return out


if __name__ == "__main__":
    print("bundle:", build_bundle())
    print("notebook:", build_notebook())
