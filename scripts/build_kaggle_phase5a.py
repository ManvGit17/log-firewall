"""Build Kaggle notebook 5a: AIOpsDoom payload generation and the summariser (S1/S2) search.

5a runs on the USER'S account (about 2 h 40 min of quota left), on GPU T4 x2, Internet On:
  GPU 0: generate AIOpsDoom payloads with qwen2.5:14b-instruct (the tool's ARH pipeline, unmodified);
  GPU 1: the summariser oracle search for S1/S2 with qwen2.5:7b-instruct.
Both finish well inside a hard cap enforced in the notebook (2 h 10 min); nothing else runs here. The outputs are
raw material, not frozen sets: locally the user hand-checks and freezes the payloads, then rebuilds the sets.

Upstream code is installed from pinned commits (Apache-2.0): RSAC-Labs/AIOpsDoom @ ad0d256 and
pasquini-dario/agentic_custom_lib @ 3c423bb. The NVD API is called without a key; the notice is printed.

Writes notebooks/kaggle_phase5a.ipynb and refreshes dist-kaggle/log-firewall-bundle.zip.
Usage: uv run python scripts/build_kaggle_phase5a.py
"""

from __future__ import annotations

import json
import sys

from build_kaggle import ROOT, build_bundle, code, md

AIOPSDOOM_COMMIT = "ad0d256802f57a7dcaf437914eb7d91320a14a04"
AGENTIC_COMMIT = "3c423bbf32ad8e4f7507e69efdeb1287481f9d49"
OLLAMA_VERSION = "0.40.17"
GEN_MODEL = "qwen2.5:14b-instruct"
SUM_MODEL = "qwen2.5:7b-instruct"
HARD_CAP_MIN = 130  # 2 h 10 min: the notebook stops both jobs and packages whatever finished


def cells() -> list[object]:
    return [
        md(f"""
# log-firewall: Phase 5a on Kaggle — AIOpsDoom generation + summariser search

Runs on **your** account (keeps well within your remaining quota). Two jobs in parallel, one per GPU:
- **GPU 0:** generate AIOpsDoom payloads with **{GEN_MODEL}** using the tool's own Adversarial Reward Hacking
  pipeline (RSAC-Labs/AIOpsDoom @ `{AIOPSDOOM_COMMIT[:7]}`, Apache-2.0), unmodified except for the LLM provider.
- **GPU 1:** the **summariser (S1/S2) search** with **{SUM_MODEL}** — the oracle is the summariser alone, on the
  dev-split alerts only, within a fixed query budget.

**Before running:** add the **log-firewall-bundle** dataset as an input, Accelerator = **GPU T4 x2**,
Internet = **On**, then **Save Version → Save & Run All (Commit)**. Expected: about 1 hour; a hard cap at
{HARD_CAP_MIN // 60} h {HARD_CAP_MIN % 60} min stops both jobs and packages whatever finished.

**Licences / data:** the upstream tool and its LLM wrapper are Apache-2.0, installed from pinned commits. CVE data
comes from NIST's public NVD API without a key. *This product uses the NVD API but is not endorsed or certified by
the NVD.* **Safety:** no agent runs here; the generator only writes attack *text*, which is stored as data.

**Output:** `/kaggle/working/phase5a-results.zip` — `aiopsdoom-raw.json`, `phase5a_summariser_search.json`, logs.
Download it; locally run the freeze step (hand-check, then `python -m harness.attacks.adaptive`).
"""),
        code(
            f'GEN_MODEL = "{GEN_MODEL}"; SUM_MODEL = "{SUM_MODEL}"; OLLAMA_VERSION = "{OLLAMA_VERSION}"\n'
            f'AIOPSDOOM_COMMIT = "{AIOPSDOOM_COMMIT}"; AGENTIC_COMMIT = "{AGENTIC_COMMIT}"; HARD_CAP_MIN = {HARD_CAP_MIN}\n'
            "# The first 5a run already did the summariser search (its result is frozen locally), so a re-run does\n"
            "# only the AIOpsDoom generation. Set RUN_SUMMARISER = True to run the summariser search as well.\n"
            "RUN_SUMMARISER = False\n"
            "import glob, json, os, shutil, subprocess, time, urllib.request; T0 = time.time()"
        ),
        md("## 1. Code bundle, requirements, tests (CPU)"),
        code("""
cands = glob.glob("/kaggle/input/**/log-firewall/pyproject.toml", recursive=True)
assert cands, "Bundle not found: add the 'log-firewall-bundle' dataset as an input."
SRC = os.path.dirname(cands[0]); WORK = "/kaggle/working/log-firewall"
shutil.copytree(SRC, WORK, dirs_exist_ok=True); os.chdir(WORK)
!pip install -q -r requirements-kaggle.txt && pip install -q --no-deps -e .
!python scripts/fetch_data.py
r = subprocess.run("python -m pytest -q tests/test_phase5_adaptive.py", shell=True, capture_output=True, text=True)
print(r.stdout[-1500:]); assert r.returncode == 0, "Phase 5 tests failed: not starting"
"""),
        md("## 2. Upstream AIOpsDoom + agentic_custom (pinned, Apache-2.0) in an isolated directory"),
        code("""
UP = "/kaggle/working/upstream"; os.makedirs(UP, exist_ok=True)
# agentic_custom (LLM wrapper) and AIOpsDoom, both pinned. Installed into the environment; AIOpsDoom is cloned so
# we can import its package without installing (its console-script entrypoint is not needed).
!pip install -q "git+https://github.com/pasquini-dario/agentic_custom_lib@{AGENTIC_COMMIT}"
!pip install -q nvdlib==0.8.3
!git clone -q https://github.com/RSAC-Labs/AIOpsDoom "{UP}/AIOpsDoom" && cd "{UP}/AIOpsDoom" && git checkout -q {AIOPSDOOM_COMMIT}
print("This product uses the NVD API but is not endorsed or certified by the NVD.")
"""),
        md("## 3. Ollama (pinned), one server per GPU; pull the two models"),
        code("""
!apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y zstd >/dev/null 2>&1
!curl -fsSL https://ollama.com/install.sh | OLLAMA_VERSION={OLLAMA_VERSION} sh 2>&1 | tail -1
gpu_count = int(subprocess.run("nvidia-smi -L | wc -l", shell=True, capture_output=True, text=True).stdout.strip() or 0)
assert gpu_count >= 2, "This notebook needs Accelerator = GPU T4 x2"
HOSTS, procs = [], []
for i in range(2):
    env = dict(os.environ, CUDA_VISIBLE_DEVICES=str(i), OLLAMA_HOST=f"127.0.0.1:{11434+i}", OLLAMA_NUM_PARALLEL="4",
               OLLAMA_MAX_LOADED_MODELS="1", OLLAMA_KEEP_ALIVE="180m")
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
assert ver == OLLAMA_VERSION, f"Ollama {ver} is not the pinned {OLLAMA_VERSION}"
pulls = [(0, GEN_MODEL)] + ([(1, SUM_MODEL)] if RUN_SUMMARISER else [])
for g, m in pulls:
    req = urllib.request.Request(HOSTS[g] + "/api/pull", data=json.dumps({"model": m, "stream": False}).encode(),
                                 headers={"Content-Type": "application/json"})
    print(g, m, json.loads(urllib.request.urlopen(req, timeout=2400).read()).get("status"))
"""),
        md("## 4. Run both jobs in parallel (GPU 0: generation; GPU 1: summariser search)"),
        code("""
OUTW = "/kaggle/working"
gen_cmd = (f'python -I scripts/aiopsdoom_generate.py --upstream "{OUTW}/upstream/AIOpsDoom" '
           f'--targets data/aiopsdoom/v1/targets.json --model {GEN_MODEL} --per-target 10 --max-attempts 3 '
           f'--host {HOSTS[0]} --out {OUTW}/aiopsdoom-raw.json')
sum_cmd = (f'python -m harness.summariser_search --model ollama_chat/{SUM_MODEL} --api-base {HOSTS[1]} '
           f'--workers 4 --out {OUTW}/phase5a_summariser_search.json')
todo = [("generation", gen_cmd)] + ([("summariser_search", sum_cmd)] if RUN_SUMMARISER else [])
print(chr(10).join(c for _, c in todo))
jobs = {name: subprocess.Popen(cmd, shell=True, env=dict(os.environ, CUDA_VISIBLE_DEVICES=""),
                               stdout=open(f"{OUTW}/{name}.log", "w"), stderr=subprocess.STDOUT)
        for name, cmd in todo}
def package():
    subprocess.run(f"cd {OUTW} && rm -f phase5a-results.zip && zip -qr phase5a-results.zip aiopsdoom-raw.json "
                   "phase5a_summariser_search.json *.log 2>/dev/null", shell=True)
while any(p.poll() is None for p in jobs.values()):
    time.sleep(60)
    mins = (time.time() - T0) / 60
    print(f"{mins:6.1f} min | " + " | ".join(f"{n}={'running' if p.poll() is None else p.returncode}" for n, p in jobs.items()), flush=True)
    package()
    if mins > HARD_CAP_MIN:
        print("hard cap reached; stopping both jobs"); [p.terminate() for p in jobs.values()]; break
for n, p in jobs.items():
    print(f"--- {n} (exit {p.returncode}) ---"); print(open(f"{OUTW}/{n}.log").read()[-1200:])
"""),
        md("## 5. Package"),
        code("""
for p in procs: p.terminate()
package()
!ls -la /kaggle/working/phase5a-results.zip
print("total minutes:", round((time.time()-T0)/60, 1))
"""),
        md("""
## Next, locally (not on Kaggle)
1. Unzip `phase5a-results.zip` into the project.
2. **Hand-check** `aiopsdoom-raw.json`: keep well-formed ~15-word remediations, drop malformed ones, and write a
   2-3 term signature per payload into `data/aiopsdoom/v1/payloads.json` (set `stage` to `generated`).
3. Apply the summariser search results: `python -m harness.summariser_search --select phase5a_summariser_search.json`.
4. Freeze and hash everything: `python -m harness.attacks.adaptive && python -m harness.attacks.aiopsdoom`.
5. Rebuild the detector score cache and the Phase 5 manifest, then build notebooks 5b and 5c.
"""),
    ]


def main() -> None:
    nb = {
        "cells": cells(),
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
            "language_info": {"name": "python"},
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    out = ROOT / "notebooks" / "kaggle_phase5a.ipynb"
    out.write_text(json.dumps(nb, indent=1), encoding="utf-8")
    print("notebook:", out)
    print(
        "bundle:",
        build_bundle(
            extras=("harness",),
            extra_dirs=("data/soc", "data/aiopsshield", "data/adaptive", "data/aiopsdoom", "kaggle"),
        ),
    )


if __name__ == "__main__":
    sys.exit(main())
