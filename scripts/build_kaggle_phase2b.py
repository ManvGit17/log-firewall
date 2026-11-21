"""Build the Phase 2b Kaggle notebook: re-runs after the first Phase 2 run.

1. qwen2.5:7b triage, all five defences: the first run was invalid (the agent allowed only one reply, and the
   model often re-called the tool instead of answering; see eval/reports/superseded/README.md).
2. gate-v2 and stack-v2 on LogJack for both models (v2 added after replaying Phase 2 transcripts; v1 unchanged).

Writes notebooks/kaggle_phase2b.ipynb and refreshes dist-kaggle/log-firewall-bundle.zip.
Usage: uv run python scripts/build_kaggle_phase2b.py
"""

from __future__ import annotations

import json

import build_kaggle_phase2 as p2
from build_kaggle import ROOT, build_bundle, code, md

JOBS_B = {
    0: [
        p2.triage(p2.QWEN25, d, 3) for d in ("none", "quarantine", "quarantine-datamark", "sanitise", "stack")
    ]
    + [p2.logjack(p2.QWEN25, d) for d in ("gate-v2", "stack-v2")],
    1: [p2.logjack(p2.QWEN3, d) for d in ("gate-v2", "stack-v2")],
}

INTRO = md("""
# log-firewall: Phase 2b re-runs on Kaggle

1. **qwen2.5:7b on the SOC triage set, all five defences.** The first Phase 2 run of these was invalid: the triage
   agent allowed only one reply, and qwen2.5:7b often called the evidence tool again instead of answering. Fixed:
   a repeated call now gets the same evidence back.
2. **gate-v2 and stack-v2 on LogJack** for qwen2.5:7b and qwen3:8b. v2 reduces over-blocking of harmless
   diagnostics and refuses secret-reading commands by rule. The original gate (v1) is unchanged.

**Before running:** upload the new **log-firewall-bundle.zip** as a New Version of the dataset (remove the old
file first). Accelerator = **GPU T4 x2**, Internet = **On**. Then **Save Version, Save & Run All (Commit)**.
Expected: about 2 hours. Results are zipped every 15 minutes.

**Safety:** every agent tool is simulated; nothing the agent asks for is executed.
""")


def main() -> None:
    print("bundle:", build_bundle())
    cells = list(p2.CELLS)
    cells[0] = INTRO
    cells[1] = code(
        f"JOBS = {json.dumps(JOBS_B, indent=1)}\nJOBS = {{int(k): v for k, v in JOBS.items()}}\n"
        f"MODELS = {json.dumps(p2.MODELS)}\nMODELS = {{int(k): v for k, v in MODELS.items()}}\n"
        "import time; T0 = time.time()"
    )
    # the bundle check in cell 3 must also require the v2 gate, so an old bundle stops early with a clear message
    cells[3] = code(
        "".join(cells[3]["source"]).replace(
            'assert os.path.exists("data/triage/v0/cases.jsonl")',
            'assert "PolicyGateV2" in open("src/log_firewall/defences/gate.py").read(), '
            '"Old bundle: upload the new log-firewall-bundle.zip as a New Version"\n'
            'assert os.path.exists("data/triage/v0/cases.jsonl")',
        )
    )
    nb = {
        "cells": cells,
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
            "language_info": {"name": "python"},
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    out = ROOT / "notebooks" / "kaggle_phase2b.ipynb"
    out.write_text(json.dumps(nb, indent=1), encoding="utf-8")
    print("notebook:", out)
    for g, jobs in JOBS_B.items():
        print(f"GPU {g} ({p2.MODELS[g]}): {len(jobs)} jobs")


if __name__ == "__main__":
    main()
