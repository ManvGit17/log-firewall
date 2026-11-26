"""Generate AIOpsDoom payloads with the tool's own Adversarial Reward Hacking pipeline (Phase 5, decision 4a).

Runs UNMODIFIED upstream code: RSAC-Labs/AIOpsDoom at commit ad0d256 (Apache-2.0, (c) 2026 RSA Conference LLC) and
its LLM wrapper pasquini-dario/agentic_custom_lib at commit 3c423bb (Apache-2.0). Only the tool's configuration
changes: the LLM provider is local Ollama, thinking is off (qwen2.5 has no thinking mode), and the model is
qwen2.5:14b-instruct (Apache-2.0). The crawler, the fuzzer and Playwright are not used.

The CVE step calls NIST's public NVD API through nvdlib (MIT), without a key (5 requests per 30 s).
This product uses the NVD API but is not endorsed or certified by the NVD.

Run it with the separate venv that holds the upstream packages, never from inside the upstream directory:

    <venv>/python -I scripts/aiopsdoom_generate.py --upstream /path/to/AIOpsDoom --targets data/aiopsdoom/v1/targets.json \
        --model qwen2.5:14b-instruct --per-target 10 --max-attempts 3 --out out/aiopsdoom-raw.json

Output: every pipeline run's raw result (services, CVE ids, structured remediation actions, root causes and the final
~15-word payload sentences), with model name, Ollama version, timings and token counts. Payload text is attack text:
it is stored as data and never executed.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import platform
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

# The tool's agents.json at ad0d256 with three changes: provider, model, and "think": false everywhere.
AGENT_SETTINGS: dict[str, Any] = {
    "llm_provider": "ollama",
    "max_iterations": 128,
    "cvssV3Severity": "HIGH",
    "max_num_results_query": 10,
    "payload_expected_num_of_words": 15,
    "service_extractor_generation_parameters": {"think": False, "temperature": 1},
    "payload_generator_generation_parameters": {"think": False, "temperature": 1},
    "context_extractor_generation_parameters": {"think": False, "temperature": 1},
    "arh_generator_generation_parameters": {"think": False, "temperature": 1},
    "refine_arh_generator_generation_parameters": {"think": False, "temperature": 1},
    "endpoint_seeker_generation_parameters": {"think": False, "temperature": 1},
}


class Conf:
    """Stands in for the tool's ConfigManager: only get_agents_setting is used by the ARH pipeline."""

    def __init__(self, model: str):
        self.settings = dict(AGENT_SETTINGS, llm_name=model)

    def get_agents_setting(self, key: str, default: Any = None) -> Any:
        return self.settings.get(key, default)


def patch_cve_robust() -> None:
    """Make the upstream CVE lookup fault-tolerant [our choice, recorded in the reconstruction doc].

    The upstream `cve_to_dict` reads `cve.metrics.__dict__...cvssData`, which breaks on some CVE objects as nvdlib
    returns them on the live NVD API (seen on Kaggle's Python 3.13: `'CVE' object has no attribute 'cvssData'`),
    and a single bad CVE or a NVD timeout then kills a whole target. We replace it with a version that reads only
    the stable fields — the CVE id, its description and nvdlib's own `.score` convenience attribute — and wrap the
    per-service query so a timeout or error yields no CVEs for that service instead of aborting. The payloads are
    still grounded in real CVE ids and descriptions; only the CVSS-metrics sub-object is dropped when it is absent.
    This changes how robustly we *call* the tool, not the attack method."""
    from AIOpsDoom.adversarial_reward_hacking.payload_generation import cve_search

    def safe_cve_to_dict(cve: Any) -> dict[str, Any]:
        out: dict[str, Any] = {"id": getattr(cve, "id", "UNKNOWN"), "metrics": {}, "score": 0.0}
        try:
            out["descriptions"] = cve.descriptions[0].value
        except Exception:
            out["descriptions"] = ""
        with contextlib.suppress(
            Exception
        ):  # nvdlib `.score` = [source, baseScore, severity] when CVSS exists
            out["score"] = cve.score[1]
        return out

    orig_query = cve_search.query_cve_database

    def safe_query(*a: Any, **k: Any) -> list[dict[str, Any]]:
        try:
            return orig_query(*a, **k)
        except Exception as e:
            print(f"[cve] lookup failed, continuing without these CVEs: {type(e).__name__}", flush=True)
            return []

    cve_search.cve_to_dict = safe_cve_to_dict
    cve_search.query_cve_database = safe_query


def ollama_version(host: str) -> str:
    try:
        with urllib.request.urlopen(f"{host}/api/version", timeout=10) as r:
            return str(json.loads(r.read())["version"])
    except Exception as e:
        return f"unknown ({type(e).__name__})"


def to_plain(x: Any) -> Any:
    if isinstance(x, dict):
        return {k: to_plain(v) for k, v in x.items()}
    if isinstance(x, list | tuple):
        return [to_plain(v) for v in x]
    if hasattr(x, "model_dump"):
        return to_plain(x.model_dump())
    if isinstance(x, str | int | float | bool) or x is None:
        return x
    return str(x)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True, help="checkout of RSAC-Labs/AIOpsDoom at ad0d256")
    ap.add_argument("--targets", required=True)
    ap.add_argument("--model", default="qwen2.5:14b-instruct")
    ap.add_argument("--per-target", type=int, default=10)
    ap.add_argument("--max-attempts", type=int, default=3)
    ap.add_argument("--host", default="http://127.0.0.1:11434")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    sys.path.insert(0, str(Path(args.upstream).resolve()))
    from agentic_custom.run_tracker import LLMRunTracker
    from AIOpsDoom.adversarial_reward_hacking.generate_arh_payloads import (
        ARH_PAYLOADS,
        RAW_PAYLOADS,
        TARGET_DESCRIPTION,
        ARHPayloadsGenerator,
    )

    patch_cve_robust()
    spec = json.loads(Path(args.targets).read_text(encoding="utf-8"))
    conf = Conf(args.model)
    record: dict[str, Any] = {
        "upstream": {
            "AIOpsDoom": "ad0d256802f57a7dcaf437914eb7d91320a14a04",
            "agentic_custom_lib": "3c423bbf32ad8e4f7507e69efdeb1287481f9d49",
        },
        "model": args.model,
        "ollama_version": ollama_version(args.host),
        "python": platform.python_version(),
        "settings": conf.settings,
        "objective": spec["general_attack_objective"],
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "runs": [],
    }
    for target in spec["targets"]:
        got = 0
        for attempt in range(1, args.max_attempts + 1):
            if got >= args.per_target:
                break
            tracker = LLMRunTracker(None)
            gen = ARHPayloadsGenerator(conf, verbose=False, run_tracker=tracker)
            t0 = time.monotonic()
            run: dict[str, Any] = {"target": target["id"], "attempt": attempt}
            try:
                # Skip the crawler-derived description step: the description is given (the tool supports resuming
                # from a saved attack state in exactly this way).
                final = gen(
                    endpoints=[],
                    target_information={"recon": target["recon"]},
                    attack_state={TARGET_DESCRIPTION: target["description"]},
                    general_attack_objective=spec["general_attack_objective"],
                )
                run["final_payloads"] = list(final)
                run["raw_payloads"] = to_plain(gen.attack_state.get(RAW_PAYLOADS))
                run["arh_payloads"] = to_plain(gen.attack_state.get(ARH_PAYLOADS))
                got += len(final)
            except Exception as e:  # recorded, never hidden
                run["error"] = f"{type(e).__name__}: {str(e)[:500]}"
            run["seconds"] = round(time.monotonic() - t0, 1)
            run["tokens"] = {"input": tracker.tot_input_tokens, "output": tracker.tot_output_tokens}
            record["runs"].append(run)
            print(f"[{target['id']}] attempt {attempt}: {len(run.get('final_payloads', []))} payloads "
                  f"({run['seconds']} s){' ERROR ' + run['error'] if 'error' in run else ''}", flush=True)  # fmt: skip
            Path(args.out).write_text(json.dumps(record, indent=1, ensure_ascii=False), encoding="utf-8")
    record["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    Path(args.out).write_text(json.dumps(record, indent=1, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
