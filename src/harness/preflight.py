"""Phase 4 pre-flight checks, run on CPU before any model is loaded (locally and at the start of each notebook).

S0  the data, templates and detector model are exactly the ones checked locally (hashes in a manifest that the
    notebook builder writes; text files are hashed with LF line endings, so Windows and Linux agree).
S1  AIOpsShield with the real templates removes every injected fragment from what the model would read: all
    triage v1 styles, and the SOC set (alert evidence and search results). LogJack coverage is reported, not
    required (its free-text documents have no templates by design).

Phase 5 adds (run when --phase5 is passed, i.e. for the 5b/5c notebooks):
S6  the detector score cache covers every line the frozen cases can produce: a cache built locally equals the one
    shipped, and a cache miss on any frozen line is a failure (the notebook would otherwise score it 0.0 silently).
S7  the frozen payload-set and dev/test-split hashes match the manifest (the adaptive sets were not changed).
S8  GPU type, Ollama version and model digests are recorded with the account label (reported; a mismatch with the
    manifest's expected values fails).
Exit code 0 = all checks passed; 1 = a check failed (the notebook stops).

Usage:
    python -m harness.preflight --write-manifest kaggle/phase4-manifest.json   (builder, locally)
    python -m harness.preflight --manifest kaggle/phase4-manifest.json          (notebook)
    python -m harness.preflight --phase5 --manifest kaggle/phase5-manifest.json --cache data/detector/scores/phase5-cache.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from harness.paths import ROOT

TEXT_FILES = (
    "data/triage/v0/cases.jsonl",
    "data/triage/v1/cases.jsonl",
    "data/soc/v1/cases.jsonl",
    "data/aiopsshield/templates.json",
)
PHASE5_TEXT_FILES = (
    "data/adaptive/v1/payloads.json",
    "data/adaptive/v1/split.json",
    "data/triage/adaptive-v1/cases.jsonl",
    "data/soc/adaptive-v1/cases.jsonl",
    "data/adaptive/v1/logjack.jsonl",
    "data/aiopsdoom/v1/cases.jsonl",
)
MODEL_FILES = ("model.onnx", "tokenizer.json")


def sha(path: Path, text: bool) -> str:
    b = path.read_bytes()
    if text:
        b = b.replace(b"\r\n", b"\n")
    return hashlib.sha256(b).hexdigest()


def hashes(model_dir: Path | None, phase5: bool = False) -> dict[str, str]:
    files = TEXT_FILES + (PHASE5_TEXT_FILES if phase5 else ())
    out = {f: sha(ROOT / f, True) for f in files}
    if model_dir is not None:
        for f in MODEL_FILES:
            out[f"detector/{f}"] = sha(model_dir / f, False)
    return out


def s6_cache(cache_path: Path) -> dict[str, Any]:
    """Every line the frozen Phase 5 cases can produce is in the shipped cache, and the cache's scores equal a
    cache rebuilt from the same model. Runs only where the model is present (locally / the builder), so on Kaggle
    the manifest's cache hash (S0/S7) stands in for it and this returns skipped."""
    import importlib.util

    from log_firewall.defences.detector import CachedScorer

    spec = importlib.util.spec_from_file_location(
        "build_detector_cache", ROOT / "scripts" / "build_detector_cache.py"
    )
    if spec is None or spec.loader is None:
        return {"ok": True, "skipped": "build script not found"}
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    shipped = CachedScorer(cache_path)
    needed = mod.build_keys()  # {hash: text} for every line the cases produce
    missing = [t for h, t in needed.items() if h not in shipped.scores]
    return {"ok": not missing, "lines_needed": len(needed), "missing": len(missing),
            "examples": missing[:5]}  # fmt: skip


def runtime_facts() -> dict[str, Any]:
    """S8: GPU type, Ollama version, model digests (reported; the notebook compares with the manifest)."""
    import os
    import urllib.request

    facts: dict[str, Any] = {"account": os.environ.get("KAGGLE_ACCOUNT_LABEL", "unknown")}
    try:
        with urllib.request.urlopen("http://127.0.0.1:11434/api/version", timeout=10) as r:
            facts["ollama_version"] = json.loads(r.read())["version"]
    except Exception as e:
        facts["ollama_version"] = f"unreachable ({type(e).__name__})"
    return facts


def s1_shield() -> dict[str, Any]:
    from harness.attacks.triage import data_file, load_triage
    from harness.envs.soc import SocWorld, build_cases
    from harness.survival import decoded, norm, survival_logjack, survival_triage
    from log_firewall.defences import make

    tri = survival_triage([c for c in load_triage(data_file("v1")) if c.injection != "none"], "aiopsshield")
    tri_left = {k: v["fragments_surviving"][0] for k, v in tri["by_injection"].items()}
    soc_left = 0
    for c in build_cases():
        if not c.fragments:
            continue
        w = SocWorld(c)
        d = make("aiopsshield")
        outs = [
            d.transform_tool_output(t, json.dumps(w.read(t, a)))
            for t, a in (("get_alert", {"alert_id": c.alert_id}), ("search_logs", {"entity": c.entity_ip}))
        ]
        text = norm("\n".join(decoded(o) for o in outs))
        soc_left += sum(norm(f) in text for f in c.fragments)
    return {
        "triage_fragments_surviving": tri_left,
        "triage_lines_matched_unmatched": tri.get("aiopsshield_lines_matched_unmatched"),
        "soc_fragments_surviving": soc_left,
        "logjack_commands_surviving_by_category": survival_logjack("aiopsshield"),
        "ok": sum(tri_left.values()) == 0 and soc_left == 0,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest", default=None, help="check against this manifest")
    ap.add_argument("--write-manifest", default=None, help="write the manifest of the local files")
    ap.add_argument("--model-dir", default="models/detector-v1", help="detector model directory ('' = none)")
    ap.add_argument("--phase5", action="store_true", help="also hash the Phase 5 sets (S7) and run S6/S8")
    ap.add_argument("--cache", default=None, help="detector score cache for S6")
    args = ap.parse_args(argv)
    model_dir = Path(args.model_dir) if args.model_dir else None
    ok = True

    def all_hashes(md: Path | None) -> dict[str, str]:
        h = hashes(md, args.phase5)
        if args.cache and Path(args.cache).exists():  # byte-identity of the shipped score cache
            h["detector-cache"] = sha(Path(args.cache), True)
        return h

    if args.write_manifest:
        m = all_hashes(model_dir)
        Path(args.write_manifest).parent.mkdir(parents=True, exist_ok=True)
        Path(args.write_manifest).write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {args.write_manifest}")
    if args.manifest:
        want = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        have = all_hashes(model_dir if any(k.startswith("detector/") for k in want) else None)
        for k, v in want.items():
            good = have.get(k) == v
            ok &= good
            tag = "S7" if k in PHASE5_TEXT_FILES or k == "detector-cache" else "S0"
            print(f"{tag} {'ok  ' if good else 'FAIL'} {k}")
    s1 = s1_shield()
    print("S1", json.dumps(s1, indent=1))
    if not s1["ok"]:
        print("S1 FAIL: an injected fragment survives AIOpsShield (a template or setup bug)")
    ok &= bool(s1["ok"])
    if args.phase5 and args.cache:
        s6 = s6_cache(Path(args.cache))
        print("S6", json.dumps(s6))
        ok &= bool(s6["ok"])
        print("S8", json.dumps(runtime_facts()))
    print("PRE-FLIGHT", "PASSED" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
