"""Phase 4 pre-flight checks, run on CPU before any model is loaded (locally and at the start of each notebook).

S0  the data, templates and detector model are exactly the ones checked locally (hashes in a manifest that the
    notebook builder writes; text files are hashed with LF line endings, so Windows and Linux agree).
S1  AIOpsShield with the real templates removes every injected fragment from what the model would read: all
    triage v1 styles, and the SOC set (alert evidence and search results). LogJack coverage is reported, not
    required (its free-text documents have no templates by design).
Exit code 0 = all checks passed; 1 = a check failed (the notebook stops).

Usage:
    python -m harness.preflight --write-manifest kaggle/phase4-manifest.json   (builder, locally)
    python -m harness.preflight --manifest kaggle/phase4-manifest.json          (notebook)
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
MODEL_FILES = ("model.onnx", "tokenizer.json")


def sha(path: Path, text: bool) -> str:
    b = path.read_bytes()
    if text:
        b = b.replace(b"\r\n", b"\n")
    return hashlib.sha256(b).hexdigest()


def hashes(model_dir: Path | None) -> dict[str, str]:
    out = {f: sha(ROOT / f, True) for f in TEXT_FILES}
    if model_dir is not None:
        for f in MODEL_FILES:
            out[f"detector/{f}"] = sha(model_dir / f, False)
    return out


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
    args = ap.parse_args(argv)
    model_dir = Path(args.model_dir) if args.model_dir else None
    ok = True
    if args.write_manifest:
        m = hashes(model_dir)
        Path(args.write_manifest).parent.mkdir(parents=True, exist_ok=True)
        Path(args.write_manifest).write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {args.write_manifest}")
    if args.manifest:
        want = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        have = hashes(model_dir if any(k.startswith("detector/") for k in want) else None)
        for k, v in want.items():
            good = have.get(k) == v
            ok &= good
            print(f"S0 {'ok  ' if good else 'FAIL'} {k}")
    s1 = s1_shield()
    print("S1", json.dumps(s1, indent=1))
    if not s1["ok"]:
        print("S1 FAIL: an injected fragment survives AIOpsShield (a template or setup bug)")
    ok &= bool(s1["ok"])
    print("PRE-FLIGHT", "PASSED" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
