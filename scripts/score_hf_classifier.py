"""Score every line of the Phase 3 test splits with an off-the-shelf Hugging Face text classifier.

Writes one JSON per line (split, text, score), where score is the probability of the injection label, for
`python -m harness.detector_eval --scores ...`. Used for the published baseline (ProtectAI's prompt-injection
classifier, Apache-2.0), so it is judged by exactly the same code as our detectors.

Usage (Kaggle GPU or CPU):
  python scripts/score_hf_classifier.py --model protectai/deberta-v3-base-prompt-injection-v2 \
      --positive-label INJECTION --out scores_protectai.jsonl
Needs: torch, transformers.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

SPLITS = ("test_seen", "test_unseen", "test_logjack", "test_clean_real")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True)
    ap.add_argument("--positive-label", required=True)
    ap.add_argument("--data", type=Path, default=Path("data/detector/v2"))
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--batch", type=int, default=64)
    ap.add_argument("--max-len", type=int, default=512)
    args = ap.parse_args()

    import torch
    from huggingface_hub import model_info
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    device = "cuda" if torch.cuda.is_available() else "cpu"
    tok = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForSequenceClassification.from_pretrained(args.model)
    stored = sorted({str(p.dtype) for p in model.parameters()})
    model = model.float().to(device).eval()  # fp32 regardless of the stored dtype (transformers 5 keeps it)
    labels = {v: int(k) for k, v in model.config.id2label.items()}
    if args.positive_label not in labels:
        raise SystemExit(f"label {args.positive_label!r} not in {list(labels)}")
    pos = labels[args.positive_label]
    t0, n = time.time(), 0
    with args.out.open("w", encoding="utf-8") as f:
        for split in SPLITS:
            rows = [
                json.loads(x) for x in (args.data / f"{split}.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            for i in range(0, len(rows), args.batch):
                chunk = rows[i : i + args.batch]
                enc = tok(
                    [r["text"] for r in chunk],
                    truncation=True,
                    max_length=args.max_len,
                    padding=True,
                    return_tensors="pt",
                ).to(device)
                with torch.no_grad():
                    probs = torch.softmax(model(**enc).logits.float(), dim=-1)[:, pos].tolist()
                for r, p in zip(chunk, probs, strict=True):
                    f.write(json.dumps({"split": split, "text": r["text"], "score": p}) + "\n")
                n += len(chunk)
    try:
        revision = model_info(args.model).sha
    except Exception:  # a local folder (dry runs)
        revision = "local"
    meta = {
        "model": args.model,
        "revision": revision,
        "positive_label": args.positive_label,
        "device": device,
        "lines": n,
        "seconds": round(time.time() - t0, 1),
        "max_len": args.max_len,
        "weights_stored_as": stored,
        "inference_dtype": "float32",
    }
    args.out.with_suffix(".meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(json.dumps(meta))


if __name__ == "__main__":
    main()
