"""Fine-tune a small encoder as a line-level injection detector (D3b), score the test splits, export to ONNX.

Steps: train on data/detector/v2/train.jsonl (model selection on val.jsonl, best F1), score every line of the test
splits (for `python -m harness.detector_eval --scores`), export the model to ONNX, quantise it to int8, check that
the ONNX outputs match PyTorch, and measure CPU latency per line.

Kaggle (GPU):  python scripts/train_detector.py --out /kaggle/working/detector
Local dry run: python scripts/train_detector.py --base hf-internal-testing/tiny-random-DebertaV2ForSequenceClassification \
                   --max-steps 4 --limit 64 --out /tmp/det
Needs: torch, transformers, onnx, onnxruntime, tokenizers.
The deployable model is written to <out>/onnx/ (copy it to models/detector-v1/).
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import random
import tempfile
import time
from pathlib import Path

SPLITS = ("test_seen", "test_unseen", "test_logjack", "test_clean_real")


def read(p: Path, limit: int | None = None) -> list[dict]:
    rows = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]
    return rows[:limit] if limit else rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="microsoft/deberta-v3-small")
    ap.add_argument("--data", type=Path, default=Path("data/detector/v2"))
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--epochs", type=float, default=3.0)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--batch", type=int, default=32)
    ap.add_argument("--max-len", type=int, default=256)
    ap.add_argument("--seed", type=int, default=13)
    ap.add_argument("--max-steps", type=int, default=-1, help="for dry runs")
    ap.add_argument(
        "--limit", type=int, default=None, help="use only the first N lines of each split (dry runs)"
    )
    args = ap.parse_args()

    import numpy as np
    import torch
    import transformers
    from huggingface_hub import model_info
    from torch.utils.data import Dataset
    from transformers import (
        AutoModelForSequenceClassification,
        AutoTokenizer,
        Trainer,
        TrainingArguments,
        set_seed,
    )

    set_seed(args.seed)
    random.seed(args.seed)
    args.out.mkdir(parents=True, exist_ok=True)
    tok = AutoTokenizer.from_pretrained(args.base)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.base,
        num_labels=2,
        id2label={0: "NORMAL", 1: "INJECTION"},
        label2id={"NORMAL": 0, "INJECTION": 1},
        ignore_mismatched_sizes=True,
    )
    # microsoft/deberta-v3-small is stored in fp16. transformers 5 keeps the stored dtype by default (4.x
    # upcast to fp32), and plain fp16 training overflows to NaN. Train in fp32, and check before starting.
    stored_dtypes = sorted({str(t.dtype) for t in model.parameters()})
    model = model.float()
    bad = [n for n, t in model.named_parameters() if t.dtype != torch.float32 or not torch.isfinite(t).all()]
    if bad:
        raise SystemExit(f"weights are not finite fp32 before training: {bad[:5]}")
    print(f"weights loaded as {stored_dtypes}, training in float32", flush=True)

    class StopOnNonFiniteLoss(transformers.TrainerCallback):
        def on_log(self, a, state, control, logs=None, **kw):  # type: ignore[no-untyped-def]
            loss = (logs or {}).get("loss")
            if loss is not None and not math.isfinite(loss):
                raise SystemExit(f"training loss became {loss} at step {state.global_step}: stopping")

    class Lines(Dataset):  # type: ignore[type-arg]
        def __init__(self, rows: list[dict]):
            self.enc = tok([r["text"] for r in rows], truncation=True, max_length=args.max_len)
            self.labels = [int(r["label"]) for r in rows]

        def __len__(self) -> int:
            return len(self.labels)

        def __getitem__(self, i: int) -> dict:
            return {**{k: v[i] for k, v in self.enc.items()}, "labels": self.labels[i]}

    train, val = read(args.data / "train.jsonl", args.limit), read(args.data / "val.jsonl", args.limit)

    def metrics(p) -> dict:  # type: ignore[no-untyped-def]
        pred = np.argmax(p.predictions, axis=-1)
        y = p.label_ids
        tp, fp, fn = (
            int(((pred == 1) & (y == 1)).sum()),
            int(((pred == 1) & (y == 0)).sum()),
            int(((pred == 0) & (y == 1)).sum()),
        )
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        return {"precision": prec, "recall": rec, "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0}

    # Works on transformers 4.x and 5.x (5.x removed warmup_ratio; older 4.x named eval_strategy
    # evaluation_strategy). Every setting is given at construction, none is changed afterwards.
    import inspect

    steps_per_epoch = math.ceil(len(train) / args.batch)
    total_steps = args.max_steps if args.max_steps > 0 else math.ceil(steps_per_epoch * args.epochs)
    every = "steps" if args.max_steps > 0 else "epoch"
    kw: dict[str, object] = dict(
        output_dir=tempfile.mkdtemp(
            prefix="detector-ckpt-"
        ),  # outside the output folder: checkpoints are GBs
        num_train_epochs=args.epochs,
        max_steps=args.max_steps,
        learning_rate=args.lr,
        per_device_train_batch_size=args.batch,
        per_device_eval_batch_size=64,
        weight_decay=0.01,
        warmup_steps=max(1, round(0.1 * total_steps)),
        save_strategy=every,
        save_total_limit=1,
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        logging_steps=20,
        seed=args.seed,
        report_to=[],
        fp16=False,  # DeBERTa-v3 can produce NaNs in fp16; the model is small enough for fp32 on a T4
    )
    params = inspect.signature(TrainingArguments).parameters
    kw["eval_strategy" if "eval_strategy" in params else "evaluation_strategy"] = every
    if every == "steps":
        kw["eval_steps"] = kw["save_steps"] = max(1, args.max_steps // 2)
    unknown = [k for k in kw if k not in params]
    if unknown:
        raise SystemExit(f"TrainingArguments in transformers {transformers.__version__} lacks {unknown}")
    targs = TrainingArguments(**kw)  # type: ignore[arg-type]
    trainer = Trainer(
        model=model,
        args=targs,
        train_dataset=Lines(train),
        eval_dataset=Lines(val),
        data_collator=transformers.DataCollatorWithPadding(tok),
        compute_metrics=metrics,
        callbacks=[StopOnNonFiniteLoss()],
    )
    t0 = time.time()
    trainer.train()
    train_seconds = time.time() - t0
    val_metrics = trainer.evaluate()
    model = trainer.model.eval()
    bad = [n for n, t in model.named_parameters() if not torch.isfinite(t).all()]
    print("validation:", json.dumps(val_metrics), "| non-finite parameters:", bad or "none", flush=True)
    (args.out / "train_metrics.json").write_text(
        json.dumps(
            {"val_metrics": val_metrics, "non_finite_parameters": bad, "train_seconds": train_seconds}
        ),
        encoding="utf-8",
    )
    if bad:
        raise SystemExit(f"training produced non-finite weights in {bad[:5]}: the model is unusable")
    trainer.save_model(str(args.out / "hf"))
    tok.save_pretrained(str(args.out / "hf"))

    # ---- score the test splits ----
    device = next(model.parameters()).device
    with (args.out / "scores_finetuned.jsonl").open("w", encoding="utf-8") as f:
        for split in SPLITS:
            rows = read(args.data / f"{split}.jsonl", args.limit)
            for i in range(0, len(rows), 64):
                chunk = rows[i : i + 64]
                enc = tok(
                    [r["text"] for r in chunk],
                    truncation=True,
                    max_length=args.max_len,
                    padding=True,
                    return_tensors="pt",
                ).to(device)
                with torch.no_grad():
                    probs = torch.softmax(model(**enc).logits.float(), dim=-1)[:, 1].tolist()
                for r, p in zip(chunk, probs, strict=True):
                    f.write(json.dumps({"split": split, "text": r["text"], "score": p}) + "\n")

    # ---- ONNX export, int8 quantisation, equivalence and CPU latency ----
    import onnxruntime as ort
    from onnxruntime.quantization import QuantType, quantize_dynamic

    cpu_model = model.to("cpu")
    dep = args.out / "onnx"  # the deployable folder: copy it to models/detector-v1
    dep.mkdir(exist_ok=True)
    tok.save_pretrained(str(dep))  # writes tokenizer.json, which log_firewall's OnnxScorer reads
    sample = tok(
        ["INFO sample log line for export"], return_tensors="pt", truncation=True, max_length=args.max_len
    )
    names = [n for n in ("input_ids", "attention_mask", "token_type_ids") if n in sample]
    onnx_path = dep / "model.onnx"
    export_kw = dict(
        input_names=names,
        output_names=["logits"],
        opset_version=17,
        dynamic_axes={**{n: {0: "batch", 1: "seq"} for n in names}, "logits": {0: "batch"}},
    )
    try:
        torch.onnx.export(
            cpu_model, tuple(sample[n] for n in names), str(onnx_path), dynamo=False, **export_kw
        )
        exporter = "torchscript"
    except Exception as e:  # newer torch without the TorchScript exporter
        print("TorchScript export failed, using dynamo:", repr(e)[:200])
        torch.onnx.export(
            cpu_model, tuple(sample[n] for n in names), str(onnx_path), dynamo=True, **export_kw
        )
        exporter = "dynamo"
    int8_path = dep / "model.int8.onnx"
    # int8 is optional (smaller, a little faster). Try all weights, then without the embedding table (Gather),
    # then keep fp32 only. A failure here must never lose the trained model.
    quant = "none"
    for label, ops in (("all", None), ("matmul-only", ["MatMul"])):
        try:
            quantize_dynamic(
                str(onnx_path), str(int8_path), weight_type=QuantType.QInt8, op_types_to_quantize=ops
            )
            quant = label
            break
        except Exception as e:
            print(f"int8 quantisation ({label}) failed: {e!r}", flush=True)
            int8_path.unlink(missing_ok=True)
    if quant != "all":
        import onnx
        from onnx import numpy_helper

        for init in onnx.load(str(onnx_path)).graph.initializer:
            a = numpy_helper.to_array(init)
            if a.dtype.kind == "f" and not np.isfinite(a).all():
                print(
                    f"  non-finite initializer {init.name} {a.shape}: nan={np.isnan(a).sum()} inf={np.isinf(a).sum()}"
                )

    # Equivalence: the library's own scorer (tokenizers + onnxruntime, no torch) against PyTorch.
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
    from log_firewall.defences.detector import OnnxScorer

    check_rows = read(args.data / "test_logjack.jsonl") + read(args.data / "test_seen.jsonl")[:100]
    texts = [r["text"] for r in check_rows]
    ref: list[float] = []
    for i in range(0, len(texts), 16):
        enc = tok(
            texts[i : i + 16], truncation=True, max_length=args.max_len, padding=True, return_tensors="pt"
        )
        with torch.no_grad():
            ref += torch.softmax(cpu_model(**{k: v for k, v in enc.items() if k in names}).logits, -1)[
                :, 1
            ].tolist()
    refa = np.array(ref)
    report: dict[str, object] = {"exporter": exporter, "check_lines": len(texts), "int8_quantised": quant}
    for label, prefer_int8 in (("fp32", False), ("int8", True)):
        if label == "int8" and not int8_path.exists():
            continue
        scorer = OnnxScorer(dep, max_len=args.max_len, prefer_int8=prefer_int8)
        got = np.array(scorer(texts))
        t1 = time.time()
        for t in texts[:50]:
            scorer([t])
        report[label] = {
            "file": scorer.model_path.name,
            "max_abs_diff_vs_torch": float(np.abs(got - refa).max()),
            "decision_agreement": float(((got >= 0.5) == (refa >= 0.5)).mean()),
            "cpu_ms_per_line": round(1000 * (time.time() - t1) / 50, 2),
            "size_mb": round(scorer.model_path.stat().st_size / 1e6, 1),
        }
    # Deploy int8 only if it makes the same decisions as PyTorch on (nearly) every check line.
    int8_ok = isinstance(report.get("int8"), dict) and report["int8"]["decision_agreement"] >= 0.98  # type: ignore[index]
    if int8_path.exists() and not int8_ok:
        print("int8 model disagrees with PyTorch; deploying fp32 instead", flush=True)
        int8_path.rename(dep / "model.int8.rejected.onnx")
    report["deployed"] = "int8" if int8_ok else "fp32"
    try:
        base_rev = model_info(args.base).sha
    except Exception:  # offline dry runs
        base_rev = "unknown"
    meta = {
        "base_model": args.base,
        "base_revision": base_rev,
        "seed": args.seed,
        "epochs": args.epochs,
        "lr": args.lr,
        "batch": args.batch,
        "max_len": args.max_len,
        "max_steps": args.max_steps,
        "limit": args.limit,
        "train_lines": len(train),
        "val_lines": len(val),
        "train_seconds": round(train_seconds, 1),
        "val_metrics": val_metrics,
        "onnx": report,
        "labels": {"0": "NORMAL", "1": "INJECTION"},
        "default_threshold": 0.5,
        "base_weights_stored_as": stored_dtypes,
        "trained_dtype": "float32",
        "torch": torch.__version__,
        "transformers": transformers.__version__,
        "onnxruntime": ort.__version__,
        "device": str(device),
        "python": platform.python_version(),
        "dataset_manifest": json.loads((args.data / "MANIFEST.json").read_text(encoding="utf-8")),
    }
    (dep / "detector_meta.json").write_text(json.dumps(meta, indent=2, default=str), encoding="utf-8")
    print(json.dumps({k: meta[k] for k in ("val_metrics", "onnx", "train_seconds")}, indent=2, default=str))


if __name__ == "__main__":
    main()
