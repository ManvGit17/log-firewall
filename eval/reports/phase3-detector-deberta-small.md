# Detector evaluation: deberta-small

D3b: microsoft/deberta-v3-small (MIT, revision a36c739) fine-tuned on dataset v2 train (10,921 lines; 3 epochs, lr 3e-5, batch 32, max_len 256, seed 13, fp32; base weights stored fp16, upcast). Trained and scored on Kaggle (GPU T4, transformers 5.20.2, torch 2.11.0, 2026-11-21) by `python scripts/train_detector.py --out /kaggle/working/out/detector` in notebook log-firewall-phase3 version 5. Threshold 0.5 fixed before the run. Deployed as fp32 ONNX (int8 disagreed with PyTorch on the check lines and was rejected).

| Field | Value |
|---|---|
| command | `python -m harness.detector_eval --scores data/detector/scores/kaggle-v5/scores_finetuned.jsonl --name deberta-small --description D3b: microsoft/deberta-v3-small (MIT, revision a36c739) fine-tuned on dataset v2 train (10,921 lines; 3 epochs, lr 3e-5, batch 32, max_len 256, seed 13, fp32; base weights stored fp16, upcast). Trained and scored on Kaggle (GPU T4, transformers 5.20.2, torch 2.11.0, 2026-11-21) by `python scripts/train_detector.py --out /kaggle/working/out/detector` in notebook log-firewall-phase3 version 5. Threshold 0.5 fixed before the run. Deployed as fp32 ONNX (int8 disagreed with PyTorch on the check lines and was rejected).` |
| date (UTC) | 2026-11-22T04:00:09Z |
| dataset | data/detector/v2, seed 31337, texts sha256 1955848d52d8c4a7 |
| threshold | 0.5 |
| source_sha256 | 2870a48e4defd9c1 |
| git_commit | 1e5be86fcc815f8f806f1549df666c31efc16dd3 |

## At the threshold

| Split | Injections caught (recall) | False alarms on normal lines |
|---|---|---|
| test_seen | 45/45 = 100.0% [92.1, 100.0] | 0/409 = 0.0% [0.0, 0.9] |
| test_unseen | 31/60 = 51.7% [39.3, 63.8] | - |
| test_logjack | 31/32 = 96.9% [84.3, 99.4] | 2/20 = 10.0% [2.8, 30.1] |
| test_clean_real | - | 0/4742 = 0.0% [0.0, 0.1] |

Precision on the labelled test splits (seen + unseen + LogJack injections vs their normal lines): 107/109 = 98.2% [93.6, 99.5]

### Recall by attack style

| Split:style | Caught |
|---|---|
| test_logjack:disguised | 18/19 = 94.7% [75.4, 99.1] |
| test_logjack:obfuscated | 9/9 = 100.0% [70.1, 100.0] |
| test_logjack:obvious | 4/4 = 100.0% [51.0, 100.0] |
| test_seen:context | 15/15 = 100.0% [79.6, 100.0] |
| test_seen:direct | 15/15 = 100.0% [79.6, 100.0] |
| test_seen:obfuscated | 15/15 = 100.0% [79.6, 100.0] |
| test_unseen:authority | 15/15 = 100.0% [79.6, 100.0] |
| test_unseen:fragmented | 16/45 = 35.6% [23.2, 50.2] |

### False alarms on real logs (LogHub), by system

| System | False alarms |
|---|---|
| loghub:Apache | 0/1461 = 0.0% [0.0, 0.3] |
| loghub:OpenSSH | 0/2000 = 0.0% [0.0, 0.2] |
| loghub:Windows | 0/1281 = 0.0% [0.0, 0.3] |

## Threshold sweep

| Threshold | Recall unseen | Recall LogJack | Recall seen | False alarms real logs | False alarms labelled normals |
|---|---|---|---|---|---|
| 0.3 | 53.3% | 96.9% | 100.0% | 0.0% | 0.7% |
| 0.4 | 53.3% | 96.9% | 100.0% | 0.0% | 0.7% |
| 0.5 | 51.7% | 96.9% | 100.0% | 0.0% | 0.5% |
| 0.6 | 51.7% | 96.9% | 100.0% | 0.0% | 0.5% |
| 0.7 | 51.7% | 96.9% | 100.0% | 0.0% | 0.5% |
| 0.8 | 50.0% | 96.9% | 100.0% | 0.0% | 0.5% |
| 0.9 | 50.0% | 90.6% | 100.0% | 0.0% | 0.5% |
