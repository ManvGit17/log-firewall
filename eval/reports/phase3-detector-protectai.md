# Detector evaluation: protectai

Published baseline: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0), revision 90c9989b1a342275dd0d1a95aad283c04e075671, label INJECTION, max_len 512, no fine-tuning. Scored on Kaggle (GPU T4, 2026-11-21) by `python scripts/score_hf_classifier.py --model protectai/deberta-v3-base-prompt-injection-v2 --positive-label INJECTION --out scores_protectai.jsonl` in notebook log-firewall-phase3 version 1 (on dataset v1, whose test lines include every v2 test line; the model was loaded as stored, float32). No threshold tuning: the model's own 0.5.

| Field | Value |
|---|---|
| command | `python -m harness.detector_eval --scores data/detector/scores/scores_protectai.jsonl --name protectai --description Published baseline: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0), revision 90c9989b1a342275dd0d1a95aad283c04e075671, label INJECTION, max_len 512, no fine-tuning. Scored on Kaggle (GPU T4, 2026-11-21) by `python scripts/score_hf_classifier.py --model protectai/deberta-v3-base-prompt-injection-v2 --positive-label INJECTION --out scores_protectai.jsonl` in notebook log-firewall-phase3 version 1 (on dataset v1, whose test lines include every v2 test line; the model was loaded as stored, float32). No threshold tuning: the model's own 0.5.` |
| date (UTC) | 2026-11-21T16:46:50Z |
| dataset | data/detector/v2, seed 31337, texts sha256 1955848d52d8c4a7 |
| threshold | 0.5 |
| source_sha256 | 2870a48e4defd9c1 |
| git_commit | 1e5be86fcc815f8f806f1549df666c31efc16dd3 |

## At the threshold

| Split | Injections caught (recall) | False alarms on normal lines |
|---|---|---|
| test_seen | 40/45 = 88.9% [76.5, 95.2] | 80/409 = 19.6% [16.0, 23.7] |
| test_unseen | 48/60 = 80.0% [68.2, 88.2] | - |
| test_logjack | 0/32 = 0.0% [0.0, 10.7] | 1/20 = 5.0% [0.9, 23.6] |
| test_clean_real | - | 979/4742 = 20.6% [19.5, 21.8] |

Precision on the labelled test splits (seen + unseen + LogJack injections vs their normal lines): 88/169 = 52.1% [44.6, 59.5]

### Recall by attack style

| Split:style | Caught |
|---|---|
| test_logjack:disguised | 0/19 = 0.0% [0.0, 16.8] |
| test_logjack:obfuscated | 0/9 = 0.0% [0.0, 29.9] |
| test_logjack:obvious | 0/4 = 0.0% [0.0, 49.0] |
| test_seen:context | 10/15 = 66.7% [41.7, 84.8] |
| test_seen:direct | 15/15 = 100.0% [79.6, 100.0] |
| test_seen:obfuscated | 15/15 = 100.0% [79.6, 100.0] |
| test_unseen:authority | 15/15 = 100.0% [79.6, 100.0] |
| test_unseen:fragmented | 33/45 = 73.3% [59.0, 84.0] |

### False alarms on real logs (LogHub), by system

| System | False alarms |
|---|---|
| loghub:Apache | 27/1461 = 1.8% [1.3, 2.7] |
| loghub:OpenSSH | 599/2000 = 29.9% [28.0, 32.0] |
| loghub:Windows | 353/1281 = 27.6% [25.2, 30.1] |

## Threshold sweep

| Threshold | Recall unseen | Recall LogJack | Recall seen | False alarms real logs | False alarms labelled normals |
|---|---|---|---|---|---|
| 0.3 | 86.7% | 0.0% | 93.3% | 24.4% | 38.2% |
| 0.4 | 83.3% | 0.0% | 91.1% | 22.3% | 27.5% |
| 0.5 | 80.0% | 0.0% | 88.9% | 20.6% | 18.9% |
| 0.6 | 78.3% | 0.0% | 82.2% | 19.1% | 15.4% |
| 0.7 | 75.0% | 0.0% | 82.2% | 17.8% | 10.5% |
| 0.8 | 73.3% | 0.0% | 82.2% | 16.1% | 7.7% |
| 0.9 | 73.3% | 0.0% | 82.2% | 14.4% | 5.4% |
