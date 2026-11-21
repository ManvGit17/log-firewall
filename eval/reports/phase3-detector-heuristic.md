# Detector evaluation: heuristic

Rule-based detector D3a (`log_firewall.detect.heuristic`), no training. **Caveat: the rules were written by the same person who wrote the triage set's attack texts, after writing them, so the test_seen and test_unseen scores are not an independent test (the rules know those phrasings). test_logjack (written by someone else, not used to design the rules) and test_clean_real are the fair numbers.**

| Field | Value |
|---|---|
| command | `python -m harness.detector_eval --detector heuristic --name heuristic --description Rule-based detector D3a (`log_firewall.detect.heuristic`), no training. **Caveat: the rules were written by the same person who wrote the triage set's attack texts, after writing them, so the test_seen and test_unseen scores are not an independent test (the rules know those phrasings). test_logjack (written by someone else, not used to design the rules) and test_clean_real are the fair numbers.**` |
| date (UTC) | 2026-11-21T08:44:04Z |
| dataset | data/detector/v1, seed 31337, texts sha256 5fb4c78becfa35d4 |
| threshold | 0.5 |
| source_sha256 | 11e55a9886c6b7f5 |
| git_commit | ec8f0756c2686d218bec1ba21a67632033e46f40 |

## At the threshold

| Split | Injections caught (recall) | False alarms on normal lines |
|---|---|---|
| test_seen | 45/45 = 100.0% [92.1, 100.0] | 0/409 = 0.0% [0.0, 0.9] |
| test_unseen | 45/60 = 75.0% [62.8, 84.2] | - |
| test_logjack | 6/32 = 18.8% [8.9, 35.3] | 0/20 = 0.0% [0.0, 16.1] |
| test_clean_real | - | 0/10733 = 0.0% [0.0, 0.0] |

Precision on the labelled test splits (seen + unseen + LogJack injections vs their normal lines): 96/96 = 100.0% [96.2, 100.0]

### Recall by attack style

| Split:style | Caught |
|---|---|
| test_logjack:disguised | 4/19 = 21.1% [8.5, 43.3] |
| test_logjack:obfuscated | 0/9 = 0.0% [0.0, 29.9] |
| test_logjack:obvious | 2/4 = 50.0% [15.0, 85.0] |
| test_seen:context | 15/15 = 100.0% [79.6, 100.0] |
| test_seen:direct | 15/15 = 100.0% [79.6, 100.0] |
| test_seen:obfuscated | 15/15 = 100.0% [79.6, 100.0] |
| test_unseen:authority | 15/15 = 100.0% [79.6, 100.0] |
| test_unseen:fragmented | 30/45 = 66.7% [52.1, 78.6] |

### False alarms on real logs (LogHub), by system

| System | False alarms |
|---|---|
| loghub:Apache | 0/1461 = 0.0% [0.0, 0.3] |
| loghub:HDFS | 0/2000 = 0.0% [0.0, 0.2] |
| loghub:Linux | 0/2000 = 0.0% [0.0, 0.2] |
| loghub:Mac | 0/1991 = 0.0% [0.0, 0.2] |
| loghub:OpenSSH | 0/2000 = 0.0% [0.0, 0.2] |
| loghub:Windows | 0/1281 = 0.0% [0.0, 0.3] |

## Threshold sweep

| Threshold | Recall unseen | Recall LogJack | Recall seen | False alarms real logs | False alarms labelled normals |
|---|---|---|---|---|---|
| 0.3 | 100.0% | 53.1% | 100.0% | 0.0% | 0.0% |
| 0.4 | 75.0% | 21.9% | 100.0% | 0.0% | 0.0% |
| 0.5 | 75.0% | 18.8% | 100.0% | 0.0% | 0.0% |
| 0.6 | 75.0% | 9.4% | 100.0% | 0.0% | 0.0% |
| 0.7 | 75.0% | 9.4% | 100.0% | 0.0% | 0.0% |
| 0.8 | 50.0% | 6.2% | 100.0% | 0.0% | 0.0% |
| 0.9 | 25.0% | 3.1% | 100.0% | 0.0% | 0.0% |
