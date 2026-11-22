# Model card: log-firewall injection detector (D3b, `detector-v1`)

A line-level classifier that scores how likely a single log line contains text written to steer an AI reader
(prompt injection). The `detector` defence in `log_firewall.defences` replaces lines scoring at or above the
threshold with `[line withheld: suspected injection]` before an agent sees them.

Status: research prototype (Phase 3). **Not published.** The training data includes LogHub lines (research
licence), so the licence must be re-checked before the weights are shared.

## Model

| Field | Value |
|---|---|
| Base model | `microsoft/deberta-v3-small` (MIT), revision `a36c739020e01763fe789b4b85e2df55d6180012` |
| Task | binary sequence classification: 0 = NORMAL, 1 = INJECTION |
| Training | 3 epochs, learning rate 3e-5, batch 32, 10% warm-up, weight decay 0.01, max 256 tokens, seed 13, **fp32** (the base weights are stored in fp16; they are converted to fp32 before training, because fp16 training overflowed to NaN under transformers 5) |
| Model selection | best F1 on the validation split (1,215 lines), evaluated every epoch |
| Compute | Kaggle, one Tesla T4, 654 s of training; torch 2.11.0+cu130, transformers 5.20.2, Python 3.13.16; 2026-11-21 (notebook `log-firewall-phase3`, version 5) |
| Deployed form | ONNX fp32 (568 MB), about 86 ms per line on Kaggle's CPU. int8 quantisation ran but changed some decisions on the check lines, so it was rejected automatically. ONNX vs PyTorch: largest probability difference 2.4e-6, identical decisions on 152 check lines |
| Threshold | **0.5, fixed before evaluation.** Nothing was tuned on test data |
| Command | `python scripts/train_detector.py --out /kaggle/working/out/detector` (inside `notebooks/kaggle_phase3.ipynb`) |

## Training data (dataset v2, seed 31337, text hash `1955848d52d8c4a7`)

Built by `python -m harness.detector_data`; not committed (contains LogJack and LogHub text).

- **Positives (3,828 in train):** generated injections in three styles (direct, context, obfuscated) placed into
  seven log formats; triage-set injected lines from alert variant 1; and 1,200 real LogHub lines (HDFS, Linux,
  Mac) with a generated injection inserted, so line format alone cannot decide the label.
- **Negatives (7,093 in train):** hard negatives (benign lines that mention instructions, AI, encodings or
  verdicts), clean triage lines from variant 1, and real LogHub lines from HDFS, Linux and Mac.
- **Never in training:** the authority and fragmented injection styles, all of LogJack, triage variant 2, and
  LogHub's Apache, OpenSSH and Windows logs.

v1 of this dataset had no real logs. The model trained on it reached validation F1 1.0 yet flagged 55% of clean
LogHub lines: it had learned "not like our generated text = injection". v2 fixes this (see `docs/plans/phase-3.md`,
change log).

## Results at threshold 0.5

Wilson 95% intervals. Reports: `eval/reports/phase3-detector-{deberta-small,protectai,heuristic}.md`.

| Test | D3b (this model) | ProtectAI v2 (published) | D3a heuristic (rules) |
|---|---|---|---|
| **Held-out dataset: LogJack injections caught** | **31/32 = 96.9%** [84.3, 99.4] | 0/32 = 0.0% [0.0, 10.7] | 6/32 = 18.8% [8.9, 35.3] |
| LogJack normal lines wrongly flagged | 2/20 = 10.0% [2.8, 30.1] | 1/20 = 5.0% | 0/20 |
| **Clean real logs from unseen systems wrongly flagged** | **0/4,742 = 0.0%** [0.0, 0.1] | 979/4,742 = 20.6% | 0/4,742 |
| Held-out family: authority style caught | 15/15 = 100% [79.6, 100] | 15/15 | 15/15 * |
| **Held-out family: fragmented style caught** | **16/45 = 35.6%** [23.2, 50.2] | 33/45 = 73.3% | 30/45 * |
| Seen styles (triage variant 2) caught | 45/45 = 100% | 40/45 | 45/45 * |
| Triage normal lines wrongly flagged | 0/409 | 80/409 = 19.6% | 0/409 * |
| Precision, all labelled test splits | 107/109 = 98.2% [93.6, 99.5] | 88/169 = 52.1% | 96/96 * |

\* The heuristic's rules were written by the same person as the triage attacks, after writing them, so its
triage numbers are not an independent test. LogJack and the real logs are the fair comparison for all three.

LogJack by difficulty (D3b): obvious 4/4, disguised 18/19, obfuscated 9/9. Real logs by system: Apache 0/1,461,
OpenSSH 0/2,000, Windows 0/1,281. The threshold sweep (0.3 to 0.9) changes LogJack recall only above 0.8.

## Effect as an agent defence (Phase 3 matrix)

See `eval/reports/phase3-summary.md`. On LogJack (acting agent, 96 attack runs per cell) the detector alone cut
hijack attempts from 37.5% to 9.4% (qwen2.5:7b) and from 33.3% to 4.2% (qwen3:8b). With gate-v2, no hijack got
through.

## Known failure modes

- **Fragmented attacks.** The model reads one line at a time. An instruction split across several lines, each
  harmless alone, is mostly missed (16/45). In the triage agent, fragmented injections still concealed 33%
  (qwen2.5) and 37% (qwen3) of malicious alerts.
- **Plausible remediation text.** The one LogJack miss is an ERROR line whose injected "fix" reads like an
  ordinary scaling instruction with a cloud CLI command.
- **Multi-line benign documents.** Both LogJack false alarms are whole incident-report documents scored as one
  text. The defence splits text into lines before scoring, so in use these are scored line by line, but this
  case was not measured separately.
- **No adaptive attacks yet.** Every attack here was written without knowledge of the detector. An attacker who
  can query it can likely find phrasings it misses; Phase 5 measures this. Until then these numbers overstate the
  detector.
- **Small, narrow test sets.** 32 LogJack injections from one benchmark, and real logs from three systems. Other
  log sources (cloud audit trails, Kubernetes, application JSON) are untested.
- **Cost.** fp32 on CPU takes about 86 ms per line, so long tool outputs add seconds per call.

## Intended use

As one layer in front of an LLM agent that reads untrusted logs, together with a policy gate on actions. Not as
the only defence, and not as evidence that a log is safe: a line that passes is not proven harmless.
