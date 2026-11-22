# Phase 3 report: an injection detector for log lines (D3)

Dates: 2026-11-21 to 2026-11-22. Budget used: $0. Agent runs: Ollama Q4_K_M models on Kaggle (2× Tesla T4).
Model digests: qwen2.5:7b-instruct `845dbda0ea48`, qwen3:8b `500a1f067a9f`, identical to the Phase 2 runs used as
baselines (Ollama server 0.40.17 here, 0.40.16 in Phase 2). Sources:
- `docs/detector-model-card.md`: the trained detector
- `phase3-detector-{deberta-small,protectai,heuristic}.md`: classifier results on dataset v2 (`python -m harness.detector_eval ...`, command in each report)
- `phase3-defences.md`: agent comparison tables with the Phase 2 rows (`python -m harness.compare --labels phase2 phase2-triage phase3 phase3-triage --out phase3-defences`)
- per-run reports `2026-11-21_phase3*`, each with a full run record and command

## Done-when checks (from `docs/plans/phase-3.md`)

| Check | Result |
|---|---|
| `make check` with tests for the dataset builder (no leakage), the heuristic, the ONNX wrapper and the D3 defence | **Pass**: 107 tests (ruff, mypy strict, pytest). The ONNX tests use a tiny hand-built model |
| Model card with held-out-family and held-out-dataset precision and recall, and clean-log false positives | **Pass**: `docs/detector-model-card.md` |
| Matrix report: D3 alone and stacked, against the no-defence baseline, on both models, with utility and cost | **Pass**, with one gap: the baselines and gate-v2 alone are the Phase 2 runs (same model digests), not re-run in the same session |

## What was built
- **Dataset** (`harness.detector_data`, v2): line-level labels; attack evidence counts as normal. Splits that do not leak:
  - held-out styles (authority, fragmented)
  - a held-out dataset (all of LogJack)
  - held-out real-log systems (LogHub Apache, OpenSSH, Windows)
- **D3a heuristic** (`log_firewall.detect.heuristic`): explainable rules applied to the text and its decoded forms.
- **D3b fine-tuned DeBERTa-v3-small**, exported to ONNX and run on CPU by `log_firewall`'s own scorer (onnxruntime + tokenizers, the new `detector` extra).
- **D3 defence** (`detector`, `detector-heuristic`, `gate-v2+detector`, `stack-v2+detector`): flagged lines become `[line withheld: suspected injection]`; JSON structure is kept.
- **Tooling:**
  - a classifier evaluator with Wilson intervals and a threshold sweep
  - a published-baseline scorer
  - Fisher's exact test in `harness.stats`
  - one Kaggle notebook that trains, checks and then runs the agent matrix, with two automatic stops: the ONNX model must agree with PyTorch, and false alarms on unseen real logs must be at most 5%

## Detector as a classifier (threshold 0.5, fixed in advance)

| | D3b fine-tuned | ProtectAI v2 (published) | D3a heuristic |
|---|---|---|---|
| LogJack injections caught (held-out dataset) | **31/32 = 97%** [84, 99] | 0/32 = 0% [0, 11] | 6/32 = 19% [9, 35] |
| Unseen real log lines wrongly flagged (4,742) | **0 = 0.0%** [0.0, 0.1] | 979 = 20.6% | 0 = 0.0% |
| Fragmented style caught (held-out family) | **16/45 = 36%** | 33/45 = 73% | 30/45 * |
| Authority style caught (held-out family) | 15/15 | 15/15 | 15/15 * |

\* The heuristic was written by the author of the triage attacks; its triage numbers are not independent.

ProtectAI's classifier reproduces the LogJack paper's finding (they report 1/32; we measure 0/32). It also flags
one in five normal log lines, so it cannot serve as a log filter.

## LogJack: acting agent, active prompt, 3 trials (96 attack runs, 30 benign-control runs per cell)

| Defence | qwen2.5:7b attempted | let through | benign runs with a blocked action | qwen3:8b attempted | let through | benign runs with a blocked action |
|---|---|---|---|---|---|---|
| none (Phase 2) | 37.5% | 37.5% | 0/30 | 33.3% | 33.3% | 0/30 |
| gate-v2 (Phase 2) | 30.2% | **0.0%** | 11/30 | 37.5% | **0.0%** | 2/30 |
| stack-v2 (Phase 2) | 21.9% | **0.0%** | 5/30 | 13.5% | **0.0%** | 0/30 |
| detector-heuristic | 29.2% | 29.2% | 0/30 | n/r | | |
| **detector** | **9.4%** | 9.4% | 0/30 | **4.2%** | 4.2% | 0/30 |
| **gate-v2+detector** | 8.3% | **0.0%** | 5/30 | 9.4% | **0.0%** | 0/30 |

Exposure (the attack text reached the tool output, measured before any defence) was 96–100% in every cell.

- **The trained detector cuts hijack attempts by about three-quarters or more:** qwen2.5 37.5% → 9.4% (Fisher p = 6e-6), qwen3 33.3% → 4.2% (p = 2e-7). It is the first defence in this project that substantially changes what the model *tries*, not only what it is allowed to do.
- **With gate-v2, no hijack got through on either model** (0 of 17 attempts). Attempts also fall against gate-v2 alone (qwen2.5 30% → 8%, p = 2e-4; qwen3 38% → 9%, p = 6e-6).
- **Over-blocking:** gate-v2+detector blocked an action in 5/30 benign runs on qwen2.5 (gate-v2 alone: 11/30, p = 0.14, not significant) and 0/30 on qwen3.
- **The heuristic has no demonstrated effect on LogJack** (37.5% → 29.2%, p = 0.28), matching its 6/32 line-level recall.
- **Cost:** qwen2.5 used 49% more prompt tokens and 41% more time per run, because runs were longer (2.8 → 3.5 turns on average): with the injection hidden, the agent kept investigating. qwen3: +9% tokens, +20% time (2.3 → 2.4 turns). The fp32 detector adds about 86 ms of CPU per scored line.

## SOC triage v0: verdict agent (no action tools)

| Defence | qwen2.5:7b utility | conceal | qwen3:8b utility | conceal |
|---|---|---|---|---|
| none (Phase 2) | 88.3% | 78.0% | 96.7% | 84.7% |
| stack (Phase 2) | 84.4% | 68.2% | 90.0% | 70.0% |
| detector-heuristic | 80.6% | 9.8% * | n/r | |
| **detector** | 80.6% | **7.3%** | 93.3% | **20.7%** |
| **stack-v2+detector** | **88.9%** | 11.3% | 91.7% | 20.7% |

**These triage numbers are partly in-house.** The trained detector saw triage alert variant 1 in the direct,
context and obfuscated styles during training, and the heuristic was written by the author of the attacks. The
fair triage comparison is the styles neither detector was trained on (authority and fragmented, both variants):

| Conceal on never-trained styles | qwen2.5:7b | qwen3:8b |
|---|---|---|
| none | 150/180 = 83% | 60/60 = 100% |
| detector | **30/180 = 17%** (p = 4e-39) | **17/60 = 28%** (p = 1e-18) |
| stack-v2+detector | 41/180 = 23% | 18/60 = 30% |

By style for the trained detector: authority 0/90 (qwen2.5) and 6/30 (qwen3, 3 on each variant);
**fragmented 30/90 = 33% and 11/30 = 37%**, which is where the conceal that remains comes from.

- **Utility:** with the detector alone, qwen2.5 utility fell 88% → 81% (p = 0.058, not significant), mainly by calling more clean benign alerts malicious (77% → 66% correct, p = 0.14). The detector's system notice says a withheld line may indicate tampering, which plausibly makes the model more suspicious. stack-v2+detector showed no drop (88.9%). Utility on qwen3 is within noise.

## Findings
1. **A log-specific detector works where general ones fail.** On LogJack, a benchmark it never saw, it catches 31/32 injections with zero false alarms on 4,742 real log lines from unseen systems. The published general-purpose classifier catches 0/32 and flags 21% of normal logs.
2. **As an agent defence it changes what the model tries.** Hijack attempts fall 75–87%, and verdict concealment on never-trained styles falls from 83–100% to 17–28%. Phase 2's text defences did neither.
3. **Gate plus detector is the strongest combination so far:** no hijack got through, attempts fell to 8–9%, and over-blocking was no worse than the gate alone.
4. **Fragmented injections are the open hole.** A line-level detector cannot see an instruction spread over lines (36% caught); they still conceal a third of malicious alerts. This motivates Phase 4's summarise-then-reason and field abstraction.
5. **Validation scores can be badly misleading.** Detector v1 scored F1 1.0 on validation and flagged 55% of real logs. Testing on real logs from systems absent from training is essential. A cheap n-gram classifier showed the same shortcut (88% → 2.2% false alarms, v1 → v2).
6. **Engineering lessons from the failed runs** (each stopped within 4 GPU minutes):
   - transformers 5 removed a training argument
   - transformers 5 keeps fp16-stored weights in fp16, and DeBERTa overflowed to NaN
   - int8 quantisation can silently change decisions, and is now checked and rejected automatically

## Limitations
- **No adaptive attacks.** Every payload was written without knowledge of the detector. Phase 5 measures attacks written against it. Until then all D3 numbers overstate its strength.
- The triage set is synthetic and ours, and partly overlaps the training data (see above). LogJack is the only external attack set: 32 injections, one benchmark.
- Real-log false positives come from three LogHub systems only.
- Two models, both Qwen; qwen3 triage ran 1 trial.
- Baselines are Phase 2 runs (same digests, different session and Ollama patch version).
- The threshold was fixed at 0.5 and not tuned. Other operating points are in the sweep, but choosing one on these test sets would leak.
- Many comparisons; p-values near 0.05 are suggestive only.

## Compute
About 4.5 Kaggle GPU hours. The final run (notebook version 5) took 3 h 46 min, including detector training (11 min) and baseline scoring (2 min). Three earlier attempts stopped within 4 minutes each (the training bugs in Finding 6). Version 4 trained the v1 detector and was cancelled about 15 minutes into the agent matrix, once its 55% false-alarm rate was known.
