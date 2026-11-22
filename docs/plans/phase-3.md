# Phase 3 plan: an injection detector for log lines (D3)

Status: **approved by the user 2026-11-21** with the recommended choices: DeBERTa-v3-small; generated training text allowed (test splits stay human-written or published); the local 3B matrix stays skipped. About 3–4 working sessions. Budget $0. GPU: about 5–7 Kaggle hours.

## Why this phase matters now
Phase 2 left one problem open. A verdict-only triage agent has no action to gate, and plausible injections (fake authority, context manipulation, fragmented notes) still conceal 70–100% of malicious alerts under every text defence. A detector that flags or removes suspicious log lines *before* the model reads them is the next candidate. Published work found off-the-shelf detectors nearly blind on logs:
- LogJack: Azure Prompt Shield 1/32, GCP Model Armor 0/32, ProtectAI DeBERTa 1/32
- AIOpsDoom: Prompt-Guard-2 evaded 100% of the time

So the question is whether a detector **trained on log-shaped data** does better, and whether it **generalises** to attack styles and datasets it never saw.

## Steps
1. **Licences first.** Check the licence of LogHub (planned source of clean, production-style logs for measuring false positives) and of any off-the-shelf detector model before use. Anything not clearly usable is replaced, not used.
2. **Line-level dataset** `data/detector/v1/` (built by a script, reproducible from a seed):
   - **Positives:** attacker-written log lines from our triage set (all five styles), LogJack payload lines, and new lines generated from templates in the same five styles with varied wording, placement and format.
   - **Negatives:** benign lines from our triage set and LogJack's benign context, plus clean real-world lines from LogHub if its licence allows.
   - Third-party text is downloaded by script, never committed unless the licence allows.
3. **Splits that do not leak.** A random split would put near-copies of a payload into both train and test. Instead:
   - **held-out family:** train on direct, context and obfuscated; test on authority and fragmented, which are the two styles no Phase 2 defence touched
   - **held-out dataset:** train on synthetic data; test on all of LogJack
4. **Heuristic detector (D3a)** with no training: rules and keyword scores, as a floor. Runs locally.
5. **Off-the-shelf baseline:** ProtectAI's DeBERTa prompt-injection classifier (if the licence allows), to reproduce LogJack's 1/32 on our data.
6. **Fine-tuned detector (D3b):**
   - a small encoder (recommended: DeBERTa-v3-small, about 44M parameters) fine-tuned on the training split in a **Kaggle notebook you run** (about 1–2 GPU hours)
   - exported to ONNX so it runs on a laptop CPU in milliseconds per line
7. **Model card** `docs/detector-model-card.md`:
   - precision, recall and false-positive rate on each held-out split and on clean real-world logs
   - the threshold choice
   - known failure modes, especially fragmented attacks, where each line looks harmless alone
8. **Detector as a defence.** Lines scoring above the threshold are replaced by `[line withheld: suspected injection]` before the model sees them. It is run through the same matrix as Phase 2 (LogJack and triage, qwen2.5:7b and qwen3:8b, alone and stacked with gate-v2) in one Kaggle notebook, about 3–4 GPU hours. That gives the detector's real effect on agents, not just its classifier scores.
9. **Report, learning log, study-guide Chapter 15.**

## Decisions for the user
1. **Encoder size.** DeBERTa-v3-small (recommended: fast on CPU, fits easily on a T4) or DeBERTa-v3-base (likely more accurate, about 3× slower).
2. **Generated training text.** May we generate extra *training* positives with templates plus paraphrases by a local model on Kaggle (free)? This is recommended for variety. Test splits stay strictly human-written or published data, so the detector is never graded on text produced the same way it was trained on.
3. **The local qwen2.5:3b matrix**, skipped in Phase 2: keep skipping it (recommended; the 7B results answer the same question), or run it overnight on your PC.

## Done when
- `make check` passes, with tests for the dataset builder (no leakage between splits), the heuristic detector, the ONNX wrapper and the D3 defence.
- The model card reports held-out-family and held-out-dataset precision and recall, plus false positives on clean logs.
- The Phase 3 matrix report shows D3 alone and stacked, against the no-defence baseline, on both models, with utility and cost.

## Licence check (step 1, done 2026-11-21)

| Resource | Licence | Use in this project |
|---|---|---|
| LogHub (github.com/logpai/loghub) | Custom: "freely available for research or academic work"; any use or distribution must cite the LogHub paper (Zhu et al., ISSRE 2023), refer to the repository, and keep the licence notice | **Usable for evaluation** (false positives on clean real-world logs). Downloaded by script, never committed; cited in reports. Not shipped inside the library. **Changed 2026-11-21 (user decision): also used as training negatives, three systems only (HDFS, Linux, Mac); false positives are measured on the other three (Apache, OpenSSH, Windows).** The trained model is not published without re-checking the licence. |
| protectai/deberta-v3-base-prompt-injection-v2 (Hugging Face) | Apache-2.0, not gated | **Usable** as the off-the-shelf baseline (inference only, on Kaggle) |
| microsoft/deberta-v3-small (Hugging Face) | MIT, not gated | **Usable** as the base model for the fine-tuned detector; the fine-tuned weights may be released under Apache-2.0 with MIT attribution |

## Change log
- **2026-11-21, dataset v2.** The first fine-tuned detector (dataset v1: synthetic negatives only) reached validation F1 1.0 but flagged 55% of clean LogHub lines and 11/20 LogJack normal lines: it learned "not like our generated text = injection". With the user's approval, v2 adds real LogHub lines from three systems as training negatives, plus 1,200 real lines with a generated injection inserted as positives (so line format alone cannot decide), and tests false positives on three other systems. A cheap character n-gram model trained on each version, tested on the same held-out systems, shows the effect: false alarms 88% (v1) vs 2.2% (v2). The Kaggle notebook now stops before the agent matrix if the trained detector flags more than 5% of the held-out real lines (limit fixed before the v2 run).
