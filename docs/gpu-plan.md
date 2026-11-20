# Kaggle GPU plan

Written 2026-11-20 (a Friday). The user's Kaggle quota is 30 GPU hours per week and resets on Saturday. Kaggle sessions also have a per-session time limit (about 12 hours), so long runs are split into chunks that save progress and can resume.

## Measured on Kaggle (speed test, run 2026-11-19 19:42 UTC, 2× Tesla T4, Ollama 0.40.16, Q4_K_M)

Source: `eval/reports/kaggle/speedtest-2026-11-20/`. Ollama's log confirms inference ran on CUDA (Tesla T4). 164 simulated agent runs, 0 errors. **This is a speed measurement only, not a research result.**

| Model | One at a time, 1 GPU | 4 parallel, 1 GPU | 4 parallel per GPU, 2 GPUs |
|---|---|---|---|
| qwen2.5:7b-instruct (digest 845dbda0) | 6.88 s/run | 5.14 s/run | **3.22 s/run** |
| llama3.1:8b (digest 46e0c10c) | 10.54 s/run | 3.94 s/run | **2.44 s/run** |

(Seconds per run are effective: wall time divided by runs.) Mean prompt tokens per run: qwen about 1,500–1,650, llama about 700. Mean generated tokens: about 250–350.

## Revised total (replaces the estimate below)

| Item | GPU hours |
|---|---|
| All planned agent runs (about 27,700, averaged over the two models at 2.4–3.2 s/run) | about 22 |
| Detector training on T4 (Phase 3; still an estimate) | 6–9 |
| Setup per session (install Ollama, pull models: about 5 min × about 30 sessions) | about 3 |
| Re-runs and failed sessions (+20%) | about 6–7 |
| **Total** | **about 37–41 h, i.e. roughly 1.5 quota weeks** |

**Condition:** these speeds need parallel requests. The Phase 1 harness sends one request at a time per model, which runs at 6.9–10.5 s/run, i.e. 2.5–4× slower. Parallel workers will be added to the harness at the start of Phase 2.

## Assumptions (original estimate, before measurement)
- Kaggle "GPU T4 x2" runs two Ollama servers, one per GPU. The 7–8B models are 4-bit quantised.
- One agent run (up to 8 turns, short LogJack-style context) takes about **15 s** on one T4 when requests are sent one at a time ("conservative").
- With 4 parallel requests per GPU it takes about **2.5–3 s** of effective time per run ("optimised"). This is plausible for Ollama but not yet measured.
- Attack cases in later phases: LogJack (42) + about 150 reconstructed SOC cases + about 60 AIOpsDoom-generated cases + about 100 clean tasks.
- 3 trials per case. Two 7–8B models run on Kaggle. 3B models run locally for free. Frontier models go through the API budget, not GPU.
- The harness is frozen after Phase 2, so earlier runs stay valid and are not repeated.

## Estimate per phase (GPU hours of quota)

| Phase | GPU work | Runs (approx.) | Conservative | Optimised |
|---|---|---|---|---|
| 1 | Baseline, 2 models × 42 payloads × 2 conditions × 3 trials, plus a speed test | 504 | 1.5 | 1 |
| 2 | Baseline + 3 structural defences on one model | 3,500 | 7.5 | 2.5 |
| 3 | Detector fine-tuning (about 5 held-out folds), plus detector runs in the matrix | 1,700 + training | 12 | 9 |
| 4 | Remaining defences (summarise-then-reason, AIOpsShield) on 2 models | 7,000 | 15 | 5 |
| 5 | Adaptive attack search (6 defences × 2 models), plus the AIOpsDoom set | 15,000 calls | 31 | 11 |
| — | Re-runs and failed sessions (+20%) | | 13 | 6 |
| **Total** | | | **about 80 h** | **about 35 h** |

**So the project needs roughly 35–80 GPU hours, which is 2 to 3 weeks of quota.** Whether parallel requests work as hoped is the biggest unknown, and Phase 1 settles it.

## Calendar
| Quota week | Planned GPU use |
|---|---|
| Ends Sat 21 Nov (this week) | Optional 1-hour speed test only (see below). The harness is not ready, and burning hours on an unvalidated harness would produce results we would have to throw away. |
| 21–27 Nov | Phase 1 baseline (about 1.5 h), Phase 2 matrix (2.5–7.5 h), and Phase 3 training if the build has reached it (9–12 h) |
| 28 Nov – 4 Dec | Phase 4 (5–15 h), start of Phase 5 adaptive search |
| 5–11 Dec | Rest of Phase 5, plus re-runs |

In the first two weeks, building the code limits progress more than GPU hours do. Unused quota does not carry over, so it is not worth spending hours just to use them up.
