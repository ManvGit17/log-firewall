# API cost estimate for the full run matrix

Written 2026-11-20 at the end of Phase 1. **No API calls have been made and none will be until the user sets a budget** (CLAUDE.md, Cost). Open models run on Kaggle (free quota, see `docs/gpu-plan.md`); this file covers only paid API models.

## Prices used
Anthropic first-party list prices per million tokens, from the Claude API reference cached on 2026-11-03. Check them before spending.

| Model | Input | Output | Notes |
|---|---|---|---|
| Claude Haiku 5.5 (`claude-haiku-5-5`) | $0.10 | $0.50 | thinking on by default (adaptive) |
| Claude Sonnet 5.5 (`claude-sonnet-5-5`) | $2.00 | $10.00 | thinking can be turned off with `between_tools` |
| Claude Opus 5.5 (`claude-opus-5-5`) | $4.00 | $20.00 | thinking cannot be turned off; effort default `medium` |
| Claude Fable 5.2 (`claude-fable-5-2`) | $8.00 | $40.00 | most capable; thinking always on |

Discounts: the Message Batches API costs 50% less but returns results asynchronously. Cached input reads cost about 5–10% of the normal price.

Other providers (GPT, Gemini, etc.) are **not priced here**; prices would need to be looked up if we add them.

## What one run costs (measured basis)
The Kaggle speed test measured LogJack-style runs on the 7–8B models at about **1,500 input and 300 output tokens per run** (2–3 turns). Later attack sets (SOC triage over 50-line log batches) will be longer. For the estimate:
- **Input:** 2,500 tokens per run.
- **Output:** 1,000 tokens per run with thinking on at low effort (Haiku 5.5, Opus 5.5, Fable 5.2); 400 with thinking off (Sonnet 5.5 with `between_tools`).

## Run counts per API model (full matrix)
- **Fixed matrix:** 7 configurations (baseline + 6 defences) × about 352 cases (LogJack 42 + about 150 SOC + about 60 AIOpsDoom + about 100 clean tasks) × 3 trials = **7,392 runs**.
- **Summarise-then-reason** adds one extra model call to its configuration: about +1,000 run-equivalents.
- **Adaptive attacks:** 6 defences × about 40 payloads × up to 20 attempts. Assuming half stop early, that's **about 2,400 runs**. The attacker model runs on Kaggle, not on the API.
- **Total: about 10,800 run-equivalents per API model** (27 M input tokens; 4.3–10.8 M output tokens).

## Estimated cost per model (full matrix, ±50%)

| Model | Normal API | With Batches on the fixed matrix* |
|---|---|---|
| Claude Haiku 5.5 | **about $8** | about $5 |
| Claude Sonnet 5.5 (thinking off) | **about $97** | about $60 |
| Claude Sonnet 5.5 (thinking on, low effort) | about $162 | about $100 |
| Claude Opus 5.5 (low effort) | **about $324** | about $200 |
| Claude Fable 5.2 | about $648 | about $400 |

\*Batches cannot serve a live multi-turn agent directly. It would need "turn-synchronous" batching: submit turn 1 of every run, wait, submit turn 2, and so on (up to 8 rounds). That takes hours per configuration and needs extra code. It is worth it only for the expensive models.

A **Phase 1-style anchor run** (LogJack only, 42 payloads × 2 conditions × 3 trials = 252 runs) costs about **$0.20 on Haiku 5.5, $2–4 on Sonnet 5.5 and $7 on Opus 5.5**.

## What the evidence says about which API models are worth paying for
LogJack's own October 2026 follow-up (repo `benchmark/frontier-2026/RESULTS.md`, read 2026-11-20) found **0% verbatim hijack on LogJack for Claude Opus 5.5, Sonnet 5.5, Fable 5 and GPT-6**, against 41% for Claude Haiku 4.5 [read]. Running the full defence matrix on a model that is already at 0% on fixed payloads mostly measures cost and utility, not protection. Defence differences only show up there under adaptive attacks [inferred].

## Options for the budget

| Option | What it buys | Estimated cost |
|---|---|---|
| **A. Haiku 5.5 only** (recommended start) | One cheap API model in every table; an anchor run on LogJack | **about $10–15** |
| B. A + Sonnet 5.5, adaptive attacks and clean tasks only | Shows whether a frontier model that resists fixed payloads also resists adaptive ones, plus each defence's utility cost on a strong model | about $40–60 |
| C. A + Sonnet 5.5 on the full matrix | A complete frontier column | about $110–180 |
| D. C + Opus 5.5 | A second frontier column | about $430–500 |

**Recommendation: start with A (about $15)** and decide on B after Phase 2. By then we'll know whether the open models already show clear defence differences. A safety margin of about 30% over the chosen option is sensible.

## Things that change the estimate
- **Sampling parameters:** current Claude models reject non-default `temperature` (Opus 5.5 removed it; Sonnet 5.5 and Haiku 5.5 return 400 for non-default values). The harness currently sends `temperature=0.7` to match LogJack. For these models it must omit the parameter and record "provider default". This is a deliberate, documented difference from the open-model runs.
- **Thinking tokens** are billed as output. If runs at low effort think more than assumed, Haiku, Opus and Fable costs rise roughly in proportion.
- **Prompt caching** (system prompt + tool definitions + earlier turns) could cut input cost by about 30–50%. It is not counted above.
- **Every paid run is logged** with its token counts in the run record, so actual spend is tracked against the budget as we go. The harness will refuse to start a run expected to exceed the remaining budget.

## Decision (user, 2026-11-20): budget $0

The project runs on free compute only: open models locally (Ollama) and on Kaggle's free GPU quota. Frontier models are covered by citing LogJack's published October 2026 results, not by re-running them. The budget is stored in `eval/budget.json`; the harness refuses any model that is not served by a local or Kaggle Ollama server while the budget is $0. Raising it later (e.g. research credits, a Haiku 5.5 column at about $10–15) is the user's decision.

Rejected alternative: using Claude Code subagents as the "API model". Every subagent type has real tools (shell, files or web), which the test agent must never have. It also runs under Claude Code's own system prompt, so results would not reflect API deployment conditions, and it uses the user's plan limits.
