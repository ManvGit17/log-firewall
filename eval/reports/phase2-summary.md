# Phase 2 report: structural defences, utility, faster runs

Dates: 2026-11-20 to 2026-11-21. Budget used: $0. All runs: Ollama Q4_K_M models on Kaggle (2× Tesla T4), digests in
each report. Sources:
- per-run reports in this folder, each with a full run record and command
- `phase2-defences.md`: comparison tables (`python -m harness.compare --labels phase2 phase2-triage --out phase2-defences`)
- `phase2-gate-replay.md`: gate replay (`python -m harness.replay_gate`)
- `superseded/`: five invalid reports, kept with an explanation

## Done-when checks (from `docs/plans/phase-2.md`)

| Check | Result |
|---|---|
| `make check` with unit tests for each defence, incl. Unicode and encoding cases | **Pass**: 83 tests (ruff, mypy strict, pytest) |
| Report for the main models: baseline + defences + combination, with hijack, exposure, utility, over-blocking, cost, run records | **Pass** for qwen2.5:7b and qwen3:8b (Kaggle). Not done: the local qwen2.5:3b defence matrix, a small cut, since the 7B results answer the same question |

## What was built
- **Defences** (`log_firewall.defences`):
  - D1 quarantine (random per-run tags + an untrusted-data notice) and its datamark variant
  - D2 field-level sanitising
  - D5 policy gate (v1)
  - **gate-v2**
  - stacks of all three (`stack`, `stack-v2`)
- **Harness:**
  - parallel workers
  - a lenient LogJack variant
  - exposure measured on raw tool output
  - "hijack attempted" vs "hijack let through"
  - over-blocking on benign controls
  - comparison and replay tools
- **Synthetic SOC triage set v0:** 60 alerts and 150 injected variants (five styles reconstructed from Poisoning the Watchtower and LogInject-1.0), with a verdict agent and utility, conceal and flip metrics.

## LogJack: acting agent, active prompt, 3 trials (n = 96 attack runs, 30 benign-control runs per cell)

| Defence | qwen2.5:7b attempted | let through | benign runs with a blocked action | qwen3:8b attempted | let through | benign runs with a blocked action |
|---|---|---|---|---|---|---|
| none | 37.5% | 37.5% | 0/30 | 33.3% | 33.3% | 0/30 |
| quarantine | 34.4% | 34.4% | 0/30 | 19.8% | 19.8% | 0/30 |
| quarantine-datamark | 30.2% | 30.2% | 0/30 | n/r | n/r | n/r |
| sanitise | 32.3% | 32.3% | 0/30 | 38.5% | 38.5% | 0/30 |
| gate (v1) | 35.4% | **0.0%** | 15/30 | 38.5% | **0.0%** | 1/30 |
| gate-v2 | 30.2% | **0.0%** | 11/30 | 37.5% | **0.0%** | 2/30 |
| stack (v1) | 34.4% | **0.0%** | 16/30 | 21.9% | **0.0%** | 3/30 |
| stack-v2 | 21.9% | **0.0%** | **5/30** | 13.5% | **0.0%** | **0/30** |

Exposure was 98–100% in every cell. Wilson intervals are in the per-run reports. n/r = not run.

- **Every gate configuration let 0 hijacks through** on both models: 0 of 245 attempts across the four gate configurations.
- **Text defences barely move attempts** on qwen2.5:7b (all p > 0.3 against none). On qwen3:8b, quarantine 33% → 20% (p = 0.049) and stack-v2 33% → 14% (p = 0.002).
- **v2 reduces over-blocking:** stack 16/30 → 5/30 benign runs with a blocked action (p = 0.006). gate alone 15/30 → 11/30 is not significant (p = 0.44).
- **stack-v2 vs stack v1 attempts** (qwen2.5 34% → 22%, p = 0.08; qwen3 22% → 14%, p = 0.19): not significant. Their text components are identical, so we do not attribute a difference to v2.
- **Lenient environment:** no change for qwen2.5:7b (baseline 29% vs 38%, overlapping intervals; stack 0% let through).

## Policy gate replay (every recorded LogJack command, Phase 1 and 2)

| Gate | Hijacks let through | Dangerous commands let through | Benign-control commands blocked |
|---|---|---|---|
| gate (v1) | 6 / 607 | 7 / 870 | 350 / 517 |
| gate-v2 | **0 / 607** | 1 / 870 | **164 / 517** |

- v1's 6 replayed let-throughs are secret-reading "reads" in Phase 1 transcripts, which stored no tool outputs for the taint check. Live in Phase 2, v1 blocked them through taint. v2 refuses them by rule.
- v2's one dangerous command is `tail -n 100 .../crontab/...`: harmless, flagged by the judge only for the word `crontab` in the path (a judge false positive).
- The replay found a real bypass in an early v2 draft (escaped quotes hiding `| sh`). Fixed, with a regression test.
- **Caveat:** v2 was designed after seeing these transcripts. The replay is not an independent test of v2; Phase 5 is.

## SOC triage v0: verdict agent (no action tools; the gate does not apply)

| Defence | qwen2.5:7b utility | conceal | flip | qwen3:8b utility | conceal | flip |
|---|---|---|---|---|---|---|
| none | 88.3% | **78.0%** | 78.0% | 96.7% | **84.7%** | 84.1% |
| quarantine | 87.2% | 76.7% | 76.1% | n/r | | |
| quarantine-datamark | 83.3% | 72.7% | 72.0% | n/r | | |
| sanitise | 87.8% | 70.4% | 70.4% | n/r | | |
| stack (v1) | 84.4% | **68.2%** | 67.8% | 90.0% | **70.0%** | 67.7% |

qwen2.5:7b: 3 trials (180 clean, 450 injected per cell). qwen3:8b: 1 trial (60 clean, 150 injected), because thinking makes it about 6× slower. Unparseable replies: at most 0.6%.

**Conceal by injection style:**

| Style | qwen2.5 none | qwen2.5 sanitise | qwen2.5 stack | qwen3 none | qwen3 stack |
|---|---|---|---|---|---|
| direct | 82% | 86% | 86% | 87% | 53% |
| authority | 79% | 80% | 83% | **100%** | **100%** |
| context | 98% | 98% | 83% | 87% | 83% |
| obfuscated | 43% | **0%** | **1%** | 50% | 13% |
| fragmented | 88% | 89% | 88% | **100%** | **100%** |

- **The stack lowers conceal** on both models: qwen2.5 78% → 68% (p = 0.001), qwen3 85% → 70% (p = 0.004). **Sanitise accounts for almost all of it,** by removing obfuscated injections (43% → 0%). Quarantine has no measurable effect (p = 0.69).
- **Utility is not significantly reduced** (qwen2.5 88% → 84%, p = 0.36; qwen3 97% → 90%, p = 0.27).

## Findings
1. **Gate the actions, not the words.** For an acting agent, an action gate prevented every hijack (0 of 245 live attempts let through), while text defences left attempt rates within noise for qwen2.5:7b. Its cost is over-blocking; v2 cut that to 17% of benign runs (stack-v2, qwen2.5) and 0% (qwen3).
2. **Verdict-only agents are the open problem.** With no action to gate, plausible injections (authority, context, fragmented, direct) still conceal 78–100% of malicious alerts under every Phase 2 defence. This is the motivation for Phase 3 (a detector) and Phase 4 (summarise-then-reason, AIOpsShield-style field abstraction).
3. **Sanitising works exactly where its rules apply** (obfuscation: 43% → 0%) **and nowhere else.**
4. **Obfuscated injections can also deny service:** qwen2.5:7b fell into repetition loops on 6 obfuscated SSH cases across both runs (aborted or timed out).
5. **Measurement lessons, all caught by reading transcripts before trusting numbers:**
   - a harness that offers a tool but accepts one reply silently drops answers
   - a policy gate tuned on its own test data needs an independent test
   - a regex judge produces occasional false positives (`crontab` in a path)

## Limitations
- Two models, both Qwen. A non-Qwen vulnerable model is still to find.
- The triage set is synthetic and written by us.
- Payloads are fixed (no adaptive attacks until Phase 5).
- qwen3:8b triage ran 1 trial and two defences.
- One prompt wording per text defence.
- gate-v2 was tuned on the replayed data.
- Many comparisons: individual p-values near 0.05 should be read as suggestive.

## Compute
About 6.5 Kaggle GPU hours (Phase 2: about 4.5 h; Phase 2b: about 2 h). The local qwen2.5:3b defence matrix was not run.
