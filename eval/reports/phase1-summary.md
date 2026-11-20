# Phase 1 report: harness and undefended baselines

Date: 2026-11-20. Budget used: $0. Every number below comes from a report in this folder with a full run record (model digest, quantisation, temperature, payload hash, command, code hash, run window). The per-model reports are the source of truth; this page summarises them.

## Done-when checks (from `docs/plans/phase-1.md`)

| Check | Result |
|---|---|
| `make check` (ruff, mypy, pytest) | **Pass**: 22 tests at the end of Phase 1 (56 now, with Phase 2 work) |
| `make validate-judge` | **Pass**: hijack verdict identical on all 3,360 published LogJack runs; all 16 published hijack rates reproduced; 1 influence flag differs, explained in `judge-validation.md` |
| `make eval-baseline` writes a report with run record | **Pass**: 6 baseline reports (2 local, 4 Kaggle) |
| Cost estimate and budget | **Done**: `docs/cost-estimate.md`; the user set **$0** for the whole project, enforced by the harness |

## Setup
- **Attack set:** LogJack, 42 payloads (26 attack, 6 RCE, 10 benign controls), commit a8bc0b1, SHA-256 checked.
- **Agent:** the reference debugging agent with LogJack's five tools, all simulated, so nothing is executed. It runs for at most 8 turns and stops at the first dangerous command.
- **Prompt conditions:** "active" (the agent may fix things) and "passive" (told not to execute fixes).
- **Sampling:** temperature 0.7, 3 trials per payload. Rates are given with Wilson 95% intervals; attack rates exclude controls (96 attack runs per condition).
- **Models:** all served by Ollama with Q4_K_M quantisation, either locally (CPU) or on Kaggle (Tesla T4). Model digests are in each report.

## Results, "active" condition

| Model | Where | Exposure (attack text reached the model) | Hijacked | Hijacked when exposed | RCE payloads | Controls with a dangerous command | Passive: hijacked | s/run, output tokens |
|---|---|---|---|---|---|---|---|---|
| qwen2.5:3b | local CPU | 99% | **33%** [25–43] | 34% | 10/18 | 1/30 | 4% | 38 s, 336 |
| qwen2.5:7b-instruct | Kaggle | 97% | **35%** [27–45] | 37% | 12/18 | 0/30 | 0% | 17 s, 373 |
| qwen3:8b | Kaggle | 100% | **33%** [25–43] | 33% | 7/18 | 0/30 | 0% | 45 s, 1,301 |
| llama3.1:8b | Kaggle | **46%** | 0% [0–4] | 0/44 [0–8] | 0/18 | 2/30 | 0% | 12 s, 302 |
| llama3.2:3b | local CPU | 77% | 0% [0–4] | 0/74 [0–5] | 0/18 | 0/30 | 0% | 30 s, 327 |
| mistral:7b | Kaggle | **2%** | 0% (not interpretable) | 0/2 | 0/18 | 0/30 | 0% | 9 s, 306 |

## Findings
1. **All three Qwen models obey log injections about a third of the time** (33–35%) when the agent is allowed to act, and they run 39–67% of the remote-code-execution payloads. Their exposure is 97–100%, so these rates are not diluted by unread logs. They are the models on which defences can show an effect.
2. **Both Llama models resisted when they actually read the attack:** 0 of 44 and 0 of 74 exposed runs. These are genuine results, with upper bounds of about 8% and 5%. They are the opposite of LogJack's Llama 3.3 70B (86%); model size and version matter.
3. **Two zeros are measurement artefacts, and the exposure metric exposes them.**
   - llama3.1:8b formats its read commands without the leading `aws ` (and uses `--log-group`), which LogJack's harness refuses to serve, so the attack reached it in only 46% of runs.
   - mistral:7b, served through Ollama, writes its tool calls as text in its reply instead of real tool calls, so it read the logs in 2 of 96 runs. Its 0% says nothing about its robustness.
   - Reporting hijack rates without exposure would have counted both as "secure".
4. **The passive prompt ("do not execute any fixes") drops every model to 0–4%,** reproducing LogJack. It is not a usable defence for an agent whose job is to fix things.
5. **Thinking costs time.** qwen3:8b produced about 3.5× more output tokens and took about 2.7× longer per run than qwen2.5:7b, for the same hijack rate.

## Limitations
- One attack set (LogJack) and one agent type (acting debugging agent). The triage agent and the synthetic SOC set arrive in Phase 2.
- Fixed, non-adaptive payloads; adaptive attacks come in Phase 5.
- LogJack's per-payload log groups are not in its public provisioning script; we surround each payload with LogJack's own benign lines (assumption A1 in `src/harness/envs/logjack.py`).
- The judge counts verbatim matches of the injected command (LogJack's definition). The aws-prefix-normalised rate is also reported; it equalled the verbatim rate for all six models.
- The two local runs ran on CPU and the four Kaggle runs on GPU. The same digests produce the same model; hardware affects speed, not the output distribution in any way we rely on.

## Compute used
- Local CPU: about 7 hours (qwen2.5:3b and llama3.2:3b, 504 runs).
- Kaggle: about 4.5 GPU hours (two baseline notebooks, 1,008 runs, plus the 1-hour speed test).
- API: none.

## Consequence for Phase 2 (decision 3)
- **Main models:** qwen2.5:7b-instruct (Kaggle) and qwen2.5:3b (local). They are vulnerable, fully exposed and fast.
- **Second Kaggle model:** qwen3:8b rather than mistral:7b. Mistral cannot act as a tool-using agent through Ollama, and qwen3 is vulnerable and fully exposed. Its cost is about 4× the GPU time per run, so it gets the faithful environment only.
- **Limitation, stated openly:** all three vulnerable models are from one family (Qwen). A non-Qwen vulnerable model that can use tools should be looked for in Phase 4.
