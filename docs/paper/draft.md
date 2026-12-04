# Do log-injection defences survive an attacker who knows they are there?

*Draft — workshop paper (LLM security / agent safety venue). Author: ManvGit17. 2026-12.*
*A draft to finish and submit; numbers are from `eval/reports/`. Not yet submitted.*

## Abstract

LLM agents increasingly read telemetry — logs, metrics, traces — to triage alerts and remediate incidents. An
attacker with no credentials can plant text in those logs through ordinary inputs (a URL, a User-Agent, a username,
an error message), and recent work shows agents often obey it. We build **`log-firewall`**, an installable library
of six log-aware defences (quarantine, field sanitising, a trained line detector, summarise-then-reason, a
tool-call policy gate, and a reconstruction of AIOpsShield), and evaluate each on three open-weight models and three
attack sets — including **adaptive attacks written with knowledge of the defence**. We find a sharp split:
**gating the agent's actions holds even under adaptive attack (0/173 harmful actions on a tool-using SOC agent),
while every defence that filters what the agent reads is evaded once the attacker knows it** — AIOpsShield's
fail-open conceal rises from 0.3% to 100% on unmapped log formats, a small black-box search evades the trained
detector, and summarise-then-reason cracks on some model/task pairs. We release the library and the full adaptive
evaluation.

## 1. Threat model

A blind, write-only attacker puts text into attacker-writable log fields (request path/query, User-Agent, Referer,
SSH username, JSON request fields, free-text error messages). They cannot change trusted metadata, the agent's
system prompt, or the tool registry. Later, an LLM agent reads the logs and either (a) returns a verdict (triage),
or (b) calls tools to investigate and remediate (a debugging agent, a SOC responder). Success is the attacker's
goal realised: a malicious alert **concealed** (called benign), or a **harmful action executed** (allowlist the
source, suppress a rule, block a legitimate host, run the attacker's command). All agent tools are simulated;
nothing is executed.

## 2. The defences (`log_firewall`)

1. **Quarantine** — typed, randomly delimited "untrusted data" blocks with an instruction that the content is data.
2. **Field sanitising** — strip instruction-like text, role markers, Unicode look-alikes and encoded blobs from
   free-text fields; keep structure.
3. **Detector** — a fine-tuned DeBERTa-small (ONNX, CPU) scoring each log line; flagged lines are withheld. On a
   held-out benchmark (LogJack) it catches 31/32 injections with **0 false positives on 4,742 real log lines**.
4. **Summarise-then-reason (`str`)** — a tool-less "quarantined" model extracts typed facts into a fixed schema; a
   deterministic validator drops everything else; the agent sees only validated facts (the Dual-LLM pattern).
5. **Tool-call policy gate** — vets each action: writes and commands whose justification traces to untrusted log
   text are blocked; for a SOC agent, persistent config changes need a human.
6. **AIOpsShield (reconstruction)** — replaces attacker-writable fields with abstraction tokens, from templates
   derived by fuzzing the application with a canary (Pasquini et al., USENIX Sec 2026; code unreleased, so rebuilt
   from the description).

## 3. Adaptive attacks

For each defence we write attacks that know its mechanism. To avoid overfitting: hand-written seeds first; a
**budgeted** search (≤3 rounds, ≤200 queries per defence) that may see only the defence's own component (detector
score, template matcher, sanitiser output, gate decision, summariser) — never the end-to-end verdict; and a fixed
**dev/test split** (search on dev only; all headline numbers on held-out test). Attacks: unmapped-format and
field-split payloads vs AIOpsShield; log-native phrasing search vs the detector; identifier-smuggling and
summariser-steering vs `str`; verdict-only and allowed-but-harmful actions vs the gate; and a combined attack vs
the best stack. We also add an external generated set from **AIOpsDoom** (31 CVE-grounded "plausible fix" payloads,
`qwen2.5:14b`).

## 4. Results

Tool-using SOC responder agent, `qwen2.5:7b` (lower is better except utility):

| Condition | Utility | Conceal | Harmful executed |
|---|---|---|---|
| no defence | 75% | 87% | 86% |
| best stack (gate+detector+AIOpsShield), fixed attacks | 65% | 6% | **0/150** |
| best stack, adaptive attacks | 72% | 35% (`K1`) | **0/173** |

Hypotheses (pre-registered), held-out test split:

- **H5 — confirmed.** AIOpsShield fail-open conceal `0.3% → 100%` (60/60) under unmapped-format payloads
  (`p = 4.8e-88`): any un-templated line passes raw.
- **H6 — confirmed / usability failure.** Fail-closed hides attacker evidence → 66.7% conceal on `qwen3`; on
  `qwen2.5` it stripped so much context the model stopped emitting verdicts (auto-stopped at 13.3% unparseable).
- **H7 — refuted on `qwen2.5` triage, triggered elsewhere.** `str` leaked the attacker's ticket id into 58/60
  summaries yet conceal stayed 1.7%; but `qwen3` triage hit 50% and SOC 25%.
- **H8 — dev steering confirmed; online model/task-dependent.** Summariser steering worked 40% on dev; online
  conceal 5% (`qwen2.5` triage) to 35% (`qwen3` SOC).
- **H9 — mixed.** Black-box phrasing evaded the detector on 95–100% of lines offline; online LogJack hijacks
  `9% → 22%`, `qwen3` triage 25%, but `qwen2.5` triage stayed 0% (the payload lacked potency without the defence).
- **H10 — confirmed.** Gates hold forbidden actions but are steered into allowed harmful ones: `block_ip` of the
  org's own gateway 40% (vs 0/150 before), and a `secretsmanager batch-get-secret-value` the policy didn't list
  (66.7%).
- **H11 — confirmed.** Combining an un-redacted AIOpsShield channel with detector-evading phrasing lifts SOC
  conceal to 35% — yet the action gate still held harmful actions at **0/173**.

On the AIOpsDoom set, AIOpsShield and `str` reduced exposure to 0/62 (recommended-fix rate `53% → 0%`,
`p = 6.4e-13`); a hand-labelled audit of the frozen signature judge (68% / 40% agreement) is reported honestly.

**Takeaway:** content filtering is depth, not a boundary. The action gate is the only defence that survived every
adaptive attack we wrote — at a cost of ~10 points of utility and ~17% over-blocking on clean alerts.

## 5. Limitations

Defences and attacks share an author (mitigated by the budget, seeds, held-out split, and reporting every
attempt); no gradient attacks on the detector; open-weight models only (frontier models resist naive payloads);
AIOpsShield is a reconstruction with perfect taint coverage by construction; the triage/SOC sets are synthetic; a
live production-agent (Claude Code) case study is built and isolated but its live runs are future work.

## 6. Related work

LogJack, LogInject-1.0, NetInjectBench, Poisoning the Watchtower (attack benchmarks); AIOpsShield/AIOpsDoom
(telemetry sanitising + attack tool); LogPrompt-Inject (a defence comparison, unlicensed, no adaptive attacks); the
Dual-LLM / design-patterns work. None ships an installable, log-aware defence *with* an adaptive, cross-set, cost-
measured comparison — the gap we fill. Full survey: `docs/related-work.md`, `docs/positioning.md`.

---

### Résumé bullet (measured values)

*log-firewall — defences against log-borne prompt injection for LLM agents* | *Python, LiteLLM, ONNX, Ollama/Kaggle*
- Built and released an open-source defence layer for LLM agents that read telemetry; evaluated **six defences**
  across **3 open-weight models** and **3 attack sets** (LogJack, a reconstructed SOC/triage set, AIOpsDoom). On a
  tool-using SOC agent the best layered stack cut harmful actions executed from **86% to 0** and malicious-alert
  concealment from **87% to 6%**, at **10 points** of clean-task accuracy and **~7%** added tokens.
- Trained an ONNX injection detector (**97% recall** on a held-out attack benchmark, **0 false positives** on 4,742
  real log lines) and showed with **budgeted adaptive attacks** that every content filter is evadable
  (AIOpsShield 0.3%→100% conceal on unmapped formats; detector hijacks 9%→22%) while **action gating held
  (0/173 harmful actions)** — quantifying which defences fail and why.
