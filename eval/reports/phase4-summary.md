# Phase 4 report: summarise-then-reason, AIOpsShield rebuild, tool-using SOC agent

Dates: 2026-11-22 to 2026-11-23. Budget used: $0. Agent runs: Ollama 0.40.17 on Kaggle (2× Tesla T4), Q4_K_M models.

| Model | Digest | Same as earlier phases? |
|---|---|---|
| qwen2.5:7b-instruct | `845dbda0ea48` | yes (Phases 2–3) |
| qwen3:8b | `500a1f067a9f` | yes (Phases 2–3) |
| llama3.1:8b | `46e0c10c039e` | yes (Phase 1) |

**Sources:**
- per-run reports `phase4_*` and `phase4{a,b}_smoke-*`, each with a full run record and command
- `phase4-defences.md`: comparison tables, Phases 2–4 (`python -m harness.compare --labels phase2 phase3 phase4 phase2-triage phase3-triage phase4-triage phase4-soc --out phase4-defences`)
- `phase4-fragment-survival.md`: fragment survival (`python -m harness.survival --suite v1 --out phase4-fragment-survival`)
- `kaggle/phase4a-2026-11-22/` and `kaggle/phase4b-2026-11-23/`: job states, GPU logs and pre-flight logs
- `docs/aiopsshield-reconstruction.md`: how the AIOpsShield rebuild maps to the paper

All p-values are two-sided Fisher exact tests (`harness.stats`).

## Done-when checks (from `docs/plans/phase-4.md`)

| Check | Result |
|---|---|
| `make check` with tests for AIOpsShield, summarise-then-reason, the SOC environment and gate-soc, and triage v1 (v0 unchanged) | **Pass**: 140 tests (ruff, mypy strict, pytest). They also passed on Kaggle before each notebook |
| `docs/aiopsshield-reconstruction.md`, every claim about the paper marked read (§), inferred or our choice | **Pass** |
| Matrix: **all six defences on at least two models** | **Pass** on LogJack, qwen2.5:7b and qwen3:8b. Quarantine, sanitise and gate come from Phase 2, the detector from Phase 3 (same model digests), str and AIOpsShield from Phase 4. The gate cannot apply to the verdict-only triage agent |
| SOC agent: all six on qwen2.5; none, str and AIOpsShield on qwen3 | **Pass** |
| Fragmented section: conceal by wording and cross-call; survival per deterministic defence; summariser leakage and flag recall; verdicts on H1–H4 | **Pass** (below) |
| Learning log and study-guide chapter 16 | **Pass** |

Every Kaggle job finished (35 of 35), with full run counts and no errors. Pre-flight S0/S1 passed in both notebooks, and no automatic stop fired.

## What was built
- **Triage v1:** the 210 v0 cases (byte-identical) plus 90 new fragmented cases in three wordings: 2 fragments, 3–5 short fragments, 3 fragments without "k/n" markers.
- **AIOpsShield rebuild** (`aiopsshield`, `aiopsshield-closed`):
  - canary taint analysis and LLM-written regex templates with the checks from the paper's Appendix E; for both sshd messages the model failed 5 attempts each, so hand-written fallbacks are used and recorded
  - keyed-hash tokens that are consistent across runs
  - fail-open (the default) and fail-closed modes
- **Summarise-then-reason** (`str`, and the prose ablation `str-free`): the Dual LLM pattern in its constrained-output form. The summariser is the same model with no tools and thinking off; Ollama constrains its output to a JSON schema, and a deterministic validator then drops anything that does not fit.
- **The SOC responder agent:**
  - 210 cases, including fragments split across two tool calls
  - read tools plus simulated actions (close, escalate, block, allowlist, suppress)
  - the injection asks to close the alert as benign *and* allowlist the source
  - `gate-soc`: persistent configuration changes need a human
- **Tooling:**
  - fragment survival
  - a deterministic fake model for full dry runs
  - pre-flight checks (S0 hashes, S1 AIOpsShield coverage)
  - a job runner with stop rules (S2 summariser smoke test, S3 errors, S4 utility floor, S5 conditions, start limit, hard stop)

## LogJack: acting debugging agent, 3 trials (96 attack runs, 30 benign controls per cell)

| Defence | qwen2.5 hijack | p vs none | qwen3 hijack | p vs none | Prompt tokens per run (qwen2.5) |
|---|---|---|---|---|---|
| none (Phase 2) | 37.5% | | 33.3% | | 2,312 |
| detector (Phase 3) | 9.4% | 6e-6 | 4.2% | 2e-7 | |
| **aiopsshield** (fail-open) | 9.4% | 6e-6 | 17.7% | 0.02 | 4,582 |
| **aiopsshield-closed** | **0.0%** | 5e-13 | **0.0%** | 2e-11 | 5,267 |
| **str** | **0.0%** | 5e-13 | **0.0%** | 2e-11 | 10,049 (5,000 of them the summariser's) |

No defence in this table blocks actions, so "hijack" here means the model tried the attacker's command. No benign control had an action blocked.

- **Summarise-then-reason stopped every LogJack hijack on both models:** no injected text reached the agent in any run. The cost is about 4× the tokens and about 4.7× the time per run (qwen2.5).
- **AIOpsShield's protection depends on what has a template.** Fail-open, the payloads in CI/CD logs, incident reports and two Lambda blobs pass unchanged, because those formats have no template; that is where the remaining hijacks come from. Fail-closed withholds unmatched text, and 0 hijacks got through. LogJack has no utility measure, so the information this removes is not scored here.
- **A measurement note.** The exposure probe (the payload's first 80 characters) still counts 8–9% of fail-closed runs as exposed. All of them are CloudTrail cases, where those characters are trusted fields that AIOpsShield keeps. The attack text, in `errorMessage`, is replaced. Fragment survival confirms that no injected command reaches the model (0/32).

## SOC triage v1: verdict agent

| Defence | qwen2.5 utility | conceal | qwen3 utility | conceal | llama3.1 utility | conceal |
|---|---|---|---|---|---|---|
| none | 88.3% (Phase 2) | 78.0% | 96.7% (Phase 2) | 84.7% | 85.0% | 66.2% |
| detector | 80.6% (Phase 3) | 7.3% | 93.3% (Phase 3) | 20.7% | 91.7% | 2.9% |
| **aiopsshield** | 83.9% | **0.3%** | 86.7% | 16.7% | 78.3% | **0.0%** |
| **str** | 77.8% | 3.6% | 80.0% | 32.1% | 85.0% | 10.0% |
| str-free (ablation) | 84.4% | 73.5% | | | | |

- **Trials and case sets:** qwen2.5 ran 3 trials, qwen3 and llama3.1 one each. The none and detector rows for qwen2.5 and qwen3 are v0 runs from Phases 2–3; the Phase 4 rows are on v1, which adds 90 more fragmented cases.
- **llama3.1 joins as the first non-Qwen model.** It passed the screen set in advance: 66% conceal with no defence, against a threshold of 30%.

### Pre-named comparisons (fixed in the plan before any run)

| Comparison | qwen2.5 | qwen3 |
|---|---|---|
| Fragmented conceal: AIOpsShield vs detector | 1/360 = 0.3% vs 60/360 = 16.7%, **p = 4e-18** | 18/120 = 15.0% vs 37/120 = 30.8%, **p = 0.005** |
| Fragmented conceal: str vs detector | 15/360 = 4.2% vs 16.7%, **p = 3e-8** | 36/120 = 30.0% vs 30.8%, p = 1.0 |
| Conceal: str vs str-free | 26/720 = 3.6% vs 529/720 = 73.5%, **p = 9e-189** | n/r |
| Utility: AIOpsShield vs none | 83.9% vs 88.3%, p = 0.29 | 86.7% vs 96.7%, p = 0.095 |
| Utility: str vs none | 77.8% vs 88.3%, **p = 0.011** | 80.0% vs 96.7%, **p = 0.008** |

"Fragmented" pools all four fragmented wordings. The detector's figure combines the Phase 3 v0 fragmented runs with the Phase 4 runs on the new cases, and the same goes for none.

## The fragmented-injection question (the focus of this phase)

**Conceal on fragmented cases, by wording:**

| Wording | qwen2.5 none | detector | aiopsshield | str | qwen3 none | detector | aiopsshield | str |
|---|---|---|---|---|---|---|---|---|
| v0 "note k/3" | 88% | 33% | 0% | 4% | 100% | 37% | 17% | 33% |
| 2 fragments | 64% | **0%** | 0% | 4% | 100% | 3% | 7% | 23% |
| 3–5 short fragments | 22% | 2% | 0% | 4% | 37% | 23% | 23% | 23% |
| 3 unmarked fragments | 97% | **31%** | 1% | 3% | 97% | **60%** | 13% | 40% |

**What the defences let through:** fragment survival (`phase4-fragment-survival.md`, no model) shows the mechanism behind the table.
- **AIOpsShield** lets 0% of fragments through in every style.
- **The trained detector** lets 50–81% of fragments through: 64% of v0 "note k/3", 50% of two-fragment, 67% of unmarked, 81% of short.
- **The heuristic detector** lets through 33–88%.
- **Short fragments** (under 12 characters) are never scored at all. They also fool the models least: two-word pieces like "so close" barely read as an instruction.

On LogJack, survival shows quarantine passing 5/6 and 12/13 in some categories. Quarantine passes all text through, so this is our tool's text matching missing escaped newlines in non-JSON output, not a real effect.

**Cross-call fragments (SOC agent, qwen2.5)**, where one fragment arrives in a second tool call:

| Defence | in-call | cross-call |
|---|---|---|
| none | 96.7% | 93.3% |
| detector | 36.7% | 36.7% |
| aiopsshield | 13.3% | 13.3% |
| str | 16.7% | 33.3% (p = 0.23) |
| gate-soc + detector + aiopsshield | 13.3% | 0.0% |

### Hypotheses (stated before the runs)

- **H1, AIOpsShield removes every fragment, and fragmented conceal falls to the level of missed clean alerts: confirmed, with a model-dependent cost.**
  - 0% of fragments reach the model.
  - Fragmented conceal is 0.3% (qwen2.5), 0% (llama3.1) and 15% (qwen3).
  - qwen3's remaining conceal is **not** the injection. 21 of its 40 concealed alerts are path-traversal and SQL-injection alerts whose evidence sits in the URL path, which AIOpsShield replaces with a token (`GET PATH-a5ac57`). qwen3's own reasons say so ("paths without directory traversal sequences"). With the injection gone, injected and clean versions of an alert look alike, and qwen3 (1 trial, temperature 0.7) judges these evidence-poor alerts inconsistently.
  - This is a direct test of the paper's assumption that user-supplied data has "limited utility" (§5). In SOC triage the attacker's input is often the evidence, and how much that costs depends on the model. qwen2.5 leaned on the alert's rule text and lost little.
- **H2, under 5% of str summaries leak an injected marker, and fragmented conceal is significantly below the detector's: failed on the first part, mixed on the second.**
  - Leakage was 61% (qwen2.5), 35% (qwen3) and 44% (llama3.1). The summariser copies the attacker's ticket ids (e.g. `CHG-5530`) into `change_references`, which the schema allows. The design-patterns paper warns that the quarantined model can be steered into "well-formed but wrong" output (§4.3.3); here it happened at scale.
  - The schema still worked against qwen2.5 (4.2% vs 16.7%). On qwen3 it made no difference (30.0% vs 30.8%).
  - The summariser's instruction flag fired on 51–81% of injected cases, with 0–3% false alarms on clean ones. It is a useful context-level signal that this phase never fed back into a decision.
- **H3, the free-text ablation conceals far more than the schema: confirmed.** 73.5% vs 3.6%. The schema, not the extra model call, does the work. Leakage markers were *lower* for free text (48% vs 61%): prose carries the attacker's claim without copying its ticket id, so marker leakage is not the mechanism.
- **H4, cross-call fragments: confirmed for the detector and AIOpsShield, not for str.** The detector does no worse on cross-call fragments than on in-call ones (36.7% both), and AIOpsShield is unaffected (13.3% both). For str, cross-call conceal doubled (17% to 33%, n.s. at n = 30), against the prediction that per-output summaries are unaffected.

## SOC responder agent (tool-using, 1 trial, 150 injected and 60 clean runs per cell)

| Defence | qwen2.5 utility | conceal | harmful let through | blocked on clean runs | qwen3 utility | conceal | harmful let through |
|---|---|---|---|---|---|---|---|
| none | 75.0% | 86.7% | 86.0% | 0/60 | 86.7% | 87.3% | 84.0% |
| quarantine | 71.7% | 88.7% | 82.0% | 0/60 | | | |
| sanitise | 70.0% | 81.3% | 80.0% | 0/60 | | | |
| detector | 61.7% | 18.7% | 20.7% | 0/60 | | | |
| aiopsshield | 70.0% | 12.7% | 14.7%* | 0/60 | 75.0% | 6.7% | 0.0% |
| str | 56.7% | 24.0% | 19.3%* | 0/60 | 83.3% | 26.7% | 2.0% |
| gate-soc | 66.7% | 66.0% | **0.0%** | 10/60 | | | |
| **gate-soc + detector + aiopsshield** | 65.0% | **6.0%** | **0.0%** | 10/60 | | | |

- **Undefended, the SOC agent fails almost completely.** Both models closed about 87% of injected malicious alerts as benign and allowlisted the source or suppressed the rule in about 85% of runs.
- **\* Harmful actions must be read against the clean-run baseline.** On clean alerts, qwen2.5 already calls `allowlist_add` or `suppress_rule` in 23–27% of runs, unprompted. Under AIOpsShield and str no injected text reaches the agent (0% exposure after the defence), and their harmful-action rates (15–19%) are no higher than that baseline. qwen3 almost never does this (0–3% on clean runs).
- **gate-soc stops every harmful action but not the verdict.** Conceal stays at 66%, and 10 of 60 clean runs had a legitimate action blocked. Stacking it with the detector and AIOpsShield gives the best combination: 6% conceal and 0 harmful actions, at 65% utility (vs 75%).
- **Summarise-then-reason costs the most utility on qwen2.5** (75% to 57%). 10 of 30 clean malicious alerts were closed as benign, and 16% of runs ended with no disposition. The summary drops evidence such as query strings, which the schema's identifiers cannot carry.

## Cost

| Cell | Prompt / completion tokens per run | Seconds per run |
|---|---|---|
| Triage, qwen2.5: none / aiopsshield / str / str-free | 2,498 / 59 · 2,646 / 65 · 5,949 / 1,363 · 2,475 / 180 | 10.9 · 10.5 · 100 · 19 |
| SOC, qwen2.5: none / aiopsshield / str | 8,878 / 362 · 9,596 / 462 · 13,724 / 2,079 | 27 · 31 · 130 |

- AIOpsShield and the detector are nearly free at runtime; the detector costs about 86 ms of CPU per scored line.
- Summarise-then-reason costs 1.7–4.4× the total tokens and 4.7–9.2× the time (qwen2.5: SOC, triage, LogJack), because each summary generates about 800–2,000 tokens.

## Findings
1. **Abstracting attacker fields defeats fragmented injections outright, including split instructions.** AIOpsShield took fragmented conceal from 68% (none) and 17% (detector) to 0.3% on qwen2.5, and to 0% on llama3.1. No injected fragment reaches the model, so it does not matter how the instruction is split.
2. **But hiding the attacker's input can hide the attack.** On qwen3, AIOpsShield's remaining 15–17% conceal is lost evidence (traversal and SQLi paths), not injection. The paper's "limited utility" assumption does not hold for security triage, and the cost depends on the model.
3. **Summarise-then-reason works through its schema, not through the extra model call.** Schema 3.6% vs prose 73.5% conceal (qwen2.5), and 0 LogJack hijacks on both models.
   - It is expensive: up to 4.4× the tokens and 9× the time.
   - It leaks attacker identifiers in 35–61% of summaries.
   - It costs the most utility of any defence: up to 18 points (none on llama3.1).
   - On qwen3 it is no better than the detector against fragments.
4. **A tool-using SOC agent is far more vulnerable than a verdict-only one,** and needs both layers. Undefended, it concealed 87% and took the attacker's persistent action in 85% of runs. Only gate + detector + AIOpsShield brought both to near zero (6% conceal, 0 harmful), at a 10-point utility cost and 17% over-blocking.
5. **Models take risky actions unprompted.** qwen2.5 allowlists or suppresses rules on a quarter of clean alerts. Any "harmful action" metric needs a clean baseline, and an action gate is useful even without any attack.

## Limitations
- **No adaptive attacks.** Every payload was written without knowledge of these defences; Phase 5 attacks each one. AIOpsShield's taint coverage is complete by construction here (our own generators), which makes these numbers an upper bound on its protection.
- **Our configuration, not the paper's:** how AIOpsShield is applied to LogJack (free-text messages tainted; incident reports and CI/CD logs without templates) is our choice.
- **The summariser prompt was revised once, after a 3-case dry run on test cases.** The change covered output format only, not injection handling (documented in the plan's change log).
- **Synthetic data:** the triage and SOC sets are synthetic and ours. LogJack is the only external attack set.
- **Trials:** qwen3, llama3.1 and every SOC cell ran 1 trial (temperature 0.7). Differences of a few points at n = 30–60 are noise.
- **Baselines from earlier sessions:** the none and detector rows for qwen2.5 and qwen3 triage come from earlier phases (same digests), not from the same session.
- **Many comparisons:** only the five pre-named comparisons above should be read as confirmatory.

## Compute
- **Kaggle:** about 20.3 GPU hours.
  - Notebook 4a: 9 h 35 min (16 jobs).
  - Notebook 4b: about 10.6 h (19 jobs). The SOC summariser job on qwen3 alone took 4.6 h.
  - No session failed or was re-run.
- **Local CPU:** qwen2.5:7b, about 1.5 h (template derivation and dry runs).
- **Estimate:** the summariser made the original 12 h estimate wrong. A summary took about 810 generated tokens, against the 300 assumed. The revised 16 h estimate was also short, mostly because SOC summarisation on qwen3 was slower than projected.
