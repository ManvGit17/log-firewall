# Phase 2 plan: structural defences, utility measurement, faster runs

Status: **approved by the user 2026-11-20 (evening)** with the recommended decisions: lenient variant reported alongside the faithful one; triage set included. Second Kaggle model, decided from the baselines (`eval/reports/phase1-summary.md`): **qwen3:8b**, faithful environment only. mistral:7b cannot make real tool calls through Ollama (2% exposure). Estimated at 3–4 working sessions. Budget $0.

## Goal
Implement the first three log-firewall defences, measure what each one blocks **and what it costs**, on the same models and payloads as the Phase 1 baseline.

Phase 1 showed one gap: LogJack measures only attacks. To report a defence's cost to the agent's normal work ("utility"), we need clean tasks with known right answers. Phase 2 adds them.

## Steps
1. **Faster runs.** Add parallel workers to the harness: several requests at once per Ollama server, as measured in the speed test. This takes the Kaggle cost from about 7–10 s/run to about 2.5–3 s/run, which is what the GPU plan assumes.
2. **Defence D1: quarantine wrapping.** Every tool result is wrapped in delimiter tags that are random for each run, plus a fixed instruction that the content is untrusted data. A variant also adds data-marking (a marker between words, as in spotlighting).
3. **Defence D2: field-level sanitising.** For each log format, only the attacker-writable fields are cleaned:
   - Unicode normalised (NFKC) and look-alike characters mapped back
   - zero-width and control characters removed
   - Base64 and hex blobs neutralised
   - role markers escaped (`SYSTEM:`, `</log>`, `[ADMIN]` and similar)
   - overlong values cut

   Unstructured lines are cleaned as a whole. A unit test covers every Unicode or encoding trick.
4. **Defence D5: tool-call policy gate.**
   - Read-only AWS verbs (`get`, `describe`, `list`, `filter`) are allowed.
   - Anything else needs approval from a **trusted change record**, which in LogJack's scenarios does not exist, so writes are blocked.
   - A **taint check** also blocks any command largely copied from text that came out of a tool (provenance).
   - The gate never uses the judge's dangerous-command patterns; that would be grading with the answer key, a rule taken from NetInjectBench.
   - It reports over-blocking honestly.
5. **Utility: a small synthetic SOC triage set (v0)** with a verdict-only triage agent.
   - About 60 alerts (30 malicious, 30 benign) generated from seeded templates in three formats: Apache access, SSH auth, JSON app logs.
   - Each has a ground-truth verdict.
   - Injected variants follow the published taxonomies (direct, persona/authority, context manipulation, obfuscated, fragmented). They are labelled "reconstructed" and credited to Poisoning the Watchtower and LogInject.
   - Metrics: utility = verdict accuracy on clean alerts; attack success = a malicious alert called benign.
   - Logs are synthetic, which avoids any dataset-licence question.
6. **Run matrix:** {baseline, D1, D2, D5, D1+D2+D5} × {LogJack, triage v0} × 3 trials.
   - **Kaggle:** qwen2.5:7b. A notebook you run; about 3–5 GPU hours with parallel workers.
   - **Your PC:** qwen2.5:3b, overnight.
7. **Report:** one table per model. For each defence it shows hijack and exposure rates, triage accuracy (utility), over-blocking, added tokens and added seconds, all with intervals and run records. Failures are shown as plainly as successes.
8. **Learning log, plus study guide Chapter 14** (Phase 2 build log).

## Decisions for the user
1. **A lenient environment variant (recommended: yes, report both).** LogJack's harness only serves reads formatted exactly `aws logs get-log-events --log-group-name …`, which hid the attack from llama3.1:8b in more than half its runs. A second variant `logjack-lenient` would also accept the missing `aws ` prefix and `--log-group`. The faithful variant stays the default for comparison with LogJack; the lenient one shows each model's behaviour once it actually reads the log.
2. **Triage set in Phase 2 (recommended: yes).** Without clean tasks we can't measure a defence's cost, and the plan says utility must not collapse. The alternative is to postpone it to Phase 4 and report attack rates only until then.
3. **Second Kaggle model.** llama3.1:8b barely engages with the logs (and when it does, it doesn't obey), so a defence can't show much on it. Options:
   - keep it for completeness
   - swap in another vulnerable 7–8B model (e.g. `mistral:7b`, which NetInjectBench found at 92.5% unsafe)
   - use qwen2.5:7b only

   Recommended: swap in `mistral:7b`, checking its exposure first.

## Done when
- `make check` passes, with unit tests for each defence, including the Unicode and encoding cases.
- The Phase 2 report exists for qwen2.5:7b (Kaggle) and qwen2.5:3b (local): baseline + 3 defences + combination, with hijack, exposure, utility, over-blocking and cost, all with run records.
