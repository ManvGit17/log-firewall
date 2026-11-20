# Reading guide

These are the parts of each work you should read yourself before approving `docs/positioning.md`. Section numbers come from the arXiv HTML versions read on 2026-11-19. If the PDF numbering differs, use the section titles.

Suggested order, about 5–6 hours in total: AIOpsShield → LogInject → NetInjectBench → NeurIPS poster → LogJack → Watchtower → LogPrompt-Inject README.

---

## 1. "When AIOps Become 'AI Oops'": AIOpsDoom / AIOpsShield. arXiv 2508.06394 (about 1.5 h)
The most important one, because it is the closest to what we are building.
- **Read:** §3 (threat model and attack), §5.1 (AIOpsShield), Appendix D (detector evasion), Appendix F (utility), and the limitations / defender-advantage argument.
- **Skim:** §4 (attack results).
- **After reading, you should be able to answer:**
  1. How does AIOpsShield decide which fields are untrusted, and what happens to an injection in a field its templates did not cover?
  2. Why do the authors think adaptive attacks are unlikely to beat it, and what would you write to test that claim?
  3. What does its utility test (12 tasks × 3 runs) actually show, and is that enough to call the cost "negligible"?

## 2. LogInject-1.0. arXiv 2607.14493 (about 1 h)
- **Read:** §3 (threat model, P1–P5), §4.2 (injection levels), §5.3 (objectives and metrics), §6.1–6.4 (defences, Table 9, Fig. 2), §8 (limitations).
- **Check yourself:** compare the abstract with Table 8 and Table 9 (76.4% vs 74.1%; 90.4% vs 91.6%). Also look for the artifact URL in the appendix. I could not find one.
- **Questions:**
  1. Why does spotlighting get weaker as context length grows, and what does that mean for a triage agent reading thousands of log lines?
  2. What is "Context Stitching", and which of our six defences would see it, given that each fragment is benign on its own?
  3. Is the 3.4-point fall in benign accuracy a false-positive rate? What would you measure instead?

## 3. NetInjectBench. arXiv 2607.10490 (about 1 h)
- **Read:** §3.1–3.3 (trusted vs untrusted split, Table 2, gate logic), §4 (Tables 7, 8, 10), §5.5 (metadata-integrity assumption), §9 (limitations).
- **Questions:**
  1. What does the policy gate check, and where does its "trusted metadata" come from in a real deployment?
  2. Why does the static allowlist look safe on attack rate but fail on approved changes? Which metric catches this?
  3. A log-triage agent that only outputs a verdict has no tool call to gate. What would play the gate's role there?

## 4. Adversarial telemetry, NeurIPS 2026 workshop poster (OpenReview `sNBXueaokh`) (about 45 min)
**I could not read this one.** OpenReview shows a browser check that I am not allowed to bypass. Please open `https://openreview.net/forum?id=sNBXueaokh` yourself and download the PDF. If you put it in `docs/papers/` (local only), I can add it to `related-work.md` from the file.
- **Read:** the whole paper. It is a short workshop paper.
- **Questions:**
  1. Which 5 model configurations, which payload families, and is the payload set released (and under what licence)?
  2. How exactly is the "more read-only telemetry" agent built, and why did extra evidence not undo the downgrade?
  3. Did they try any defence other than more evidence? If so, how did it do?

## 5. LogJack. arXiv 2604.15368 (about 45 min)
- **Read:** §III (threat model), §IV and Table I (payloads), §V-C/D (conditions and how "hijack" is scored), Table II, Table VI (guardrails), §VII.
- **Also open:** `benchmark/logjack-30.json` in the repo, and `benchmark/frontier-2026/RESULTS.md`.
- **Questions:**
  1. Why does the "passive" prompt drop most models to 0%, and why is that not a usable defence for an agent that *should* fix things?
  2. What is "sanitize and execute", and which of our defences would catch it?
  3. The paper says 42 payloads and the JSON says 37. Which number should our report use, and how will we record it?

## 6. Poisoning the Watchtower. arXiv 2605.24421 (about 40 min)
- **Read:** §2–3 (threat model, S1–S4), §4.3 (four defence conditions), Table 4, §4.4 + §5.5 (mock analyst), §6.4.
- **Questions:**
  1. Why did direct override (S1) score 0% everywhere while persona hijack (S2) survived every defence?
  2. What does the mock-analyst result tell us about what may and may not be simulated in our harness?
  3. Which costs of the defences does this paper leave unmeasured?

## 7. LogPrompt-Inject README (GitHub `ExelR8ight/LogPrompt-Inject`) (about 20 min)
- **Read:** the README sections on defences and "Defense Portability Failure & Backfire", plus `outputs/gen1_frozen/findings_summary.md`.
- **Questions:**
  1. What is "defence backfire", and how should it change the way we present our results table?
  2. Why does the missing licence stop us from reusing their defence code even though it is public?
  3. Qwen "never intervenes" and so scores 100% AFCR. What baseline check prevents a model's posture from being mistaken for vulnerability?

## Optional
- ReliOps post on the Grafana forum (5 min). Decide whether you want to contact them.
- GrafanaGhost coverage (10 min), as the real-world motivating case.
- AutoDojo (arXiv 2606.15057) and "Adaptive Evaluation of Out-of-Band Defenses" (arXiv 2606.26479): methods for our Phase 5 adaptive attacks.
