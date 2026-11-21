# Positioning: what `log-firewall` adds

**Approved by the user on 2026-11-20**, together with the three decisions at the end. Drafted 2026-11-19. The evidence is in `docs/related-work.md`.

**Headline:** *Do log-injection defences survive an attacker who knows they are there?* `log-firewall` is the installable library the experiments run on.

**On being "first":** as of 2026-11-19 we found no released, log-aware defence library with a comparison of defences. General prompt-injection libraries do exist (LLM Guard, Rebuff, NeMo Guardrails, vendor gateways), but they are not log-aware, and none comes with an adaptive evaluation on log attacks. Search again before any release or paper submission, especially for an AIOpsShield code release.

## Stop check: passed, with two near-misses

No published work ships an **installable** defence **together with** a comparison of defences on log-borne injection.
- **AIOpsShield** (USENIX Security 2026) is a telemetry-sanitising defence of the kind we plan, but it is not released. The repo holds only the AIOpsDoom attack tool. It was tested only against its own attack, with no adaptive attacks.
- **LogPrompt-Inject** compares 7 lightweight defences on SOC triage across 9 models. It is research scripts with no licence and no package, and no adaptive attacks.

So the project goes ahead as a separate library. We cite both, reproduce AIOpsShield from its description, and offer it to its authors as a comparison point.

## The gap we fill

Existing work proves that log lines can steer agents, and that some defences reduce this *on the authors' own data, against fixed payloads*. Nobody yet offers:

1. **A defence layer people can `pip install`** that knows about log structure (fields, formats, trusted vs attacker-writable parts).
2. **One comparison across several published attack sets**, so a defence is not judged only on the data it was designed for.
3. **Adaptive attacks against each defence**, written with knowledge of that defence. Every prior work lists this as missing.
4. **The cost of each defence** in clean-task accuracy, latency and tokens, next to its attack success rate.
5. **Per-model results**, because the same defence helps one model family and hurts another (LogPrompt-Inject).

Revised pitch: *"Published work shows that a log line can talk an agent into the wrong verdict, and that defences tested on their own data look good. `log-firewall` is an installable defence layer, plus a table that tests each defence on other people's attacks, against attacks written to beat it, on several models, with the cost shown next to the benefit."*

## What we do *not* claim as new

| Defence in the original plan | Prior version | Our framing |
|---|---|---|
| Quarantine wrapping | Spotlighting (LogInject, NetInjectBench, Watchtower "structured", LogPrompt-Inject) | Baseline we package; we test how it holds up as context grows |
| Field-level sanitising | Regex filter (LogInject), keyword scrubber (Watchtower), allowlisting (LogPrompt-Inject), field abstraction (AIOpsShield) | Our contribution is the log-format-aware version plus AIOpsShield reproduced, under adaptive attack |
| Detector | Commercial guardrails fail on logs (LogJack, AIOpsDoom) | New: trained on log-format data with whole attack families held out. May still fail, and we report it |
| Summarise-then-reason | Dual-LLM / design patterns (arXiv 2506.08837) | Applied to logs; "more evidence" already failed (NeurIPS WS), so this is a real test, not a sure win |
| Tool-call policy gate | NetInjectBench metadata gate (0/240) | Reproduced as a baseline; we test it where trusted metadata is partial or missing |
| Verdict consistency check | Output validation (LogInject) | Variant; measured with its extra-call cost |

## Data we can use (decides Phase 1)

- **Usable now:**
  - LogJack payloads (MIT, can redistribute with the notice)
  - AIOpsDoom generator (Apache-2.0, generates payloads)
  - LogHub benign logs (licence to check)
- **Not available:** LogInject-1.0, NetInjectBench, Watchtower and the NeurIPS poster data. Options: ask the authors, or rebuild payloads from the published taxonomies (credited, and labelled "reconstructed").
- **Visible but unlicensed (cite, do not copy):** LogPrompt-Inject, the AIT repo, the pilot repo.

Consequence: Phase 1 starts with LogJack, in a local copy with simulated tools. "Six published attack sets" in the original plan becomes realistically **one released set, one generated set (AIOpsDoom) and one or two reconstructed sets**. The README must say so.

## Risks

- **Frontier models may already be robust to naive payloads**, so the defence table could show tiny effects. Mitigation: include vulnerable open-weight models through Ollama, and treat adaptive attacks as the main measure.
- **AIOpsShield's code may be released** during the project. That is good: we switch from reproducing it to running theirs.
- **ReliOps** (Cairo University) is working on a similar defence comparison for on-call agents, built on AIOpsLab. Possible overlap. The user may want to contact them.
- **Rigour:** papers in this area contain inconsistencies (LogInject reports different numbers for the same quantity; LogJack's payload counts differ). We quote the source table, not the abstract.

## Decisions (approved 2026-11-20)

1. The positioning above is approved.
2. AIOpsShield, rebuilt from the paper, is added as the main defence under test. The "verdict consistency check" is dropped, so there are still six defences: quarantine, sanitising, detector, summarise-then-reason, policy gate, AIOpsShield-style abstraction.
3. Where data is not released, payloads are rebuilt from the papers' descriptions, labelled "reconstructed" and credited. Contacting authors is optional; the user would do it, and the project does not wait for replies.
