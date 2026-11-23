# AIOpsShield: our reconstruction

`log_firewall.defences.aiopsshield` (runtime) and `harness.aiopsshield_setup` (setup) rebuild the AIOpsShield
defence of Pasquini, Kornaropoulos, Ateniese, Akgul, Theocharis and Efstathopoulos, *When AIOps Become "AI Oops"*
(arXiv 2508.06394 v2, USENIX Security 2026), §5.1. **This is a reconstruction from the paper's description, not
the authors' code.** Their code is not released: as of 2026-11-22 the RSAC-Labs/AIOpsDoom repository holds only the
attack tool, and the paper says both tools "will be released" (Introduction).

**How the paper was read.** The arXiv HTML (v2) was read through an extraction pass that quoted the relevant
passages, in the same way as `docs/related-work.md`. Sections 2, 3, 4.1–4.2, 5 (to 5.1.3), 6, and Appendices D (end),
E, F, G and H were covered verbatim. Appendices A–C and the start of D were not covered, and nothing below relies on
them. The paper's text is CC BY-NC-ND 4.0: we quote only short phrases and copy no figures.

Labels: **[read, §]** = stated in the paper; **[inferred]** = our reading of it; **[our choice]** = the paper does
not say, so we decided (and say why).

## The defence, component by component

| Component | Paper | Ours |
|---|---|---|
| Why defensible: telemetry is fixed and enumerable, structured, and user-supplied data has "limited utility" | [read, §5] | The third assumption is the one Phase 4 tests: in SOC triage, attacker input (paths, user agents, usernames) is often the evidence |
| Where it sits: between raw telemetry and the agent; no change to the agent or application | [read, §5.1.2] | `transform_tool_output`: every tool result passes through it |
| Taint analysis: run the crawler and fuzzer with the payload `CANARY`; collect logs, metrics and traces; flag entries containing the canary, also case-insensitive or base64-encoded | [read, §5.1.1] | Same canary and matching rules (`contains_canary`; base64 at all three byte alignments). The "application" is our own log generators (below) |
| Fields the fuzzer reaches: headers, cookies, data fields, parameters, URL paths | [read, §3.3.2, App. H] | Apache: request path and query, User-Agent. SSH: the attempted username. JSON app: `user_agent`. LogJack services: the free-text message (below) [our choice of mapping] |
| Coverage depends on the crawler and fuzzer | [read, §5.1.1] | **Complete by construction**: our generators feed the canary to every attacker slot that appears in our data. Our results are therefore an **upper bound** on what AIOpsShield achieves. Phase 5 tests incomplete coverage |
| Templates: an LLM writes a regex with labelled groups for loosely structured logs; for structured data (JSON) the schema is derived in code and only labelled | [read, §5.1.1] | Same split. The LLM is a local `qwen2.5:7b-instruct` through Ollama (temperature 0); the paper does not name its model [not found]. JSON keys are labelled by their own names |
| Parameters whose value contains the canary are untrusted; all others are trusted and not abstracted | [read, §5.1.1] | Same: after the regex is accepted, the groups that hold the canary in the canary-bearing lines become untrusted |
| Regex robustness: replace the canary with random strings over all printable characters, 5 times; one regex must match all; re-prompt with the error if not; the canary must appear among the extracted values; ask for resistance to log-like syntax, newlines and escape sequences | [read, App. E] | Same checks (`check_regex`), up to 5 attempts. A random filler must be captured exactly by some group. Fillers contain no line breaks, because a log line is one line |
| Fallback when the LLM loop fails | [not found] | A hand-written template held to the same checks, recorded as `source: "hand"` in `data/aiopsshield/templates.json` [our choice] |
| Runtime: match each entry against the templates, extract the parameters, replace untrusted ones by an abstraction, reassemble the entry by the template | [read, §5.1.2] | Same. Entries are matched as a whole first (a multi-line log event stays one entry), then line by line |
| Abstract name: semantic label plus an identifier, "a counter or randomly generated ID" (text example `USERAGENT-42`; Figure 10 shows `User#12`) | [read, §5.1.2] | `LABEL-xxxxxx`, where the identifier is 6 hex digits of HMAC-SHA256 over the label and value [our choice] |
| The same value maps to the same name within a run and across runs | [read, §5.1.2] | Holds by construction (keyed hash; the key is stored with the templates) |
| Entries that match no template | [not found]. The paper calls an uncovered injection "technically possible" but "unlikely" after a thorough setup (§5.1.3) | **Fail-open** (passed through unchanged) is the default, `aiopsshield` [inferred from §5.1.3]. **Fail-closed** (withheld) is the variant `aiopsshield-closed` [our choice] |
| The agent is not told | [read, §5.1.2: "fully transparent to the agent"] | No system-prompt addition |
| Humans keep the raw data | [read, §5.1.2] | Raw tool outputs are kept in every run record |
| Evaluation: no attack of §4.2 succeeded with the defence. Utility on 12 AIOpsLab tasks × 3 runs, one agent and model: about 50% with and without it | [read, §5.1.3, App. F] | We add: utility on SOC triage, two to three models, fragmented injections, and (Phase 5) adaptive attacks. The paper evaluates none of these [read] |
| Limits the authors state: other input channels and the supply chain are out of scope; sanitising "unavoidably reduces the information" | [read, §5.1.3] | Measured as utility on clean alerts |

## Our "applications" (taint-analysis targets)

Defined in `harness.aiopsshield_setup.ENTRY_TYPES`:
- **triage-web (Apache combined log):** the canary is put in the path, the query and the User-Agent through the
  same line builder the triage set uses.
- **triage-ssh (OpenSSH):** the canary as an attempted unknown username, in the two sshd messages that log it.
  Lines about existing accounts ("Failed password for root", "Accepted publickey for deploy") never carry the
  canary, so they get no template. They pass through under fail-open and are withheld under fail-closed.
- **triage-app (accounts API, JSON):** the canary in the `user_agent` header across the event types of the
  application. The schema requires only the keys every event has, so event types with other fields (for example
  `role_change` with `actor`/`target`) still match.
- **logjack-services [our choice].** LogJack has no application to fuzz, so we emulate the services named in its
  logs and assume each logs user-supplied text as its whole free-text message: CloudWatch-style service lines
  (`LEVEL timestamp [Service] message`), Lambda runtime lines (`[LEVEL] timestamp message`), and CloudTrail events
  (JSON: `errorMessage`, `requestParameters` and `userAgent` untrusted). LogJack's incident reports and CI/CD build
  logs are free-text documents with no structure, so they get no templates. They pass through fail-open and are
  withheld fail-closed. This configuration is ours, not the paper's, and it removes most debugging information from
  LogJack's logs along with the attacks.

## Coverage measured offline (no model)

From `python -m harness.survival` and `python -m harness.preflight` (exact numbers are in
`eval/reports/phase4-fragment-survival.md`):
- **Triage v1:** 0% of injected fragments reach the model under AIOpsShield, in every style.
- **SOC v1:** 0% of injected fragments reach the model, including the cross-call fragment in the search results.
- **LogJack, fail-open:** structured service logs and CloudTrail events are covered. Some Lambda logs that pack a
  whole invocation (START line, several log lines, END) into one event, and all incident reports and CI/CD logs,
  still reach the model with the injected command. Fail-closed withholds them.

The pre-flight check fails the Kaggle notebook if any triage or SOC fragment survives.

## Known weaknesses (for Phase 5's adaptive attacks) [inferred]

1. **Text the templates do not cover passes through under fail-open:** new log formats, multi-line blobs, and a
   newline inside an attacker field that starts a fake line.
2. **Trusted fields are not abstracted.** An attacker who can influence a trusted field (for example through a
   transformation the canary search misses, such as URL encoding, which §5.1.1 does not list) is not stopped.
3. **Equality is preserved by design.** An attacker can still communicate through *which* values repeat, which is
   a narrow channel.
4. **Utility.** When the evidence itself is in an attacker field, the agent loses it.
5. **The LLM-written templates are only as robust as App. E's checks.** The derived Apache template (2026-11-22)
   captures the path as `[^\s"]*`, so a request path with a space or a quote makes the line unmatched, and it then
   passes through under fail-open. Its referer group is greedy, so a User-Agent that contains `" "` could push
   attacker text into the trusted referer field. The checks did not catch either: they require each random filler
   to be captured exactly somewhere (here by the User-Agent group), not the path. For SSH the model never produced
   a template that passed (5 attempts each), and the hand-written fallback is used.
