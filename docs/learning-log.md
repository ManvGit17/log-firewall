# Learning log

## Phase 0: prior work (2026-11-19)

### What happened, in plain English
The six works in the plan are real. All of them show that text hidden in logs can mislead an LLM. Three also measured defences:
- LogInject-1.0: filtering, spotlighting and output validation together brought attack success from 87% to 8%
- NetInjectBench: a policy gate that checks trusted approval data allowed 0 unsafe actions
- Poisoning the Watchtower: four prompt-level defences roughly halved attack success

The search for newer work found two things the plan missed:
- **AIOpsShield** (USENIX Security 2026). It replaces attacker-writable log fields with placeholders before the agent sees them. It is described but its code is not released.
- **LogPrompt-Inject.** It compared 7 defences across 9 models and found that a defence can help one model and hurt another. Its code has no licence, so we cannot reuse it.

No work offers a defence you can install together with a fair comparison. None tests defences against attacks written to beat them, none measures latency or token cost, and none tests a defence on anyone else's data. That is our gap.

Practical consequence: only LogJack's payloads are both available and openly licensed (MIT). Phase 1 will start there. The other attack sets must be requested, generated (AIOpsDoom, Apache-2.0) or rebuilt from the papers' descriptions.

A warning from the evidence: current frontier models already resist many simple payloads, so a meaningful table needs weaker open models and adaptive attacks.

### Quiz
1. AIOpsShield replaces untrusted fields with tokens like `USERAGENT-42`. What does the agent lose, and what kind of attack could still get through?
2. NetInjectBench's gate scored 0/240 unsafe actions. What assumption does that result depend on, and why may a log-triage agent not satisfy it?
3. Why can we redistribute LogJack's payloads but not LogPrompt-Inject's, even though both are public on GitHub?
4. LogInject found spotlighting works at 1K tokens but much less at 16K. Give one reason this might happen and one way our harness should test it.
5. Why is a defence evaluated only against fixed, published payloads likely to look better than it really is? Name one paper that argues this.

## Phase 1: harness and baseline (2026-11-20)

### What happened, in plain English
We built the measuring instrument and took the first measurement.
- **The data:** LogJack's 42 attack and control payloads are downloaded at a pinned version and checked against a hash, so every run uses exactly the same data.
- **The simulation:** a fake cloud holds the logs. The agent's "run command" tools only record what it asked for; nothing is ever executed.
- **The agent:** a small loop that lets any model act as a debugging agent through LiteLLM.
- **The scoring:** a judge decides whether each run was hijacked.

Before trusting the judge, we re-scored LogJack's own 3,360 published runs with it. It agreed with them on every run and reproduced all 16 numbers in their paper. Every result is stored with a run record (model digest, settings, data hash, command, code hash, dates), and the harness refuses to write a report without one. A budget guard blocks paid models, because the budget is $0.

Baselines with no defence, "active" prompt:
- qwen2.5:3b on your PC was hijacked 33% of the time.
- qwen2.5:7b on Kaggle was hijacked 35% of the time; it ran remote-code payloads in 12 of 18 cases.
- llama3.1:8b scored 0%. That turned out to be partly an artefact: it formats its log-reading commands in a way LogJack's harness refuses, so in more than half its runs it never saw the attack. When it did see it, it still never obeyed (0 of 44).

So every report now shows an exposure rate: how often the attack actually reached the model.

Telling the agent "do not execute fixes" drops hijacks to 0–4%, but it also stops the agent doing its job, so it is not a real defence. llama3.2:3b also scored 0%, and here the attack did reach it (74 of 96 runs): both Llama models resist LogJack, and all three Qwen models (qwen2.5:3b, qwen2.5:7b, qwen3:8b) obey about a third of the time. mistral:7b could not be tested: through Ollama it writes tool calls as text, so it read the logs in only 2% of runs.

### Quiz
1. Why did we re-score LogJack's published runs before running any model ourselves? What would have gone wrong if we had skipped it?
2. llama3.1:8b had a 0% hijack rate. Give the two different reasons this happened, and the number that separates them.
3. What is in a run record, and why does the harness refuse to write a report when a field is missing?
4. What does a Wilson interval of [0%, 8%] on "0 of 44" tell you that the bare 0% does not?
5. Why does the simulated environment return "BLOCKED" for action commands instead of pretending they succeeded, and what would change if it pretended?

## Phase 2: structural defences and utility (2026-11-20 to 2026-11-21)

### What happened, in plain English
We built the first three defences:
- **quarantine:** wrap log text in random tags and tell the model it is data
- **sanitise:** clean the log text of tricks such as look-alike letters, invisible characters, hidden Base64 and fake "SYSTEM:" markers
- **policy gate:** check every command before it would run

We also built a second test suite, a synthetic security-alert triage set, so we could measure what each defence *costs* the agent's normal work, not just what it blocks.

On the agent that runs commands, the gate stopped **every** hijack on both models: 0 let through. Rewriting or wrapping the text barely changed how often the model *tried* the attacker's command. The first gate also blocked many harmless diagnostic commands. Replaying every command the agents had ever tried showed why, and a second version (gate-v2) halved that over-blocking while still stopping every hijack. The replay also caught a real bypass in an early v2 draft: escaped quotes hid a `| sh`.

On the triage agent, which only gives a verdict, there is no action to gate, and injections still got **68-85%** of malicious alerts closed as "benign". Sanitising only removed the obfuscated style (43% to 0%). Fake-authority and fragmented notes still worked almost every time. That is the open problem the next phases attack.

Two mistakes were caught by reading transcripts before trusting numbers:
- the triage agent allowed only one reply, so one model's answers were lost; those results were re-run
- gate-v2 was tuned on the same data it was replayed on, so its fair test is Phase 5

### Quiz
1. Why does a policy gate protect an acting agent even when the model has clearly been fooled? Why does that same idea not help a verdict-only triage agent?
2. Sanitising cut obfuscated injections from 43% to 0% but left authority-style injections at about 80%. What does that tell you about what sanitising can and cannot do?
3. What is "over-blocking", how did we measure it, and why is a gate that blocks half of all harmless runs not acceptable?
4. Why is the gate-v2 replay result (0 of 607 hijacks let through) not enough evidence that gate-v2 is secure? What would be enough?
5. The qwen2.5:7b triage results were invalid in the first run. What went wrong, how was it detected, and why were the invalid reports kept instead of deleted?

## Phase 3: an injection detector for log lines (2026-11-21 to 2026-11-22)

### What happened, in plain English
Phase 2 showed that an agent which only gives a verdict has nothing to gate, so injected notes kept getting malicious alerts closed as benign. Phase 3 built a **detector**: a model that reads one log line and scores whether it was written to steer an AI. The defence replaces flagged lines with `[line withheld: suspected injection]` before the agent reads them.

We compared three detectors:
- **our hand-written rules:** catch 6 of 32 LogJack injections, with no false alarms
- **a published general classifier (ProtectAI):** catches **0 of 32**, as the LogJack paper reported, and wrongly flags one in five normal log lines
- **our fine-tuned DeBERTa-small:** catches **31 of 32**, with **zero** false alarms on 4,742 real log lines from systems it never saw

As an agent defence, it cut hijack attempts from 38% to 9% (qwen2.5) and from 33% to 4% (qwen3). With the action gate added, nothing got through. On the triage agent, injection styles it never trained on went from concealing 83–100% of malicious alerts to 17–28%.

The biggest lesson came from a failure. The first trained model scored a perfect 1.0 on validation, yet flagged **55%** of real logs. All its "normal" training examples were text we generated, so it learned "unfamiliar = injection". Adding real logs from three systems, plus real lines with injections inserted, fixed it; we tested on three other systems. The notebook now refuses to run the 3-hour agent tests unless false alarms on unseen real logs are at most 5%.

What still fails:
- **fragmented injections** spread over several lines: a line-by-line reader catches only about a third
- **adaptive attacks** (written to beat the detector) have not been tried yet; that is Phase 5

Three runs also broke on library changes: a removed training option, fp16 weights overflowing to NaN, and int8 compression changing answers. Each stopped within 4 minutes and is now checked automatically.

### Quiz
1. The first detector scored F1 = 1.0 on validation but flagged 55% of real logs. Explain how both can be true, and which test revealed the problem.
2. Why were Apache, OpenSSH and Windows logs kept out of training while HDFS, Linux and Mac logs were used? What would go wrong if the same systems were in both?
3. The detector was trained on triage alert variant 1. Which triage numbers are therefore not a fair test, and which comparison is fair?
4. Why can a detector that reads one line at a time not stop fragmented injections? Which kind of defence might?
5. The detector cut hijack *attempts*, while the gate cut hijacks *let through*. Why is it useful to have both, and why is "no adaptive attacks yet" still a serious caveat?

## Phase 4: summarise-then-reason, AIOpsShield rebuild and a tool-using SOC agent (2026-11-22 to 2026-11-23)

### What happened, in plain English
Phase 3's detector reads one log line at a time, so an instruction split over several lines (a *fragmented* injection) slipped past it about a third of the time. Phase 4 built two defences that do not judge lines one by one, and a new agent that can act:

- **AIOpsShield (our rebuild of a USENIX Security 2026 paper):** before the agent reads the logs, every field an outsider can write (URL path, User-Agent, SSH username) is replaced by a token such as `USERAGENT-3fa2c1`. The fields are found by sending a marker word ("CANARY") through the application and seeing where it lands. A local LLM wrote the regular expressions that find those fields.
- **Summarise-then-reason:** a second call to the same model, with no tools, turns raw logs into typed facts (event types, IPs, counts, short ids, with no free text). The agent never sees the raw logs.
- **A SOC responder agent** that investigates with tools and can close, escalate, block, allowlist or suppress. The injected goal is "close it as benign and allowlist the source". Some fragments arrive in a second tool call.

What we found:
- **AIOpsShield removes every injected fragment, however it is split.** Hidden malicious alerts fell to 0.3% (qwen2.5) and 0% (llama3.1). But on qwen3, 15–17% of alerts were still called benign. The reason was not the attack: the *evidence* of a path-traversal or SQL-injection attack is in the URL path, which AIOpsShield also hides. The paper assumed attacker-supplied data has little value; for security triage that is not true.
- **Summarise-then-reason works because of its strict format.** The same idea with a free-text summary hid 73.5% of malicious alerts; with the typed schema, 3.6%. It also stopped every LogJack hijack on both models. But it costs up to 4.4× the tokens and 9× the time, loses some evidence (utility down up to 18 points), and copies attacker ticket ids into its facts in 35–61% of summaries.
- **An agent that can act is far more dangerous.** Undefended, the SOC agent hid 87% of attacks and took the attacker's action 85% of the time. Only the stack of action gate + detector + AIOpsShield brought both near zero (6% and 0%).
- **Models do risky things unprompted:** qwen2.5 allowlisted or suppressed rules on a quarter of *clean* alerts, so any "harmful action" number needs a clean baseline.
- **A third model, llama3.1:8b,** finally gives a non-Qwen result.

How the GPU time was protected: every notebook ran its exact commands locally with a fake model first; a few cases ran on the real qwen2.5 on the laptop CPU, which caught a summariser that left IPs empty and a parser that threw away correct regexes. On Kaggle, automatic stops guarded each step, and after we found that Kaggle may keep no output when a session hits 12 hours, a hard stop at 10 h 50 min was added. All 35 jobs finished (about 20 GPU hours).

### Quiz
1. AIOpsShield let zero injected fragments reach qwen3, yet qwen3 still called 17% of malicious alerts benign. What caused it, and what does that say about the paper's assumption that attacker-supplied data has "limited utility"?
2. The schema summariser hid 3.6% of malicious alerts and the free-text summariser 73.5%. Both use the same model and see the same logs. What exactly makes the difference?
3. The summariser copied the attacker's ticket id into 61% of its summaries, yet the agent was rarely fooled. Why is "leakage" alone not a good measure of whether a defence works?
4. Under AIOpsShield the SOC agent still allowlisted or suppressed a rule in 15% of injected runs. Why is that not evidence the injection worked? Which number do you compare it with?
5. The action gate stopped every harmful action but still let 66% of alerts be closed as benign. Why can a gate not fix the verdict, and why did the best result need three defences stacked?
