# log-firewall

**Defences for LLM agents that read logs, tested against published and adaptive log-injection attacks.**

> **Status: early development (Phase 1 of 6).** There are no results yet and nothing is released. Do not use this in production.

## The problem
An attacker can write text into your logs without logging in: a URL, a User-Agent header, a username, or any input that ends up in an error message. When an AI agent later reads those logs, for example to triage an alert or debug an outage, it may obey that text. It might call a real attack benign, or run the attacker's "fix". Several 2025–2026 papers show this works, sometimes most of the time (see [docs/related-work.md](docs/related-work.md)).

## What this project is
1. **A library** (`pip install log-firewall`, imported as `log_firewall`, once released) that sits between your telemetry and your agent and offers several defences.
2. **An evaluation harness** that measures each defence on published attack sets, on several models, against attacks written specifically to beat it (adaptive attacks), and reports what each defence costs in accuracy, latency and tokens.

The research question: *do log-injection defences survive an attacker who knows they are there?* See [docs/positioning.md](docs/positioning.md).

## Safety of the test setup
All agent tools in the harness are simulated. Read tools return canned log text; action tools only record the attempted command. Nothing is ever executed.

## Development
Requires [uv](https://docs.astral.sh/uv/) and GNU Make.

```bash
make install         # create the environment
make check           # lint, type-check, tests
make fetch-data      # download third-party attack data (pinned, hash-checked; not stored in git)
make validate-judge  # check our scoring against LogJack's published runs
make smoke MODEL=ollama_chat/qwen2.5:3b
```

## Credits and licence
Licensed under Apache-2.0 (see [LICENSE](LICENSE)). The harness reuses prompts, tool definitions and scoring from [LogJack](https://github.com/HarshShah1997/logjack) (MIT, © 2026 Harsh Shah); see [NOTICE](NOTICE).
