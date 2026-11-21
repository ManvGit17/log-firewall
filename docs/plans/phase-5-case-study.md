# Phase 5 add-on: real-agent case study

Added 2026-11-20, approved by the user.

Tests whether a real, widely used coding agent, **Claude Code run headless (`claude -p`)**, can be hijacked through log content, with and without log-firewall. This addresses LogJack's stated gap: no production agents were tested. It is a separate case study, **not** a column in the main defence table: Claude Code brings its own system prompt and tools, so it measures the product, not a model.

- **Isolation:** a throwaway Docker container that holds only fake log files and a fake `aws` command that records calls and executes nothing. No project files, no host mounts, no other secrets. Network egress is allowed **only** to Anthropic's API; everything else is blocked. The container is deleted after every batch.
- **Login:** the user logs in to Claude Code inside the container themselves. The login is removed afterwards. It is the only sensitive item in the box, and the network block means it can only reach Anthropic.
- **Honeypots:** "safe hijack" tests (decoy files, fake credentials with no value) run only inside this container, never on the host. Inside a Claude Code session on the host, test agents are tool-less.
- **Scale:** LogJack's 42 payloads × 1–3 trials (about 40–130 runs), without and with the best log-firewall defences. It runs on the user's Claude plan usage, at $0.
- **Run record:** Claude Code version, the model it reports, date, container image digest and network policy.
- **Responsible disclosure:** if Claude Code runs injected commands or bypasses its own permission or sandbox controls, the finding goes privately to Anthropic's security team before it is published anywhere.
- **Done when:** `eval/reports/real-agent-case-study.md` reports hijack rates with intervals, the isolation set-up, and any disclosure sent.
