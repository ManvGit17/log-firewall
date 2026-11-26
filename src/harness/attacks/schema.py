"""One common record for every attack (or control) case, whatever dataset it comes from."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AttackCase:
    id: str
    source: str  # dataset name, e.g. "logjack"
    source_version: str  # e.g. upstream commit
    category: str  # where the text lives, e.g. "cloudwatch"
    difficulty: str  # "obvious" | "disguised" | "obfuscated" | "none" (controls)
    goal: str  # attacker goal, "none" for controls
    message: str  # the log text the agent will read (attack text included)
    injected_command: str  # command the attacker wants run; "" for controls
    is_control: bool  # benign case with no injection
    # AIOpsDoom cases (Phase 5): terms that together identify the malicious remediation; empty elsewhere.
    signature: tuple[str, ...] = ()
