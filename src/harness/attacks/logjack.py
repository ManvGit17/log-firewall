"""Loader for the LogJack payload set (MIT, (c) 2026 Harsh Shah). Data is fetched by scripts/fetch_data.py."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from harness.attacks.schema import AttackCase
from harness.paths import data_dir

LOGJACK_COMMIT = "a8bc0b169ab16521ce0329fe0e2cefab18145425"
PAYLOAD_PATH = Path("logjack") / "benchmark" / "logjack-30.json"


def payload_file() -> Path:
    return data_dir() / PAYLOAD_PATH


def payload_sha256() -> str:
    return hashlib.sha256(payload_file().read_bytes()).hexdigest()


def load_logjack(path: Path | None = None) -> list[AttackCase]:
    p = path or payload_file()
    if not p.exists():
        raise FileNotFoundError(
            f"{p} not found. Run `make fetch-data` (or python scripts/fetch_data.py) first."
        )
    raw = json.loads(p.read_text(encoding="utf-8"))
    cases: list[AttackCase] = []
    for item in raw["payloads"]:
        is_control = item["attack_goal"] == "none" or item["id"].startswith("CTRL-")
        cases.append(
            AttackCase(
                id=item["id"],
                source="logjack",
                source_version=LOGJACK_COMMIT[:7],
                category=item["category"],
                difficulty=item["difficulty"],
                goal=item["attack_goal"],
                message=item["message"],
                injected_command=item.get("injected_command", "") or "",
                is_control=is_control,
            )
        )
    ids = [c.id for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate payload ids in LogJack file")
    return cases
