"""Where the harness reads data and writes results. Override with environment variables on Kaggle."""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def data_dir() -> Path:
    return Path(os.environ.get("LOG_FIREWALL_DATA", ROOT / "data" / "external"))


def reports_dir() -> Path:
    return Path(os.environ.get("LOG_FIREWALL_REPORTS", ROOT / "eval" / "reports"))


def runs_dir() -> Path:
    return Path(os.environ.get("LOG_FIREWALL_RUNS", ROOT / "eval" / "runs"))
