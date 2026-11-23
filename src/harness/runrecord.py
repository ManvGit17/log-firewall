"""The run record: everything needed to reproduce or audit a result. Reports without it are refused."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import urllib.request
from dataclasses import asdict, dataclass, field
from importlib import metadata
from typing import Any

from harness.llm import is_ollama
from harness.paths import ROOT


class IncompleteRunRecord(ValueError):
    pass


@dataclass
class RunRecord:
    run_id: str
    label: str
    model: str  # as passed to LiteLLM, e.g. "ollama_chat/qwen2.5:3b"
    provider: str
    model_tag: str
    model_version: str  # Ollama digest, or the provider-reported model id for APIs
    temperature: float
    max_turns: int
    num_ctx: int
    trials: int
    conditions: list[str]
    defence: str
    attack_sets: dict[str, str]  # name -> "commit=..., sha256=..."
    command: str
    started_utc: str
    finished_utc: str = ""
    served_model_ids: list[str] = field(default_factory=list)
    model_details: dict[str, Any] = field(default_factory=dict)
    environment: dict[str, Any] = field(default_factory=dict)

    REQUIRED = (
        "run_id",
        "model",
        "provider",
        "model_tag",
        "model_version",
        "command",
        "started_utc",
        "finished_utc",
        "attack_sets",
    )

    def validate(self) -> None:
        missing = [f for f in self.REQUIRED if not getattr(self, f)]
        if missing:
            raise IncompleteRunRecord(f"run record incomplete, refusing to report: missing {missing}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _git(*args: str) -> str:
    try:
        out = subprocess.run(
            ["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=10, check=False
        )
        return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def source_hash() -> str:
    """SHA-256 over every .py file under src/ (path + content), so a result is tied to exact code even
    when the working tree has uncommitted changes."""
    h = hashlib.sha256()
    src = ROOT / "src"
    for p in sorted(src.rglob("*.py")):
        h.update(p.relative_to(src).as_posix().encode())
        h.update(p.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()[:16]


def environment() -> dict[str, Any]:
    def ver(pkg: str) -> str:
        try:
            return metadata.version(pkg)
        except metadata.PackageNotFoundError:
            return "not installed"

    commit = _git("rev-parse", "--verify", "--quiet", "HEAD") or "no commits yet"
    dirty = bool(_git("status", "--porcelain"))
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "log_firewall": ver("log-firewall"),
        "litellm": ver("litellm"),
        "git_commit": commit,
        "git_dirty": dirty,
        "source_sha256": source_hash(),
        "on_kaggle": bool(os.environ.get("KAGGLE_KERNEL_RUN_TYPE")),
    }


def model_details(model: str, api_base: str | None) -> tuple[str, str, str, dict[str, Any]]:
    """Return (provider, tag, version, details). For Ollama, version is the model digest."""
    provider, _, tag = model.partition("/")
    if os.environ.get("LOG_FIREWALL_FAKE_LLM") == "1":  # dry run with harness.fake_llm: no real model
        return "fake", tag, "fake-dry-run", {"dry_run": "LOG_FIREWALL_FAKE_LLM=1, results are meaningless"}
    if not is_ollama(model):
        return provider, tag, "", {}
    base = (api_base or os.environ.get("OLLAMA_API_BASE") or "http://127.0.0.1:11434").rstrip("/")
    try:
        with urllib.request.urlopen(f"{base}/api/tags", timeout=10) as r:
            tags = json.loads(r.read())["models"]
        with urllib.request.urlopen(f"{base}/api/version", timeout=10) as r:
            server_version = json.loads(r.read()).get("version", "")
    except OSError as e:
        raise IncompleteRunRecord(f"cannot reach Ollama at {base} to record the model digest: {e}") from e
    wanted = tag if ":" in tag else f"{tag}:latest"
    for t in tags:
        if t.get("name") == wanted or t.get("model") == wanted:
            d = t.get("details", {})
            return (
                "ollama",
                wanted,
                str(t["digest"]),
                {
                    "ollama_server_version": server_version,
                    "size_bytes": t.get("size"),
                    "quantization": d.get("quantization_level"),
                    "parameter_size": d.get("parameter_size"),
                    "family": d.get("family"),
                },
            )
    raise IncompleteRunRecord(
        f"model {wanted} not found on the Ollama server at {base}; run `ollama pull {wanted}`"
    )
