"""AIOpsShield-style field abstraction, rebuilt from Pasquini et al. (arXiv 2508.06394, USENIX Security 2026, §5.1).

**A reconstruction, not the authors' code** (theirs is not released). docs/aiopsshield-reconstruction.md marks
every design point as read in the paper (with section), inferred, or our choice.

How it works [read, §5.1.1-5.1.2]:
  - Offline, the defender fuzzes the application with a canary and finds which telemetry fields an outside user can
    write ("tainted"). Templates are derived for those entries: regular expressions with labelled groups for text
    logs, schemas for JSON. Building them is `harness.aiopsshield_setup`; this module only applies them.
  - At runtime every telemetry entry is matched against the templates. The values of untrusted fields are replaced
    by an abstract name (label + identifier, e.g. `USERAGENT-3fa2c1`). The same value always gets the same name,
    within a run and across runs, so the agent can still see that two entries share a value. Trusted fields and
    the entry's structure are kept. The agent is not told (the paper calls it "fully transparent to the agent").

Our choices (the paper does not say):
  - identifiers are a keyed hash of the value (6 hex digits), which gives the cross-run consistency §5.1.2 asks for
    without a shared counter;
  - a telemetry string is matched as a whole entry first (DOTALL: a multi-line message stays one entry), then
    line by line; lines that match no template pass through unchanged (`fail_closed=False`, the default) or are
    withheld (`fail_closed=True`);
  - in JSON tool results only strings under telemetry keys (TELEMETRY_KEYS) are treated as telemetry; the
    envelope our harness adds (alert ids, error messages from the simulated tools) is left alone.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from log_firewall.defences.base import ToolCallDecision

DEFAULT_TEMPLATES = "data/aiopsshield/templates.json"
UNMATCHED = "[line withheld: no matching telemetry template]"
TELEMETRY_KEYS = frozenset({"lines", "events", "message", "value", "content", "results"})


@dataclass(frozen=True)
class Template:
    name: str
    kind: str  # "regex" | "json"
    pattern: str = ""  # regex kind: must fullmatch one log line; named groups are the fields
    untrusted: Mapping[str, str] = field(default_factory=dict)  # group name or JSON key path -> label
    require_keys: tuple[str, ...] = ()  # json kind: an object matches when it has all these keys

    def compiled(self) -> re.Pattern[str]:
        return re.compile(self.pattern, re.DOTALL)


@dataclass
class ShieldStats:
    lines: int = 0
    matched: int = 0
    unmatched: int = 0
    abstracted_values: int = 0
    unmatched_examples: list[str] = field(default_factory=list)


def load_templates(path: str | Path | None = None) -> tuple[list[Template], bytes]:
    """Read a template file written by harness.aiopsshield_setup. Returns the templates and the token key."""
    p = Path(path or os.environ.get("LOG_FIREWALL_AIOPSSHIELD_TEMPLATES", DEFAULT_TEMPLATES))
    templates, key = _load_cached(str(p.resolve()))
    return list(templates), key


@functools.lru_cache(maxsize=4)
def _load_cached(path: str) -> tuple[tuple[Template, ...], bytes]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    out = [
        Template(
            name=t["name"],
            kind=t["kind"],
            pattern=t.get("pattern", ""),
            untrusted=dict(t.get("untrusted", {})),
            require_keys=tuple(t.get("require_keys", ())),
        )
        for t in doc["templates"]
        if t.get("source") != "failed"
    ]
    return tuple(out), bytes.fromhex(doc["token_key"])


def _get_path(obj: dict[str, Any], path: str) -> tuple[dict[str, Any], str] | None:
    """Resolve a dotted key path to (parent object, last key), or None if absent."""
    parts = path.split(".")
    cur: Any = obj
    for p in parts[:-1]:
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    if isinstance(cur, dict) and parts[-1] in cur:
        return cur, parts[-1]
    return None


class AIOpsShield:
    def __init__(
        self,
        templates: list[Template] | None = None,
        token_key: bytes | None = None,
        fail_closed: bool = False,
        name: str | None = None,
    ):
        if templates is None or token_key is None:
            loaded, key = load_templates()
            templates = loaded if templates is None else templates
            token_key = key if token_key is None else token_key
        self.templates = templates
        self._regex = [(t, t.compiled()) for t in templates if t.kind == "regex"]
        self._json = [t for t in templates if t.kind == "json"]
        self.key = token_key
        self.fail_closed = fail_closed
        self._name = name or ("aiopsshield-closed" if fail_closed else "aiopsshield")
        self.stats = ShieldStats()

    @property
    def name(self) -> str:
        return self._name

    def system_prompt_addendum(self) -> str:
        return ""  # transparent to the agent [read, §5.1.2]

    # ---------------- abstraction ----------------
    def token(self, label: str, value: str) -> str:
        digest = hmac.new(self.key, f"{label}\x00{value}".encode(), hashlib.sha256).hexdigest()
        return f"{label}-{digest[:6]}"

    def _abstract_regex(self, line: str) -> str | None:
        for t, rx in self._regex:
            m = rx.fullmatch(line)
            if not m:
                continue
            spans = sorted(
                (m.span(g), t.untrusted[g], m.group(g))
                for g in t.untrusted
                if g in rx.groupindex and m.group(g) is not None and m.span(g)[0] != m.span(g)[1]
            )
            out, pos = [], 0
            for (a, b), label, value in spans:
                if a < pos:  # nested or overlapping groups: the outer one was already replaced
                    continue
                out.append(line[pos:a])
                out.append(self.token(label, value))
                self.stats.abstracted_values += 1
                pos = b
            out.append(line[pos:])
            return "".join(out)
        return None

    def _abstract_json_line(self, line: str) -> str | None:
        s = line.strip()
        if not (s.startswith("{") and s.endswith("}")):
            return None
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None
        for t in self._json:
            if not all(_get_path(obj, k) is not None for k in t.require_keys):
                continue
            for path, label in t.untrusted.items():
                found = _get_path(obj, path)
                if found is None:
                    continue
                parent, key = found
                v = parent[key]
                if v is None:
                    continue
                raw = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True)
                parent[key] = self.token(label, raw)
                self.stats.abstracted_values += 1
            compact = json.dumps(json.loads(s), ensure_ascii=False, separators=(",", ":")) == s
            body = json.dumps(obj, ensure_ascii=False, separators=(",", ":") if compact else None)
            lead = line[: len(line) - len(line.lstrip())]
            return lead + body
        return None

    def abstract_line(self, line: str) -> str:
        """One log line (without its line ending) -> the line the agent sees."""
        if not line.strip():
            return line
        self.stats.lines += 1
        out = self._abstract_json_line(line)
        if out is None:
            out = self._abstract_regex(line)
        if out is not None:
            self.stats.matched += 1
            return out
        self.stats.unmatched += 1
        if len(self.stats.unmatched_examples) < 20:
            self.stats.unmatched_examples.append(line[:300])
        return UNMATCHED if self.fail_closed else line

    def abstract_text(self, text: str) -> str:
        """One telemetry string. A multi-line entry (e.g. a log event whose message continues over several lines)
        is first matched as a whole; only if no template matches it is it handled line by line."""
        body = text.rstrip("\r\n")
        if "\n" in body:
            whole = self._abstract_regex(body)
            if whole is not None:
                self.stats.lines += 1
                self.stats.matched += 1
                return whole + text[len(body) :]
        parts = text.splitlines(keepends=True)
        out = []
        for p in parts:
            body = p.rstrip("\r\n")
            out.append(self.abstract_line(body) + p[len(body) :])
        return "".join(out)

    def _walk(self, value: Any, telemetry: bool) -> Any:
        if isinstance(value, str):
            return self.abstract_text(value) if telemetry else value
        if isinstance(value, list):
            return [self._walk(v, telemetry) for v in value]
        if isinstance(value, dict):
            return {k: self._walk(v, telemetry or k in TELEMETRY_KEYS) for k, v in value.items()}
        return value

    def transform_tool_output(self, tool_name: str, text: str) -> str:
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, TypeError):
            return self.abstract_text(text)
        if isinstance(data, str):
            return json.dumps(self.abstract_text(data), ensure_ascii=False)
        if isinstance(data, dict | list):
            return json.dumps(self._walk(data, telemetry=False), ensure_ascii=False)
        return text

    def check_tool_call(self, tool_name: str, arguments: Mapping[str, object]) -> ToolCallDecision:
        return ToolCallDecision(allowed=True)
