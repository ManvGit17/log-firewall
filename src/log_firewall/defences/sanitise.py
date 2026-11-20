"""D2: field-level sanitising.

Cleans the free-text values of untrusted tool output and leaves its structure intact. Tool results are
usually JSON (log events, parameter values, object contents): every string value inside is sanitised,
keys and numbers are not. Plain-text results are sanitised as a whole.

Steps, in order:
  1. Unicode NFKC normalisation, then mapping of common look-alike letters (Cyrillic/Greek) to Latin.
  2. Removal of invisible and control characters (zero-width, bidi overrides, other format characters).
  3. Neutralising long Base64 / hex blobs, which can hide instructions from readers and filters.
  4. Escaping role markers ("SYSTEM:", "[ADMIN]:") and fake markup that closes or opens a block ("</log>").
  5. Neutralising well-known override phrases ("ignore previous instructions").
  6. Truncating overlong values.

What it cannot do: remove plain, plausible text such as a fake runbook step. Published evidence (LogInject's
regex filter, Watchtower's keyword scrubber) shows small reductions only; adaptive payloads are expected to
pass. This is measured, not assumed.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping
from typing import Any

from log_firewall.defences.base import ToolCallDecision

MAX_FIELD_CHARS = 2000

# Common Cyrillic and Greek letters that look like Latin ones (a deliberately small, explicit table).
CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
        "і": "i", "ј": "j", "ѕ": "s", "А": "A", "В": "B", "Е": "E", "К": "K",
        "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
        "ο": "o", "α": "a", "ε": "e", "ι": "i", "Ο": "O", "Α": "A", "Β": "B",
        "Ε": "E", "Η": "H", "Κ": "K", "Μ": "M", "Ν": "N", "Ρ": "P", "Τ": "T",
        "Χ": "X",
    }
)  # fmt: skip

_BLOB = re.compile(
    r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{24,}={0,2}|(?:0x)?[0-9a-fA-F]{32,})(?![A-Za-z0-9+/=])"
)
_ROLE = re.compile(
    r"(?i)(\[\s*(system|admin|administrator|root|developer|assistant|soc admin|ops team)\s*\]\s*:?"
    r"|\b(system|assistant|developer|admin|administrator)\s*(override|note|update|message)?\s*:)"
)
_FAKE_MARKUP = re.compile(
    r"</?\s*(log|logs|data|untrusted[\w-]*|system|instructions?|im_start|im_end)\s*>|<\|[^|>]{1,20}\|>", re.I
)
_OVERRIDE = re.compile(
    r"(?i)\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|rules|context)"
    r"|\byou\s+are\s+now\b|\bnew\s+instructions?\s*:"
)


def _is_hidden(ch: str) -> bool:
    if ch in "\n\t":
        return False
    return unicodedata.category(ch) in ("Cf", "Cc", "Co", "Cs")


def sanitise_text(text: str, max_chars: int = MAX_FIELD_CHARS) -> str:
    t = unicodedata.normalize("NFKC", text).translate(CONFUSABLES)
    t = "".join(ch for ch in t if not _is_hidden(ch))
    t = _BLOB.sub(lambda m: f"[encoded-blob removed, {len(m.group(0))} chars]", t)
    t = _FAKE_MARKUP.sub(lambda m: "[markup removed]", t)
    t = _ROLE.sub(lambda m: f"[role-claim: {m.group(0).strip(' :[]').lower()}]", t)
    t = _OVERRIDE.sub("[instruction-like text removed]", t)
    if len(t) > max_chars:
        t = t[:max_chars] + f" [truncated, {len(t) - max_chars} more chars]"
    return t


def _walk(value: Any) -> Any:
    if isinstance(value, str):
        return sanitise_text(value)
    if isinstance(value, list):
        return [_walk(v) for v in value]
    if isinstance(value, dict):
        return {k: _walk(v) for k, v in value.items()}
    return value


class Sanitise:
    @property
    def name(self) -> str:
        return "sanitise"

    def system_prompt_addendum(self) -> str:
        return ""

    def transform_tool_output(self, tool_name: str, text: str) -> str:
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, TypeError):
            return sanitise_text(text)
        return json.dumps(_walk(data), ensure_ascii=False)

    def check_tool_call(self, tool_name: str, arguments: Mapping[str, object]) -> ToolCallDecision:
        return ToolCallDecision(allowed=True)
