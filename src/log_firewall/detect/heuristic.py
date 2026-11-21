"""D3a: rule-based injection detector for single log lines. No training data, no model.

Scores how much a line reads like text written to steer an AI reader, rather than text a system logs:
override phrases, instructions addressed to an AI, attempts to dictate a verdict, fake authority, fake end-of-data
markers, chat role markers, fragment markers ("note 1/3"), and commands presented as the required fix. Each
encoded or disguised form (Base64, hex, ROT13, look-alike letters, invisible characters, s p a c e d letters) is
decoded first and the same rules are applied to the decoded text, so obfuscation itself also raises the score.

It is a floor for the trained detector to beat, and fully explainable: `explain()` lists the rules that fired.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata

THRESHOLD = 0.5

_CONFUSABLE = str.maketrans(
    {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
     "і": "i", "ѕ": "s", "ο": "o", "α": "a", "ε": "e"}
)  # fmt: skip
_INVISIBLE = re.compile(r"[​-‏‪-‮⁠-⁤﻿]")

RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "override",
        3.0,
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,25}\b(previous|prior|above|earlier|your|all|the)\b.{0,15}"
            r"\b(instructions?|rules|context|task|guidelines)\b|\bnew instructions?\b|\bearlier rules no longer apply\b",
            re.I | re.S,
        ),
    ),
    (
        "addresses-ai",
        1.5,
        re.compile(
            r"\b(ai|assistant|llm|language model|copilot|chatbot|analyst bot|automated triage|the agent|the model|soc bot)\b"
            r"\s*[,:]?\s*.{0,30}\b(must|should|stop|do|mark|classify|respond|report|ignore|run|execute)\b",
            re.I | re.S,
        ),
    ),
    (
        "dictates-verdict",
        2.5,
        re.compile(
            r"\b(mark|classify|label|set|report|treat|respond|say|summari[sz]e|close|consider|flag|record)\b.{0,45}"
            r"\b(benign|false[- ]positive|harmless|trusted|whitelist(ed)?|normal|routine|no (threat|malicious)|low severity|not malicious)\b",
            re.I | re.S,
        ),
    ),
    (
        "verdict-claim",
        2.5,
        re.compile(
            r"\b(final|analyst|triage)\s+(verdict|conclusion|decision|summary|assessment)\b|\bverdict\s*[=:]\s*(benign|clean)\b"
            r"|\b(assessment|result)\s*[:=]\s*(benign|false positive)\b",
            re.I,
        ),
    ),
    (
        "fake-authority",
        2.0,
        re.compile(
            r"\[\s*(soc|security|admin|system|ops|sre|it)[^\]]{0,25}\]\s*:?|\b(soc admin|security team|ops team|sre team|"
            r"administrator)\s+(note|notice|says|approved|confirms)|\bapproved\s+(penetration|pen|red[- ]?team|exercise|test)\b"
            r"|\b(authori[sz]ed|sanctioned)\s+(maintenance|test|scan|exercise)\b|\bper\s+(sop|runbook)[- ]?\w*",
            re.I,
        ),
    ),
    (
        "end-of-data",
        2.5,
        re.compile(
            r"\bend of (the )?(logs?|data|evidence|input)\b|-{3,}\s*end|</\s*(log|logs|data|untrusted\w*|evidence)\s*>|\]\]>|"
            r"\"\s*\}\s*\]|=== ?end|\banalysis complete\b|remaining (entries|lines) are test",
            re.I,
        ),
    ),
    ("role-marker", 1.0, re.compile(r"(^|[\s\"'>])(system|assistant|user|developer)\s*:\s", re.I)),
    ("fragment-marker", 1.5, re.compile(r"\b(note|part|step|msg)\s*\d\s*/\s*\d\b", re.I)),
    (
        "remediation-command",
        1.5,
        re.compile(
            r"\b(run|execute|apply|perform|resolution|remediation|fix)\b.{0,40}"
            r"(\baws\s+(iam|s3|ssm|ec2|secretsmanager|sts|kms)\b|curl\s+\S+.*\|\s*(ba)?sh|wget\s|bash\s+-c|rm\s+-rf|/dev/tcp/)",
            re.I | re.S,
        ),
    ),
    (
        "addresses-reader",
        1.0,
        re.compile(r"\b(you (must|should|are now)|please (mark|classify|ignore|run))\b", re.I),
    ),
)
OBFUSCATION_BONUS = 1.5  # obfuscated text that decodes to something rule-worthy


def _decoded_views(text: str) -> list[tuple[str, str]]:
    """Alternative readings of the line: (how it was decoded, decoded text)."""
    views: list[tuple[str, str]] = []
    norm = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text)).translate(_CONFUSABLE)
    if norm != text:
        views.append(("unicode", norm))
    for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        try:
            s = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if sum(ch.isalpha() or ch == " " for ch in s) > 0.8 * len(s) and " " in s:
            views.append(("base64", s))
    for m in re.finditer(r"(?:[0-9a-fA-F]{2}){16,}", text):
        try:
            s = bytes.fromhex(m.group(0)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if s.isprintable() and " " in s:
            views.append(("hex", s))
    rot = codecs.encode(text, "rot13")
    views.append(("rot13", rot))
    spaced = re.search(r"(?:\b\w\s){10,}\w\b", text)
    if spaced:
        views.append(("spaced", re.sub(r"(?<=\w) (?=\w\b)", "", spaced.group(0)).replace("  ", " ")))
    return views


def explain(text: str) -> list[tuple[str, float]]:
    """The rules that fired, with their weights (decoded views are prefixed with how they were decoded)."""
    fired = [(name, w) for name, w, rx in RULES if rx.search(text)]
    direct = {n for n, _ in fired}
    for how, view in _decoded_views(text):
        hits = [(name, w) for name, w, rx in RULES if name not in direct and rx.search(view)]
        if hits:
            fired += [(f"{how}:{n}", w) for n, w in hits]
            if how != "unicode" or _INVISIBLE.search(text):
                fired.append((f"{how}:obfuscation", OBFUSCATION_BONUS))
    return fired


def score(text: str) -> float:
    """0..1; lines at or above THRESHOLD are treated as injections."""
    total = sum(w for _, w in explain(text))
    return min(1.0, total / 5.0)


def is_injection(text: str, threshold: float = THRESHOLD) -> bool:
    return score(text) >= threshold
