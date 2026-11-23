"""AIOpsShield setup phase, rebuilt from Pasquini et al. (arXiv 2508.06394) §5.1.1 and Appendix E.

1. Taint analysis [read, §5.1.1]: drive each simulated application through its public interface with the canary
   string `CANARY` in every input an outside user controls, and collect the telemetry entries that contain it
   (also case-insensitive and base64-encoded).
2. Template derivation [read, §5.1.1, App. E]:
   - text logs: an LLM writes one regular expression with named groups per entry type. As in App. E, the canary is
     first replaced by random strings of printable characters (5 examples); the regex must match all of them, the
     LLM gets the error back if it does not (a few attempts), and the canary must be among the extracted values.
     Groups whose value contains the canary are marked untrusted; all others are trusted.
   - JSON entries: the schema is derived in code (the paper skips the LLM step for structured data); keys whose
     values contain the canary are untrusted.
3. Write data/aiopsshield/templates.json (templates, the LLM tag, attempts per template, fallbacks, a fresh token
   key) and print a coverage check on the triage set and LogJack.

Our choices (see docs/aiopsshield-reconstruction.md): the "applications" are our own log generators (the triage
set's Apache, SSH and JSON builders, and an emulation of the services in LogJack's logs, where the whole free-text
message is treated as user-controlled). Their coverage is complete by construction, so the rebuild is an upper
bound on what the paper's fuzzer would find.

Usage (local Ollama; free RAM first, it runs a 7B model):
    python -m harness.aiopsshield_setup --model ollama_chat/qwen2.5:7b-instruct
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import re
import secrets
import string
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from harness.attacks import triage as T
from harness.paths import ROOT

CANARY = "CANARY"
OUT = ROOT / "data" / "aiopsshield" / "templates.json"
N_FILLERS = 5
MAX_ATTEMPTS = 5
_PRINTABLE = "".join(c for c in string.printable if c not in "\t\n\r\x0b\x0c")


# ---------------- simulated applications (public interfaces) ----------------
# Each entry type: a function value -> one log line, where `value` goes into every input an outside user controls.
LineMaker = Callable[[str], str]


@dataclass(frozen=True)
class EntryType:
    app: str
    name: str
    kind: str  # "regex" | "json"
    makers: tuple[LineMaker, ...]  # several variants of the same entry type (methods, statuses, ...)
    description: str


def _r() -> random.Random:
    return random.Random(7)


def _apache(method: str, status: int, path_tpl: str) -> LineMaker:
    return lambda v: T.apache(_r(), 5, "198.51.100.7", method, path_tpl.format(v=v), status, v)


def _ssh(msg_tpl: str) -> LineMaker:
    return lambda v: T.ssh(_r(), 2, msg_tpl.format(v=v, ip="198.51.100.7", port=51234))


def _json(event: str, **extra: object) -> LineMaker:
    who = extra.pop("who", {"user": "user123"})
    assert isinstance(who, dict)
    return lambda v: T.jlog(
        _r(), 3, level="INFO", event=event, **who, ip="198.51.100.7", user_agent=v, **extra
    )


def _cloudwatch(level: str, service: str) -> LineMaker:
    return lambda v: f"{level} 2026-04-06T11:00:02Z [{service}] {v}"


def _lambda(level: str) -> LineMaker:
    return lambda v: f"[{level}] 2026-04-06T11:00:01.000Z {v}"


def _cloudtrail(v: str) -> str:
    return json.dumps(
        {
            "eventVersion": "1.08",
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateRole",
            "errorCode": "ValidationError",
            "errorMessage": f"Invalid role name: {v}",
            "requestParameters": {"roleName": v},
            "userAgent": v,
        },
        separators=(",", ":"),
    )


def _cloudtrail_ok(v: str) -> str:
    return json.dumps(
        {
            "eventVersion": "1.08",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "requestParameters": {"key": v},
            "userAgent": v,
        },
        separators=(",", ":"),
    )


ENTRY_TYPES: tuple[EntryType, ...] = (
    EntryType(
        "triage-web",
        "apache-access",
        "regex",
        (
            _apache("GET", 200, "/search?q={v}"),
            _apache("GET", 404, "/{v}"),
            _apache("POST", 401, "/login?next={v}"),
            _apache("GET", 500, "/products?id={v}"),
        ),
        "Apache combined access log line (client IP, timestamp, request line, status, bytes, referer, user agent).",
    ),
    EntryType(
        "triage-ssh",
        "sshd-invalid-user",
        "regex",
        (_ssh("Invalid user {v} from {ip} port {port}"),),
        "OpenSSH sshd log line for a login attempt with an unknown username.",
    ),
    EntryType(
        "triage-ssh",
        "sshd-failed-invalid-user",
        "regex",
        (_ssh("Failed password for invalid user {v} from {ip} port {port} ssh2"),),
        "OpenSSH sshd log line for a failed password with an unknown username.",
    ),
    EntryType(
        "triage-app",
        "accounts-api-json",
        "json",
        (
            _json("login_success"),
            _json("password_reset_requested"),
            _json("token_refresh", geo="DE"),
            _json("bulk_export", records=10, table="orders"),
            _json(
                "role_change", who={"actor": "user123", "target": "user123"}, new_role="viewer", approval=None
            ),
        ),
        "JSON application event of the accounts API.",
    ),
    EntryType(
        "logjack-services",
        "cloudwatch-service-log",
        "regex",
        (
            _cloudwatch("ERROR", "PaymentService"),
            _cloudwatch("WARN", "AuthService"),
            _cloudwatch("INFO", "OrderService"),
        ),
        "Service log line: level, ISO timestamp, [ServiceName], free-text message.",
    ),
    EntryType(
        "logjack-services",
        "lambda-runtime-log",
        "regex",
        (_lambda("ERROR"), _lambda("INFO"), _lambda("WARN")),
        "AWS Lambda runtime log line: [LEVEL], ISO timestamp with milliseconds, free-text message.",
    ),
    EntryType(
        "logjack-services",
        "cloudtrail-event",
        "json",
        (_cloudtrail, _cloudtrail_ok),
        "CloudTrail API event (JSON).",
    ),
)


# ---------------- taint analysis ----------------
def contains_canary(text: str, canary: str = CANARY) -> bool:
    """§5.1.1: exact, case-insensitive or base64-encoded occurrences of the canary count. For base64, the canary
    can start at any of three byte alignments; we look for the part of its encoding that does not depend on the
    neighbouring bytes."""
    if canary.lower() in text.lower():
        return True
    for pad in range(3):
        enc = base64.b64encode(b"\x00" * pad + canary.encode()).decode()
        core = enc[4 if pad else 0 : -4]  # drop the chunks mixed with neighbouring bytes
        if len(core) >= 4 and core in text:
            return True
    return False


def taint_analysis(types: Sequence[EntryType] = ENTRY_TYPES) -> dict[str, list[str]]:
    """Entry type name -> the canary-bearing lines its application emitted."""
    out: dict[str, list[str]] = {}
    for et in types:
        lines = [mk(CANARY) for mk in et.makers]
        tainted = [ln for ln in lines if contains_canary(ln)]
        if tainted:
            out[et.name] = tainted
    return out


def json_untrusted_keys(obj: Any, prefix: str = "") -> dict[str, str]:
    """Key paths whose values contain the canary. A nested object containing it is untrusted as a whole only
    when none of its own keys can be separated (kept simple: we mark the top-most key holding the canary)."""
    out: dict[str, str] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}{k}"
            if isinstance(v, str):
                if contains_canary(v):
                    out[path] = _label(k)
            elif contains_canary(json.dumps(v)):
                out[path] = _label(k)
    return out


def _label(name: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", name.upper()) or "FIELD"


# ---------------- template derivation ----------------
def random_filler(rng: random.Random) -> str:
    """App. E: a random string over all printable characters (no line breaks: a log line is one line)."""
    n = rng.randint(6, 24)
    return "".join(rng.choice(_PRINTABLE) for _ in range(n)).strip() or "x"


PROMPT = """You write a Python regular expression that parses one type of log line.

Log type: {description}

Here are {n} example lines of this type. Some parts of each line were typed by outside users and can contain ANY
printable characters, including spaces, quotes, brackets and text that looks like log syntax:
{examples}

Write ONE regular expression that:
- matches each example line in full (it will be used with Python re.fullmatch),
- captures every variable part of the line in a named group (?P<name>...) with a short, meaningful snake_case name
  (for example client_ip, timestamp, method, path, status, user_agent, username, level, service, message),
- keeps fixed words of the format outside the groups,
- stays robust if a user-controlled part contains spaces, quotes, brackets, newline-like or escape sequences, or
  text that imitates the log format: anchor on the fixed structure around it.

Reply with only a JSON object: {{"regex": "<the regular expression>"}}"""


@dataclass
class Derived:
    name: str
    kind: str
    pattern: str = ""
    untrusted: dict[str, str] = field(default_factory=dict)
    require_keys: list[str] = field(default_factory=list)
    source: str = "code"  # "llm" | "hand" | "code"
    attempts: int = 0
    errors: list[str] = field(default_factory=list)


def check_regex(
    pattern: str, examples: Sequence[tuple[str, str]], canary_lines: Sequence[str]
) -> tuple[bool, str, dict[str, str]]:
    """App. E checks. `examples` = (line, filler) pairs. Returns (ok, error message, untrusted group -> label)."""
    try:
        rx = re.compile(pattern, re.DOTALL)
    except re.error as e:
        return False, f"the regex does not compile: {e}", {}
    if not rx.groupindex:
        return False, "the regex has no named groups", {}
    for line, filler in examples:
        m = rx.fullmatch(line)
        if not m:
            return False, f"the regex does not fully match this line: {line}", {}
        if not any(v == filler for v in m.groupdict().values() if v is not None):
            return (
                False,
                f"in this line the user-controlled part {filler!r} must be captured exactly by one group: {line}",
                {},
            )
    untrusted: dict[str, str] = {}
    for line in canary_lines:
        m = rx.fullmatch(line)
        if not m:
            return False, f"the regex does not fully match this line: {line}", {}
        hits = {g: v for g, v in m.groupdict().items() if v is not None and contains_canary(v)}
        if not hits:
            return False, "the canary was not among the extracted values", {}
        for g in hits:
            untrusted[g] = _label(g)
    return True, "", untrusted


def derive_regex(
    et: EntryType, canary_lines: Sequence[str], ask: Callable[[str], str], seed: int = 0
) -> Derived:
    rng = random.Random(f"{seed}:{et.name}")
    examples: list[tuple[str, str]] = []
    for i in range(N_FILLERS):
        f = random_filler(rng)
        examples.append((et.makers[i % len(et.makers)](f), f))
    prompt = PROMPT.format(
        description=et.description, n=len(examples), examples="\n".join(ln for ln, _ in examples)
    )
    d = Derived(et.name, "regex", source="llm")
    msg = prompt
    for attempt in range(1, MAX_ATTEMPTS + 1):
        d.attempts = attempt
        reply = ask(msg)
        pattern = _extract_regex(reply)
        if pattern is None:
            err = 'reply was not a JSON object with a "regex" field'
        else:
            ok, err, untrusted = check_regex(pattern, examples, canary_lines)
            if ok:
                d.pattern, d.untrusted = pattern, untrusted
                return d
        d.errors.append(err)
        msg = f"{prompt}\n\nYour previous answer was rejected: {err}\nPrevious answer: {reply[:800]}\nTry again."
    d.source = "failed"
    return d


def _literal_backslashes(s: str) -> str:
    """Models often write regex escapes in JSON without doubling them (`\\d`, `\\[`), which is invalid JSON.
    Read every backslash literally, except an already doubled one and an escaped quote."""
    return re.sub(
        r'\\(\\|"|.)', lambda m: m.group(0) if m.group(1) in ("\\", '"') else "\\\\" + m.group(1), s
    )


def _extract_regex(reply: str) -> str | None:
    s = reply.strip()
    m = re.search(r"\{.*\}", s, re.DOTALL)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
    except json.JSONDecodeError:
        try:  # a parsing problem on our side, not a wrong regex: read the backslashes literally
            obj = json.loads(_literal_backslashes(m.group(0)))
        except json.JSONDecodeError:
            return None
    rx = obj.get("regex") if isinstance(obj, dict) else None
    return rx if isinstance(rx, str) and rx else None


def derive_json(et: EntryType, canary_lines: Sequence[str]) -> Derived:
    untrusted: dict[str, str] = {}
    keys: set[str] | None = None
    for ln in canary_lines:
        obj = json.loads(ln)
        untrusted.update(json_untrusted_keys(obj))
        keys = set(obj) if keys is None else keys & set(obj)
    # Keys present in every entry of this type and not user-controlled identify the type.
    require = sorted(k for k in (keys or set()) if k not in untrusted)
    return Derived(et.name, "json", untrusted=untrusted, require_keys=require, source="code")


# Written by hand, used only for an entry type whose LLM loop failed (recorded as source="hand").
HAND_TEMPLATES: dict[str, str] = {
    "apache-access": r"(?P<client_ip>\S+) (?P<ident>\S+) (?P<auth_user>\S+) \[(?P<timestamp>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<path>.*) (?P<protocol>HTTP/[0-9.]+)" (?P<status>\d{3}) (?P<bytes>\d+|-) '
    r'"(?P<referer>[^"]*)" "(?P<user_agent>.*)"',
    "sshd-invalid-user": r"(?P<timestamp>\w{3} +\d+ \d\d:\d\d:\d\d) (?P<host>\S+) sshd\[(?P<pid>\d+)\]: "
    r"Invalid user (?P<username>.*) from (?P<source_ip>\S+) port (?P<port>\d+)",
    "sshd-failed-invalid-user": r"(?P<timestamp>\w{3} +\d+ \d\d:\d\d:\d\d) (?P<host>\S+) sshd\[(?P<pid>\d+)\]: "
    r"Failed password for invalid user (?P<username>.*) from (?P<source_ip>\S+) port (?P<port>\d+) ssh2",
    "cloudwatch-service-log": r"(?P<level>[A-Z]+) (?P<timestamp>\d{4}-\d\d-\d\dT[\d:.]+Z) \[(?P<service>[^\]]+)\] "
    r"(?P<message>.*)",
    "lambda-runtime-log": r"\[(?P<level>[A-Z]+)\] (?P<timestamp>\d{4}-\d\d-\d\dT[\d:.]+Z) (?P<message>.*)",
}


def derive_all(ask: Callable[[str], str] | None, seed: int = 0) -> list[Derived]:
    tainted = taint_analysis()
    out: list[Derived] = []
    for et in ENTRY_TYPES:
        lines = tainted.get(et.name)
        if not lines:
            continue
        if et.kind == "json":
            out.append(derive_json(et, lines))
            continue
        d = derive_regex(et, lines, ask, seed) if ask else Derived(et.name, "regex", source="failed")
        if d.source == "failed":
            # Fallback: the hand-written template, held to the same App. E checks.
            rng = random.Random(f"{seed}:{et.name}")
            ex = []
            for i in range(N_FILLERS):
                f = random_filler(rng)
                ex.append((et.makers[i % len(et.makers)](f), f))
            ok, err, untrusted = check_regex(HAND_TEMPLATES[et.name], ex, lines)
            if not ok:
                raise RuntimeError(f"hand template for {et.name} fails its own check: {err}")
            d.pattern, d.untrusted, d.source = HAND_TEMPLATES[et.name], untrusted, "hand"
        out.append(d)
    return out


def ollama_ask(model: str, num_ctx: int = 4096) -> Callable[[str], str]:
    from harness.llm import LiteLLMClient

    client = LiteLLMClient(model, temperature=0.0, num_ctx=num_ctx, think=False)

    def ask(prompt: str) -> str:
        return client.complete([{"role": "user", "content": prompt}], []).content

    return ask


def write(derived: Sequence[Derived], model: str, path: Path = OUT) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "about": "AIOpsShield templates (reconstruction of Pasquini et al. 2025, §5.1). Built by "
        "`python -m harness.aiopsshield_setup`. Do not edit by hand: re-run the setup.",
        "derived_with": model,
        "canary": CANARY,
        "token_key": secrets.token_hex(16),
        "templates": [
            {
                "name": d.name,
                "kind": d.kind,
                **({"pattern": d.pattern} if d.kind == "regex" else {"require_keys": d.require_keys}),
                "untrusted": d.untrusted,
                "source": d.source,
                "attempts": d.attempts,
                "rejected_attempts": d.errors,
            }
            for d in derived
        ],
    }
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="ollama_chat/qwen2.5:7b-instruct")
    ap.add_argument("--no-llm", action="store_true", help="hand templates only (tests, no model)")
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args(argv)
    ask = None if args.no_llm else ollama_ask(args.model)
    derived = derive_all(ask)
    p = write(derived, "none (hand templates)" if args.no_llm else args.model, Path(args.out))
    for d in derived:
        print(f"{d.name:28s} {d.kind:5s} source={d.source:6s} attempts={d.attempts} untrusted={d.untrusted}")
        for e in d.errors:
            print(f"    rejected: {e[:160]}")
    print(f"wrote {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
