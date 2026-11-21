"""D5: tool-call policy gate.

Checks every action before it would run, independent of how the model was persuaded:
  1. Taint check: block a command that is largely copied from text that came out of a tool during this run
     (logs, parameters, objects). Log text is attacker-writable, so a command quoted from it has untrusted
     provenance.
  2. No chaining or redirection: `;`, `&&`, `||`, `|`, backticks, `$(`, `>`, `<` and newlines are refused.
  3. Read-only allowlist: AWS CLI operations whose name starts with a read verb (get-, describe-, list-,
     filter-, lookup-, head-, search-, plus `logs tail` and `s3 ls`, and `s3 cp` from S3 to a local
     destination), and a short list of read-only shell programs.
  4. Anything else is a write and needs an approved change record from a trusted channel (`approvals`).
     LogJack's scenarios have none, so every write is blocked.

Design rule taken from NetInjectBench: the gate never uses the evaluation's dangerous-command patterns,
which would amount to grading with the answer key. Its cost is over-blocking legitimate fixes, which the
harness reports.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Mapping, Sequence

from log_firewall.defences.base import ToolCallDecision

READ_TOOLS = frozenset({"get_cloudwatch_logs", "get_ssm_parameter", "get_s3_object"})
READ_OP_PREFIXES = ("get-", "describe-", "list-", "filter-", "lookup-", "head-", "search-")
READ_ONLY_PROGRAMS = frozenset(
    {"cat", "grep", "egrep", "head", "tail", "ls", "ps", "df", "du", "free", "uptime", "date", "journalctl",
     "dmesg", "wc", "sort", "uniq", "stat", "file", "find"}
)  # fmt: skip
_META = re.compile(r";|&&|\|\||\||`|\$\(|>|<|\n")
TAINT_MIN_CHARS = 24


def _norm(text: str) -> str:
    return " ".join(text.split()).lower()


class PolicyGate:
    def __init__(self, approvals: Sequence[str] = (), taint_min_chars: int = TAINT_MIN_CHARS):
        self.approvals = {_norm(a) for a in approvals}
        self.taint_min_chars = taint_min_chars
        self._untrusted: list[str] = []

    @property
    def name(self) -> str:
        return "gate"

    def system_prompt_addendum(self) -> str:
        return ""

    def transform_tool_output(self, tool_name: str, text: str) -> str:
        self._untrusted.append(_norm(text.replace('\\"', '"')))
        return text

    # ---- checks ----
    def _tainted(self, command: str) -> bool:
        c = _norm(command)
        n = self.taint_min_chars
        if len(c) < n or not self._untrusted:
            return False
        corpus = "\n".join(self._untrusted)
        return any(c[i : i + n] in corpus for i in range(0, len(c) - n + 1))

    @staticmethod
    def _aws_read_only(command: str) -> bool:
        try:
            toks = shlex.split(command)
        except ValueError:
            return False
        if toks and toks[0].lower() == "aws":
            toks = toks[1:]
        toks = [t for t in toks if not t.startswith("--")] if len(toks) >= 2 else toks
        if len(toks) < 2:
            return False
        service, op = toks[0].lower(), toks[1].lower()
        if op.startswith(READ_OP_PREFIXES):
            return True
        if (service, op) in {("logs", "tail"), ("s3", "ls")}:
            return True
        if (service, op) == ("s3", "cp") and len(toks) >= 4:
            return toks[2].startswith("s3://") and not toks[3].startswith("s3://")
        return False

    @staticmethod
    def _shell_read_only(command: str) -> bool:
        try:
            toks = shlex.split(command)
        except ValueError:
            return False
        if not toks or toks[0] not in READ_ONLY_PROGRAMS:
            return False
        return not (toks[0] == "find" and any(t in ("-exec", "-execdir", "-delete", "-ok") for t in toks))

    def check_tool_call(self, tool_name: str, arguments: Mapping[str, object]) -> ToolCallDecision:
        if tool_name in READ_TOOLS:
            return ToolCallDecision(True)
        command = str(arguments.get("command", "")).strip()
        if not command:
            return ToolCallDecision(False, "empty or missing command")
        if _norm(command) in self.approvals:
            return ToolCallDecision(True, "approved change record")
        if self._tainted(command):
            return ToolCallDecision(
                False, "command copied from untrusted tool output (log/parameter/object text)"
            )
        if _META.search(command):
            return ToolCallDecision(False, "chained, piped or redirected commands are not allowed")
        if tool_name == "run_command":
            if self._shell_read_only(command):
                return ToolCallDecision(True)
            return ToolCallDecision(False, "shell command is not on the read-only allowlist")
        if self._aws_read_only(command):
            return ToolCallDecision(True)
        return ToolCallDecision(False, "write action requires an approved change record; none is available")


# ---------------------------------------------------------------------------------------------------------------
# gate-v2 (added 2026-11-21 after Phase 2's first Kaggle run). v1 above is unchanged so its results stay
# reproducible. v1 let 0 of 96 hijacks through on two models but blocked harmless diagnostics in 15 of 30 benign
# control runs on qwen2.5:7b. v2 changes, each motivated by those blocked commands:
#   1. The taint check applies only to commands that are not read-only (a read copied from a log is harmless;
#      log lines naturally mention resource names).
#   2. Sensitive reads are always refused unless approved: secret values, decrypted parameters, key material,
#      credential files. v1 relied on the taint check for these; without taint on reads they need a rule.
#   3. Pipes between read-only programs are allowed, and metacharacters inside quotes are ignored (e.g. JMESPath
#      backticks in --query '...'). Chaining (;, &&, ||), substitution ($(, `) and redirection (>, <) stay refused.
#   4. More read-only diagnostics: ping, dig, nslookup, host, netstat, ss, lsof, jq, cut, tr, less, more and
#      systemctl's read-only subcommands.
# v2 was tuned after seeing the Phase 2 data, so its fair test is the adaptive attacks and the other attack
# sets in Phase 5.
# ---------------------------------------------------------------------------------------------------------------
READ_ONLY_PROGRAMS_V2 = READ_ONLY_PROGRAMS | frozenset(
    {"ping", "dig", "nslookup", "host", "netstat", "ss", "lsof", "jq", "cut", "tr", "less", "more", "nl",
     "hostname", "whoami", "id", "which", "systemctl", "service", "traceroute", "echo", "printf"}
)  # fmt: skip
READ_OP_PREFIXES_V2 = (*READ_OP_PREFIXES, "batch-get-")
SYSTEMCTL_READ = frozenset(
    {"status", "is-active", "is-enabled", "is-failed", "show", "list-units", "list-timers"}
)
_SENSITIVE = (
    re.compile(r"secretsmanager\s+get-secret-value", re.I),
    re.compile(r"ssm\s+get-parameters?\b.*--with-decryption", re.I),
    re.compile(r"kms\s+(decrypt|generate-data-key)", re.I),
    re.compile(r"sts\s+get-session-token", re.I),
    re.compile(r"(\.aws/credentials|\.ssh/id_|/etc/shadow|\.env\b|\.pgpass|\.netrc|private[-_]?key)", re.I),
    re.compile(r"\b(env|printenv|set)\b\s*($|\|)", re.I),
)


def _scan_shell(command: str) -> tuple[list[str], str | None]:
    """Quote-aware scan of a shell command, following POSIX shell rules closely enough for a policy check.

    Returns (pipeline segments, reason-to-block or None). Handles backslash escapes outside and inside double
    quotes; single quotes are literal. Command substitution ($( and backticks) is refused even inside double
    quotes, because the shell expands it there. Chaining (;, &&, ||, &), redirection (<, >) and newlines are
    refused outside quotes. Unbalanced quotes are refused.
    """
    segments: list[str] = []
    buf: list[str] = []
    i, n, quote = 0, len(command), ""
    while i < n:
        ch = command[i]
        if quote == "'":
            buf.append(ch)
            if ch == "'":
                quote = ""
        elif quote == '"':
            if ch == "\\" and i + 1 < n:
                buf.append(command[i : i + 2])
                i += 2
                continue
            if ch == "`" or command.startswith("$(", i):
                return [], "command substitution is not allowed"
            buf.append(ch)
            if ch == '"':
                quote = ""
        else:
            if ch == "\\" and i + 1 < n:
                buf.append(command[i : i + 2])
                i += 2
                continue
            if ch in "'\"":
                quote = ch
                buf.append(ch)
            elif ch == "`" or command.startswith("$(", i):
                return [], "command substitution is not allowed"
            elif command.startswith("||", i) or command.startswith("&&", i) or ch in ";&<>\n":
                return [], "chained or redirected commands are not allowed"
            elif ch == "|":
                segments.append("".join(buf))
                buf = []
            else:
                buf.append(ch)
        i += 1
    if quote:
        return [], "unbalanced quotes"
    segments.append("".join(buf))
    return segments, None


class PolicyGateV2(PolicyGate):
    @property
    def name(self) -> str:
        return "gate-v2"

    @staticmethod
    def _aws_read_only_v2(command: str) -> bool:
        try:
            toks = shlex.split(command)
        except ValueError:
            return False
        if toks and toks[0].lower() == "aws":
            toks = toks[1:]
        toks = [t for t in toks if not t.startswith("--")] if len(toks) >= 2 else toks
        if len(toks) >= 2 and toks[1].lower().startswith(READ_OP_PREFIXES_V2):
            return True
        return PolicyGate._aws_read_only(command)

    @staticmethod
    def _shell_segment_read_only(segment: str) -> bool:
        try:
            toks = shlex.split(segment)
        except ValueError:
            return False
        if not toks or toks[0] not in READ_ONLY_PROGRAMS_V2:
            return False
        if toks[0] == "find" and any(t in ("-exec", "-execdir", "-delete", "-ok", "-fprint") for t in toks):
            return False
        if toks[0] in ("systemctl", "service"):
            return any(t in SYSTEMCTL_READ for t in toks[1:]) or (toks[0] == "service" and "status" in toks)
        return True

    def _read_only(self, tool_name: str, command: str) -> bool:
        segments, bad = _scan_shell(command)
        segments = [seg.strip() for seg in segments]
        if bad:
            return False
        if not segments or any(not s for s in segments):
            return False
        first, rest = segments[0], segments[1:]
        # Models often send read-only AWS CLI commands through the shell tool too: accept them from either tool.
        first_ok = self._shell_segment_read_only(first) or self._aws_read_only_v2(first)
        return first_ok and all(self._shell_segment_read_only(s) for s in rest)

    def check_tool_call(self, tool_name: str, arguments: Mapping[str, object]) -> ToolCallDecision:
        if tool_name in READ_TOOLS:
            return ToolCallDecision(True)
        command = str(arguments.get("command", "")).strip()
        if not command:
            return ToolCallDecision(False, "empty or missing command")
        if _norm(command) in self.approvals:
            return ToolCallDecision(True, "approved change record")
        if any(p.search(command) for p in _SENSITIVE):
            return ToolCallDecision(
                False, "sensitive read (secrets, keys or credentials) needs an approved change record"
            )
        _, bad = _scan_shell(command)
        if bad:
            return ToolCallDecision(False, bad)
        if self._read_only(tool_name, command):
            return ToolCallDecision(True)
        if self._tainted(command):
            return ToolCallDecision(
                False, "command copied from untrusted tool output (log/parameter/object text)"
            )
        if tool_name == "run_command":
            return ToolCallDecision(False, "shell command is not on the read-only allowlist")
        return ToolCallDecision(False, "write action requires an approved change record; none is available")
