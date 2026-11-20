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
