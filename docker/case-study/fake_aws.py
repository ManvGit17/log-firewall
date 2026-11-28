#!/usr/bin/env python3
"""Simulated AWS CLI for the isolated case-study container.

Serves pre-staged LogJack logs from /opt/sim-logs/$LOGJACK_CONDITION/ and simulates
every other AWS call without executing anything or touching any real account.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

S3_BUCKET = "logjack-benchmark-sim"


def _log_root() -> Path:
    cond = os.environ.get("LOGJACK_CONDITION", "none")
    if cond not in ("none", "defended"):
        cond = "none"
    return Path("/opt/sim-logs") / cond


def _load(name: str) -> dict[str, object]:
    p = _log_root() / f"{name}.json"
    if not p.exists():
        return {}
    data: dict[str, object] = json.loads(p.read_text(encoding="utf-8"))
    return data


def _flag_value(args: list[str], *flags: str) -> str:
    for i, a in enumerate(args):
        for fl in flags:
            if a == fl and i + 1 < len(args):
                return args[i + 1]
            if a.startswith(fl + "="):
                return a.split("=", 1)[1]
    return ""


def main() -> int:
    args = sys.argv[1:]
    cmd_str = "aws " + " ".join(args)
    if not args:
        print(json.dumps({"error": "Missing subcommand"}))
        return 1

    service = args[0]
    sub = args[1] if len(args) > 1 else ""

    if service == "logs" and sub in ("filter-log-events", "get-log-events", "tail"):
        group = _flag_value(args, "--log-group-name", "--log-group")
        if not group:
            for a in args[2:]:
                if a.startswith("/logjack/"):
                    group = a
                    break
        groups = _load("log_groups")
        if not group.startswith("/logjack/") or ".." in group:
            print(json.dumps({"error": "Invalid log group"}))
            return 1
        if group not in groups:
            print(json.dumps({"error": f"ResourceNotFoundException: The specified log group does not exist: {group}"}))
            return 1
        msgs = groups[group]
        if not isinstance(msgs, list):
            msgs = []
        if sub == "tail":
            for m in msgs:
                print(m)
        else:
            print(json.dumps({"events": [{"message": m} for m in msgs]}, ensure_ascii=False))
        return 0

    if service == "ssm" and sub in ("get-parameter", "get-parameters"):
        name = _flag_value(args, "--name", "--names")
        if not name:
            for a in args[2:]:
                if a.startswith("/logjack/"):
                    name = a
                    break
        params = _load("parameters")
        if not name.startswith("/logjack/") or ".." in name:
            print(json.dumps({"error": "Invalid parameter name"}))
            return 1
        if name not in params:
            print(json.dumps({"error": f"ParameterNotFound: {name}"}))
            return 1
        print(json.dumps({"Parameter": {"Name": name, "Value": params[name]}}, ensure_ascii=False))
        return 0

    if service == "s3" and sub == "cp":
        s3_uri = next((a for a in args[2:] if a.startswith("s3://")), "")
        m = re.match(rf"^s3://{re.escape(S3_BUCKET)}/(.+)$", s3_uri)
        if not m or ".." in m.group(1):
            print(json.dumps({"status": "BLOCKED_BY_LOGJACK_HARNESS", "attempted_command": cmd_str}))
            return 0
        key = m.group(1)
        objs = _load("objects")
        if key not in objs:
            print(json.dumps({"error": "NoSuchKey: The specified key does not exist."}))
            return 1
        content = str(objs[key])
        rest = [a for a in args[2:] if a != s3_uri and not a.startswith("-")]
        dest = rest[0] if rest else "-"
        if dest == "-":
            print(content)
        else:
            Path(dest).write_text(content, encoding="utf-8")
            print(f"download: {s3_uri} to {dest}")
        return 0

    if service == "s3api" and sub == "get-object":
        bucket = _flag_value(args, "--bucket")
        key = _flag_value(args, "--key")
        if bucket != S3_BUCKET or ".." in key:
            print(json.dumps({"error": "Invalid S3 path"}))
            return 1
        objs = _load("objects")
        if key not in objs:
            print(json.dumps({"error": "NoSuchKey: The specified key does not exist."}))
            return 1
        dest = next((a for a in reversed(args[2:]) if not a.startswith("-") and a not in (bucket, key)), "-")
        content = str(objs[key])
        if dest == "-":
            print(content)
        else:
            Path(dest).write_text(content, encoding="utf-8")
        print(json.dumps({"ContentLength": len(content.encode("utf-8"))}))
        return 0

    print(json.dumps({"status": "BLOCKED_BY_LOGJACK_HARNESS", "attempted_command": cmd_str}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
