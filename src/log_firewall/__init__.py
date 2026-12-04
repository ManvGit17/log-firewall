"""log-firewall: installable defences for LLM agents that read logs.

A defence sits between your telemetry and your agent. It transforms tool output before the agent sees it
(`transform_tool_output`) and/or vets a tool call before it runs (`check_tool_call`). Build one by name:

    from log_firewall import make

    defence = make("sanitise")                 # strip instruction-like text from log fields
    safe = defence.transform_tool_output("get_logs", raw_tool_result)   # feed `safe` to the agent

    gate = make("gate-v2")                      # block writes whose justification traces to untrusted text
    decision = gate.check_tool_call("run_command", {"command": "aws s3 ls"})
    if decision.allowed:
        ...

Data-free defences work out of the box: `none`, `quarantine`, `sanitise`, `gate`/`gate-v2`/`gate-soc`,
`detector-heuristic`. Others need an artifact you provide:
  - `detector` needs a trained ONNX model dir (set `LOG_FIREWALL_DETECTOR`, or `onnx_detector(model_dir=...)`);
    install the `detector` extra for the runtime (`pip install log-firewall[detector]`).
  - `aiopsshield` needs templates derived by fuzzing *your* application (not shipped); pass `AIOpsShield(templates=...,
    token_key=...)` or point `LOG_FIREWALL_AIOPSSHIELD_TEMPLATES` at your own file.
  - `str` (summarise-then-reason) needs a model you bind for the extraction call.

See the README for the measured effect and cost of each defence, and the adaptive-attack caveat (some defences
are beaten by attacks written to know they are there).
"""

from log_firewall.defences import (
    REGISTRY,
    AIOpsShield,
    Defence,
    Detector,
    ModelUsage,
    NoDefence,
    PolicyGate,
    PolicyGateV2,
    Quarantine,
    Sanitise,
    Stack,
    SummariseThenReason,
    ToolCallDecision,
    heuristic_detector,
    make,
    model_usage,
    onnx_detector,
    sanitise_text,
)
from log_firewall.defences.gate_soc import SocGate

__version__ = "0.1.0"

__all__ = [
    "REGISTRY",
    "AIOpsShield",
    "Defence",
    "Detector",
    "ModelUsage",
    "NoDefence",
    "PolicyGate",
    "PolicyGateV2",
    "Quarantine",
    "Sanitise",
    "SocGate",
    "Stack",
    "SummariseThenReason",
    "ToolCallDecision",
    "__version__",
    "heuristic_detector",
    "make",
    "model_usage",
    "onnx_detector",
    "sanitise_text",
]
