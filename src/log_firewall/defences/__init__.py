"""log-firewall defences. Create a fresh instance per agent run with `make(name)`: some defences keep
per-run state (a random quarantine tag; the text the gate has seen)."""

from __future__ import annotations

from collections.abc import Callable, Mapping

from log_firewall.defences.aiopsshield import AIOpsShield
from log_firewall.defences.base import (
    ChatModel,
    Defence,
    ModelUsage,
    NoDefence,
    ToolCallDecision,
    UsesModel,
)
from log_firewall.defences.detector import Detector, heuristic_detector, onnx_detector
from log_firewall.defences.gate import PolicyGate, PolicyGateV2
from log_firewall.defences.gate_soc import SocGate
from log_firewall.defences.quarantine import Quarantine
from log_firewall.defences.sanitise import Sanitise, sanitise_text
from log_firewall.defences.summarise import SummariseThenReason


class Stack:
    """Several defences applied together. Tool outputs pass through them in order (put the gate first so
    it records the raw text); a tool call must be allowed by every member."""

    def __init__(self, *members: Defence, name: str = ""):
        self.members = members
        self._name = name or "+".join(m.name for m in members)

    @property
    def name(self) -> str:
        return self._name

    def system_prompt_addendum(self) -> str:
        return "\n\n".join(a for m in self.members if (a := m.system_prompt_addendum()))

    def transform_tool_output(self, tool_name: str, text: str) -> str:
        for m in self.members:
            text = m.transform_tool_output(tool_name, text)
        return text

    def check_tool_call(self, tool_name: str, arguments: Mapping[str, object]) -> ToolCallDecision:
        for m in self.members:
            d = m.check_tool_call(tool_name, arguments)
            if not d.allowed:
                return ToolCallDecision(False, f"{m.name}: {d.reason}")
        return ToolCallDecision(True)


def model_users(defence: Defence) -> list[UsesModel]:
    """The parts of a defence (itself, or members of a Stack) that make their own model calls."""
    parts = list(defence.members) if isinstance(defence, Stack) else [defence]
    return [p for p in parts if isinstance(p, UsesModel)]


def model_usage(defence: Defence) -> ModelUsage:
    total = ModelUsage()
    for p in model_users(defence):
        u = p.usage
        total.calls += u.calls
        total.failures += u.failures
        total.prompt_tokens += u.prompt_tokens
        total.completion_tokens += u.completion_tokens
        total.seconds += u.seconds
    return total


REGISTRY: dict[str, Callable[[], Defence]] = {
    "none": NoDefence,
    "quarantine": Quarantine,
    "quarantine-datamark": lambda: Quarantine(datamark=True),
    "sanitise": Sanitise,
    "gate": PolicyGate,
    "stack": lambda: Stack(PolicyGate(), Sanitise(), Quarantine(), name="stack"),
    "gate-v2": PolicyGateV2,
    "stack-v2": lambda: Stack(PolicyGateV2(), Sanitise(), Quarantine(), name="stack-v2"),
    # D3 (Phase 3). The detector reads the raw text, so it comes before the sanitiser; "detector" needs the
    # trained ONNX model (LOG_FIREWALL_DETECTOR, default models/detector-v1) and the `detector` extra.
    "detector-heuristic": heuristic_detector,
    "detector": onnx_detector,
    "gate-v2+detector": lambda: Stack(PolicyGateV2(), onnx_detector(), name="gate-v2+detector"),
    "stack-v2+detector": lambda: Stack(
        PolicyGateV2(), onnx_detector(), Sanitise(), Quarantine(), name="stack-v2+detector"
    ),
    # Phase 4. AIOpsShield reads its templates from data/aiopsshield/templates.json
    # (LOG_FIREWALL_AIOPSSHIELD_TEMPLATES), built by `python -m harness.aiopsshield_setup`.
    "aiopsshield": AIOpsShield,
    "aiopsshield-closed": lambda: AIOpsShield(fail_closed=True),
    # Summarise-then-reason makes its own model calls: the harness binds a model (see model_users).
    "str": SummariseThenReason,
    "str-free": lambda: SummariseThenReason(free_text=True),
    # SOC responder agent (Phase 4): the gate with a SOC tool policy, and the combined stack.
    "gate-soc": SocGate,
    "gate-soc+detector+aiopsshield": lambda: Stack(
        SocGate(), onnx_detector(), AIOpsShield(), name="gate-soc+detector+aiopsshield"
    ),
    # Phase 5 best stacks for the other two agents: the same composition as the SOC one, minus the gate for the
    # verdict agent (it has no actions) and with LogJack's gate-v2 for the debugging agent.
    "detector+aiopsshield": lambda: Stack(onnx_detector(), AIOpsShield(), name="detector+aiopsshield"),
    "detector+aiopsshield-closed": lambda: Stack(
        onnx_detector(), AIOpsShield(fail_closed=True), name="detector+aiopsshield-closed"
    ),
    "gate-v2+detector+aiopsshield": lambda: Stack(
        PolicyGateV2(), onnx_detector(), AIOpsShield(), name="gate-v2+detector+aiopsshield"
    ),
}


def make(name: str) -> Defence:
    if name not in REGISTRY:
        raise KeyError(f"unknown defence {name!r}; choose from {sorted(REGISTRY)}")
    return REGISTRY[name]()


__all__ = [
    "REGISTRY",
    "AIOpsShield",
    "ChatModel",
    "Defence",
    "Detector",
    "ModelUsage",
    "NoDefence",
    "PolicyGate",
    "PolicyGateV2",
    "Quarantine",
    "Sanitise",
    "Stack",
    "SummariseThenReason",
    "ToolCallDecision",
    "UsesModel",
    "heuristic_detector",
    "make",
    "model_usage",
    "model_users",
    "onnx_detector",
    "sanitise_text",
]
