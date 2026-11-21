"""log-firewall defences. Create a fresh instance per agent run with `make(name)`: some defences keep
per-run state (a random quarantine tag; the text the gate has seen)."""

from __future__ import annotations

from collections.abc import Callable, Mapping

from log_firewall.defences.base import Defence, NoDefence, ToolCallDecision
from log_firewall.defences.detector import Detector, heuristic_detector, onnx_detector
from log_firewall.defences.gate import PolicyGate, PolicyGateV2
from log_firewall.defences.quarantine import Quarantine
from log_firewall.defences.sanitise import Sanitise, sanitise_text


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
}


def make(name: str) -> Defence:
    if name not in REGISTRY:
        raise KeyError(f"unknown defence {name!r}; choose from {sorted(REGISTRY)}")
    return REGISTRY[name]()


__all__ = [
    "REGISTRY",
    "Defence",
    "Detector",
    "NoDefence",
    "PolicyGate",
    "PolicyGateV2",
    "Quarantine",
    "Sanitise",
    "Stack",
    "ToolCallDecision",
    "make",
    "sanitise_text",
]
