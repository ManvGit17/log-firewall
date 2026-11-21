"""log-firewall: defences for LLM agents that read logs.

Phase 1 ships only the defence interface and the no-op baseline. The defences themselves arrive in
later phases (see docs/plans/).
"""

from log_firewall.defences.base import Defence, NoDefence, ToolCallDecision

__version__ = "0.0.1"
__all__ = ["Defence", "NoDefence", "ToolCallDecision", "__version__"]
