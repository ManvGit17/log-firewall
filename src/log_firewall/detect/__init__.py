"""Injection detectors for single log lines. `heuristic` needs nothing; the trained ONNX detector arrives later."""

from log_firewall.detect import heuristic

__all__ = ["heuristic"]
