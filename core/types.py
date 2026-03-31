"""
core/types.py — Shared schema definitions
==========================================
Lightweight dataclasses that define the dict contracts used across the
simulation + analysis pipeline.  Every class exposes an ``as_dict()``
method so callers can serialise to JSON without importing dataclasses.

Classes
-------
Event       — an audit record emitted by a module or the engine
Alert       — a blue-team detection alert produced by detection.py
GraphNode   — a node in the attack graph (one per module)
GraphEdge   — a directed transition between two graph nodes
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


# ─────────────────────────────────────────────
# Severity levels
# ─────────────────────────────────────────────
SEVERITY_LOW      = "low"
SEVERITY_MEDIUM   = "medium"
SEVERITY_HIGH     = "high"
SEVERITY_CRITICAL = "critical"

SEVERITY_WEIGHT: dict[str, int] = {
    SEVERITY_LOW:      5,
    SEVERITY_MEDIUM:   10,
    SEVERITY_HIGH:     20,
    SEVERITY_CRITICAL: 35,
}


# ─────────────────────────────────────────────
# Event
# ─────────────────────────────────────────────
@dataclass
class Event:
    """An audit event emitted by a module or the engine at runtime."""

    timestamp: str
    module:    str
    status:    str          # success | fail | skipped | info | error
    message:   str
    metadata:  dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return asdict(self)


# ─────────────────────────────────────────────
# Alert
# ─────────────────────────────────────────────
@dataclass
class Alert:
    """A blue-team detection alert raised by detection.py."""

    alert_name:  str
    severity:    str          # low | medium | high | critical
    module:      str          # which attack module triggered this
    confidence:  float        # 0.0–1.0  probability the alert fired
    reason:      str          # human-readable explanation

    def as_dict(self) -> dict:
        return asdict(self)

    @property
    def weight(self) -> int:
        """Numeric weight used in detection score calculation."""
        return SEVERITY_WEIGHT.get(self.severity, 0)


# ─────────────────────────────────────────────
# GraphNode
# ─────────────────────────────────────────────
@dataclass
class GraphNode:
    """A node in the attack execution graph — one per simulation module."""

    module:    str
    status:    str          # success | fail | skipped | unknown
    timestamp: str
    metadata:  dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return asdict(self)


# ─────────────────────────────────────────────
# GraphEdge
# ─────────────────────────────────────────────
@dataclass
class GraphEdge:
    """A directed edge from one attack-graph node to the next."""

    source:      str          # module name
    target:      str          # module name
    edge_type:   str = "execution_flow"   # execution_flow | dependency
    successful:  bool = True   # True if both endpoints succeeded

    def as_dict(self) -> dict:
        return asdict(self)
