"""Contracts shared by fault-tolerant experimental defense bridges."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol, runtime_checkable

from tauhaulity.core.contracts import Finding, ScanContext


class BridgeStatus(str, Enum):
    """Health state of one registered experimental bridge module."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    TRIPPED = "tripped"
    DISABLED = "disabled"


@dataclass(frozen=True, slots=True)
class BridgeHealth:
    """Bounded telemetry record returned by a bridge heartbeat probe.

    Attributes:
        bridge_id: Unique short identifier such as 'e01_dns_beacon'.
        target_pillar: Core pillar number (1..12) enhanced by this bridge.
        target_module: Logical target module label for audit diagnostics.
        status: Current BridgeStatus reported by the module or router.
        latency_ms: Measured probe duration in milliseconds.
        detail: Concise human-readable status note (never secret material).
    """

    bridge_id: str
    target_pillar: int
    target_module: str
    status: BridgeStatus
    latency_ms: float
    detail: str = ""


@dataclass(frozen=True, slots=True)
class BridgeResult:
    """Outcome emitted by a single BridgeRouter.enhance invocation."""

    finding: Finding
    used_bridge: bool
    bridge_id: str
    status: BridgeStatus
    reason: str = ""
    extras: dict[str, object] = field(default_factory=dict)


@runtime_checkable
class BridgeModule(Protocol):
    """Protocol implemented by every experimental defense bridge."""

    bridge_id: str
    target_pillar: int
    target_module: str
    timeout_s: float

    def heartbeat(self) -> BridgeHealth:
        """Return bounded module readiness without throwing exceptions."""
        ...

    def enhance(self, ctx: ScanContext, baseline: Finding) -> Finding:
        """Optionally enrich a baseline pillar Finding with additive evidence."""
        ...
