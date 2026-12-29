"""Structured threat events emitted by the real-time engine.

Every detection the engine makes leaves one :class:`ThreatEvent`. The record is
frozen, JSON serialisable and deliberately explicit: an operator reading a log
line must be able to answer "what was seen, how sure was the engine, and what did
it do about it" without consulting a second source.

The severity and confidence fields are separate on purpose. Confidence says how
strong the evidence is; severity says how much the matched capability matters.
A confirmed canary read is high confidence and high severity, while a single
high entropy write in a compressed format is low confidence and low severity.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Final

#: Severity ladder. Ordered from least to most urgent so callers can compare.
SEVERITY_INFO: Final[str] = "info"
SEVERITY_LOW: Final[str] = "low"
SEVERITY_MEDIUM: Final[str] = "medium"
SEVERITY_HIGH: Final[str] = "high"
SEVERITY_CRITICAL: Final[str] = "critical"

SEVERITY_ORDER: Final[tuple[str, ...]] = (
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
)

#: What the engine decided to do about an event.
ACTION_NONE: Final[str] = "none"
ACTION_ALERTED: Final[str] = "alerted"
ACTION_QUARANTINED: Final[str] = "quarantined"
ACTION_BLOCKED: Final[str] = "blocked"
ACTION_FROZEN: Final[str] = "frozen"

#: Trigger families, mirroring the routing table in the specification.
TRIGGER_FILE: Final[str] = "file"
TRIGGER_RUNTIME: Final[str] = "runtime"
TRIGGER_NETWORK: Final[str] = "network"
TRIGGER_PROCESS: Final[str] = "process"
TRIGGER_PERIODIC: Final[str] = "periodic"
TRIGGER_MANUAL: Final[str] = "manual"


def utc_now() -> str:
    """Return the current time as an RFC 3339 timestamp with a UTC offset."""

    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class ThreatEvent:
    """One detection, with the evidence that produced it.

    Attributes:
        event_id: Monotonic identifier unique within one engine instance.
        timestamp_utc: RFC 3339 timestamp of the detection.
        monotonic_ns: `time.perf_counter_ns()` value, for latency measurement.
        severity: One of the `SEVERITY_*` constants.
        confidence: Calibrated score in `0.0 .. 1.0`.
        matched_rules: Rule identifiers that contributed to the score.
        pillar: Pillar or bridge that produced the detection, when one applies.
        detector: Concrete detector name, such as `entropy_radar`.
        trigger_kind: One of the `TRIGGER_*` constants.
        target: Path, command, or address the event concerns.
        pid: Process that caused the event when attribution succeeded.
        sha256: Digest of the offending payload when one was hashed.
        entropy: Measured entropy when the detector produced one.
        evidence: Short human readable explanation, never a secret value.
        recommended_action: What the engine believes should happen.
        action_taken: One of the `ACTION_*` constants.
        blocked: True only when an operation was actually refused.
        backend_tier: Native tier that produced the measurement.
    """

    event_id: int
    timestamp_utc: str
    monotonic_ns: int
    severity: str
    confidence: float
    matched_rules: tuple[str, ...] = ()
    pillar: str = ""
    detector: str = ""
    trigger_kind: str = TRIGGER_MANUAL
    target: str = ""
    pid: int | None = None
    sha256: str = ""
    entropy: float | None = None
    evidence: str = ""
    recommended_action: str = ACTION_NONE
    action_taken: str = ACTION_NONE
    blocked: bool = False
    backend_tier: str = "python"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON ready mapping with tuples converted to lists."""

        payload = asdict(self)
        payload["matched_rules"] = list(self.matched_rules)
        return payload

    def to_json(self) -> str:
        """Return the event as a single line of JSON."""

        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    @property
    def is_blocking(self) -> bool:
        """True when the event represents an operation the engine refused."""

        return self.blocked or self.action_taken in (ACTION_BLOCKED, ACTION_QUARANTINED, ACTION_FROZEN)


@dataclass(frozen=True, slots=True)
class EngineHealth:
    """Snapshot of which layers are running and how the engine is behaving.

    Attributes:
        started: True between a successful `start()` and `stop()`.
        mode: Operating mode the engine was configured with.
        active_layers: Layer identifiers the engine owns.
        yielded_layers: Layer identifiers skipped because a host owns them.
        definition_version: Version string of the loaded definition table.
        definition_age_s: Age of the definition table in seconds.
        queue_depths: Per lane queue depth.
        dropped_by_lane: Per lane drop counters.
        coalesced_count: Notifications merged into a previous event.
        breaker_states: Per detector circuit breaker state.
        backend_tier: Native tier backing the measurements.
        subscriber_count: Registered event subscribers.
    """

    started: bool
    mode: str
    active_layers: tuple[str, ...] = ()
    yielded_layers: tuple[str, ...] = ()
    definition_version: str = ""
    definition_age_s: float = 0.0
    definitions_tampered: bool = False
    queue_depths: dict[str, int] = field(default_factory=dict)
    dropped_by_lane: dict[str, int] = field(default_factory=dict)
    coalesced_count: int = 0
    breaker_states: dict[str, str] = field(default_factory=dict)
    backend_tier: str = "python"
    subscriber_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON ready mapping."""

        payload = asdict(self)
        payload["active_layers"] = list(self.active_layers)
        payload["yielded_layers"] = list(self.yielded_layers)
        return payload

    def to_json(self) -> str:
        """Return the snapshot as a single line of JSON."""

        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True, slots=True)
class EngineMetrics:
    """Counters describing what the engine has done since it started.

    Attributes:
        events_emitted: Total events published.
        events_blocked: Events whose action refused an operation.
        events_alerted: Events that produced an alert without a refusal.
        scans_completed: Synchronous scans that finished.
        bytes_triaged: Total bytes examined by the triage path.
        scan_errors: Scans that raised and were contained.
        subscriber_dropped: Subscriber callbacks that raised.
        uptime_s: Seconds since `start()`.
        p50_latency_ms: Median detection latency when measured.
        p95_latency_ms: 95th percentile detection latency when measured.
    """

    events_emitted: int = 0
    events_blocked: int = 0
    events_alerted: int = 0
    scans_completed: int = 0
    bytes_triaged: int = 0
    scan_errors: int = 0
    subscriber_dropped: int = 0
    uptime_s: float = 0.0
    p50_latency_ms: float | None = None
    p95_latency_ms: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON ready mapping."""

        return asdict(self)

    def to_json(self) -> str:
        """Return the counters as a single line of JSON."""

        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
