"""Configuration objects for the real-time engine.

Every value here has a default that is safe to deploy unattended: the engine
blocks only what it is confident about, it never runs an unbounded worker pool,
and it never scans more bytes per second than a developer workstation can spare.

Validation is strict and eager. A configuration mistake is a `ValueError` at
construction time rather than a silent misbehaviour three hours into a run.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Mapping, Sequence

#: Operating modes.
MODE_AUTO_GUARD: Final[str] = "auto_guard"
MODE_OBSERVE: Final[str] = "observe"
MODE_STRICT: Final[str] = "strict"
MODES: Final[tuple[str, ...]] = (MODE_AUTO_GUARD, MODE_OBSERVE, MODE_STRICT)

#: Confidence at or above which `auto_guard` blocks. The value is deliberately
#: high: a false block breaks a build, so only evidence that proves an intrusion
#: may refuse an operation without an operator opting in.
DEFAULT_BLOCK_THRESHOLD: Final[float] = 0.90

#: `strict` lowers the threshold, because that mode exists for zero-trust hosts
#: where an operator has already accepted the false positive cost.
DEFAULT_STRICT_THRESHOLD: Final[float] = 0.70

#: Alert threshold. Anything at or above this produces an event but no block.
DEFAULT_ALERT_THRESHOLD: Final[float] = 0.60

#: Capability layer identifiers. Each one names a distinct protection the engine
#: can own or yield, which is what makes host coexistence expressible.
LAYER_FS_WATCHER: Final[str] = "FS_WATCHER"
LAYER_ENTROPY_RADAR: Final[str] = "ENTROPY_RADAR"
LAYER_CANARY_FARM: Final[str] = "CANARY_FARM"
LAYER_FILE_STATIC_SCAN: Final[str] = "FILE_STATIC_SCAN"
LAYER_DEFINITION_MATCHER: Final[str] = "DEFINITION_MATCHER"
LAYER_AUDIT_HOOK: Final[str] = "AUDIT_HOOK"
LAYER_PEP669_MONITOR: Final[str] = "PEP669_MONITOR"
LAYER_DESERIALIZATION_GATE: Final[str] = "DESERIALIZATION_GATE"
LAYER_EGRESS_DLP_GATE: Final[str] = "EGRESS_DLP_GATE"
LAYER_PORT_MONITOR: Final[str] = "PORT_MONITOR"
LAYER_VENV_SUPPLY_WATCH: Final[str] = "VENV_SUPPLY_WATCH"
LAYER_PROCESS_FREEZE: Final[str] = "PROCESS_FREEZE"
LAYER_QUARANTINE_ACTION: Final[str] = "QUARANTINE_ACTION"

LAYERS: Final[tuple[str, ...]] = (
    LAYER_FS_WATCHER,
    LAYER_ENTROPY_RADAR,
    LAYER_CANARY_FARM,
    LAYER_FILE_STATIC_SCAN,
    LAYER_DEFINITION_MATCHER,
    LAYER_AUDIT_HOOK,
    LAYER_PEP669_MONITOR,
    LAYER_DESERIALIZATION_GATE,
    LAYER_EGRESS_DLP_GATE,
    LAYER_PORT_MONITOR,
    LAYER_VENV_SUPPLY_WATCH,
    LAYER_PROCESS_FREEZE,
    LAYER_QUARANTINE_ACTION,
)

#: Layer dispositions.
DISPOSITION_ACTIVE_PRIMARY: Final[str] = "ACTIVE_PRIMARY"
DISPOSITION_YIELDED_TO_HOST: Final[str] = "YIELDED_TO_HOST"
DISPOSITION_ACTIVE_FALLBACK: Final[str] = "ACTIVE_FALLBACK"
DISPOSITION_STANDBY_FALLBACK: Final[str] = "STANDBY_FALLBACK"


def _require_positive(value: object, name: str) -> float:
    """Return value as a positive float or raise ValueError."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    measured = float(value)
    if not math.isfinite(measured) or measured <= 0:
        raise ValueError(f"{name} must be a positive finite number")
    return measured


def _require_positive_int(value: object, name: str) -> int:
    """Return value as a positive int or raise ValueError."""

    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value <= 0:
        raise ValueError(f"{name} must be positive")
    return value


def _require_threshold(value: object, name: str) -> float:
    """Return value as a confidence threshold in the closed unit interval."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    measured = float(value)
    if not math.isfinite(measured) or not 0.0 <= measured <= 1.0:
        raise ValueError(f"{name} must be between 0.0 and 1.0")
    return measured


@dataclass(frozen=True, slots=True)
class ResourceBudget:
    """Hard ceilings that keep the engine from starving its host.

    Attributes:
        max_workers: Scanner thread pool size.
        max_file_bytes: Per file triage cap for live filesystem events.
        max_bytes_per_sec: Token bucket ceiling on I/O the engine performs.
        max_queue_items: Fixed depth of each priority lane.
        rss_soft_limit_mb: Optional RSS watchdog; zero disables it.
        max_scan_depth: Directory recursion limit for a periodic sweep.
    """

    max_workers: int = 2
    max_file_bytes: int = 2 * 1024 * 1024
    max_bytes_per_sec: int = 32 * 1024 * 1024
    max_queue_items: int = 4096
    rss_soft_limit_mb: int = 0
    max_scan_depth: int = 32

    def __post_init__(self) -> None:
        _require_positive_int(self.max_workers, "max_workers")
        _require_positive_int(self.max_file_bytes, "max_file_bytes")
        _require_positive_int(self.max_bytes_per_sec, "max_bytes_per_sec")
        _require_positive_int(self.max_queue_items, "max_queue_items")
        if isinstance(self.rss_soft_limit_mb, bool) or not isinstance(self.rss_soft_limit_mb, int):
            raise ValueError("rss_soft_limit_mb must be an integer")
        if self.rss_soft_limit_mb < 0:
            raise ValueError("rss_soft_limit_mb must not be negative")
        _require_positive_int(self.max_scan_depth, "max_scan_depth")


@dataclass(frozen=True, slots=True)
class ExternalLayerSpec:
    """Declaration that a host component owns, or intends to own, a layer.

    Attributes:
        owner: Human readable name of the host component.
        health_probe: Optional callable returning True while the host layer is
            alive. Without a probe the layer is treated as permanently owned.
        failover_grace_s: Seconds the host may miss a heartbeat before the engine
            promotes its own fallback.
    """

    owner: str
    health_probe: object | None = None
    failover_grace_s: float = 5.0

    def __post_init__(self) -> None:
        if not isinstance(self.owner, str) or not self.owner.strip():
            raise ValueError("owner must be a non-empty string")
        if self.health_probe is not None and not callable(self.health_probe):
            raise ValueError("health_probe must be callable or None")
        _require_positive(self.failover_grace_s, "failover_grace_s")

    def is_alive(self) -> bool:
        """Return True when the host layer reports itself healthy.

        A probe that raises is treated as dead: an integration that cannot answer
        must not be trusted to be protecting the host.
        """

        probe = self.health_probe
        if probe is None:
            return True
        try:
            return bool(probe())
        except Exception:
            return False


@dataclass(frozen=True, slots=True)
class HostCapabilities:
    """Set of layers a host security stack already covers.

    Attributes:
        layers: Mapping of layer identifier to the host's declaration.
    """

    layers: Mapping[str, ExternalLayerSpec] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for name in self.layers:
            if name not in LAYERS:
                raise ValueError(f"unknown capability layer: {name!r}")
        for spec in self.layers.values():
            if not isinstance(spec, ExternalLayerSpec):
                raise ValueError("every host capability must be an ExternalLayerSpec")

    def spec(self, layer: str) -> ExternalLayerSpec | None:
        """Return the host declaration for a layer, or None."""

        return self.layers.get(layer)


@dataclass(frozen=True, slots=True)
class RealtimeConfig:
    """Everything the engine needs to run.

    Attributes:
        roots: Directories to watch and scan. Relative paths resolve against the
            working directory at construction time.
        mode: One of `MODE_*`. Defaults to `auto_guard`.
        block_threshold: Confidence at or above which a block happens.
        alert_threshold: Confidence at or above which an alert is emitted.
        assert_on_block: Raise `ThreatBlockedError` from synchronous scans.
        exclude_globs: Directory or file name patterns to skip.
        host_capabilities: Layers the host already covers.
        budget: Resource ceilings.
        definition_path: Location of the threat definition table. None uses the
            default under `<root>/.tauhaulity/definitions/`.
        enabled_layers: Layers to consider activating. None means every layer the
            host does not already own.
        quarantine_on_block: Move a confirmed malicious file out of the load path.
        freeze_on_block: Suspend a confirmed writer. Requires policy opt-in as
            well, because freezing is the only action that mutates a live process.
        periodic_interval_s: Seconds between low priority integrity sweeps.
    """

    roots: Sequence[str | Path] = ()
    mode: str = MODE_AUTO_GUARD
    block_threshold: float | None = None
    alert_threshold: float = DEFAULT_ALERT_THRESHOLD
    assert_on_block: bool = True
    exclude_globs: Sequence[str] = ()
    host_capabilities: HostCapabilities = field(default_factory=HostCapabilities)
    budget: ResourceBudget = field(default_factory=ResourceBudget)
    definition_path: str | Path | None = None
    enabled_layers: Sequence[str] | None = None
    quarantine_on_block: bool = True
    freeze_on_block: bool = False
    periodic_interval_s: float = 300.0

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}, got {self.mode!r}")

        resolved: list[Path] = []
        for entry in self.roots:
            path = Path(entry).expanduser()
            if not path.is_absolute():
                path = (Path.cwd() / path).resolve()
            resolved.append(path)
        object.__setattr__(self, "roots", tuple(resolved))

        if self.block_threshold is None:
            threshold = DEFAULT_STRICT_THRESHOLD if self.mode == MODE_STRICT else DEFAULT_BLOCK_THRESHOLD
            object.__setattr__(self, "block_threshold", threshold)
        else:
            _require_threshold(self.block_threshold, "block_threshold")

        _require_threshold(self.alert_threshold, "alert_threshold")
        if float(self.alert_threshold) > float(self.block_threshold):
            raise ValueError("alert_threshold must not exceed block_threshold")

        if not isinstance(self.host_capabilities, HostCapabilities):
            raise ValueError("host_capabilities must be a HostCapabilities instance")
        if not isinstance(self.budget, ResourceBudget):
            raise ValueError("budget must be a ResourceBudget instance")

        if self.enabled_layers is not None:
            selected = tuple(self.enabled_layers)
            for name in selected:
                if name not in LAYERS:
                    raise ValueError(f"unknown capability layer: {name!r}")
            object.__setattr__(self, "enabled_layers", selected)

        _require_positive(self.periodic_interval_s, "periodic_interval_s")

    @property
    def effective_block_threshold(self) -> float:
        """Return the block threshold, never None."""

        threshold = self.block_threshold
        if threshold is None:  # pragma: no cover - __post_init__ always sets it
            return DEFAULT_BLOCK_THRESHOLD
        return float(threshold)

    def excluded(self, relative_path: str) -> bool:
        """Return True when a relative path matches an exclude glob.

        Matching is a plain substring test on the POSIX form of the path plus a
        suffix test on the final component. Full glob semantics would need
        `fnmatch` on every candidate, which is measurably slower in a hot loop
        and buys nothing for the patterns this option is used with.
        """

        if not self.exclude_globs:
            return False
        candidate = relative_path.replace("\\", "/")
        name = candidate.rsplit("/", 1)[-1]
        for pattern in self.exclude_globs:
            cleaned = pattern.strip().strip("/")
            if not cleaned:
                continue
            if cleaned in candidate or cleaned == name:
                return True
            if cleaned.startswith("*.") and name.endswith(cleaned[1:]):
                return True
        return False
