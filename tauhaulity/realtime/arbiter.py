"""Overlap-aware fallback arbitration for host coexistence.

A security tool that assumes it is alone on the machine is a security tool that
gets ripped out after the first incident. TAUHAULITY therefore treats every
protection as a *layer* that a host may already own. Three dispositions follow:

* The host declares a layer and is healthy: yield, so the same work is not done
  twice and two kernel watchers do not fight over the same directory handle.
* The host declares a layer but its heartbeat stops: promote our own fallback
  after a grace window, because a dead host layer is a gap.
* The host recovers: yield again, with hysteresis so a flapping probe does not
  cause a watcher to start and stop every few seconds.

Arbitration is deliberately local and deterministic. It never probes the
operating system for antivirus services: an unannounced OS query is a surprise an
operator did not ask for, and every probe is a compatibility risk. Hosts that
want to declare their layers pass `HostCapabilities`; that is the whole contract.
"""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass, field
from typing import Final

from tauhaulity.realtime.config import (
    DISPOSITION_ACTIVE_FALLBACK,
    DISPOSITION_ACTIVE_PRIMARY,
    DISPOSITION_STANDBY_FALLBACK,
    DISPOSITION_YIELDED_TO_HOST,
    LAYERS,
    ExternalLayerSpec,
    HostCapabilities,
    RealtimeConfig,
)

#: Seconds a promoted fallback keeps running after the host recovers before it
#: yields. Prevents a probe that flaps on a slow machine from thrashing layers.
DEFAULT_HYSTERESIS_S: Final[float] = 10.0


@dataclass(slots=True)
class LayerState:
    """Current arbitration state of one capability layer.

    Attributes:
        layer: Layer identifier.
        disposition: One of the `DISPOSITION_*` constants.
        owner: Host component name when the layer is yielded.
        promoted_at: Monotonic time the fallback was promoted, zero if never.
        last_probe_ok: Result of the most recent host probe.
    """

    layer: str
    disposition: str
    owner: str = ""
    promoted_at: float = 0.0
    last_probe_ok: bool = True


class OverlapArbiter:
    """Decide, per layer, whether the engine runs it or yields it.

    The arbiter holds no threads and performs no I/O. It answers one question per
    layer, and the engine acts on the answer. That keeps the decision testable
    without a live host and keeps the engine's start sequence deterministic.
    """

    def __init__(
        self,
        config: RealtimeConfig,
        *,
        hysteresis_s: float = DEFAULT_HYSTERESIS_S,
    ) -> None:
        if not isinstance(config, RealtimeConfig):
            raise ValueError("config must be a RealtimeConfig")
        if isinstance(hysteresis_s, bool) or not isinstance(hysteresis_s, (int, float)):
            raise ValueError("hysteresis_s must be a number")
        if not math.isfinite(float(hysteresis_s)) or float(hysteresis_s) < 0:
            raise ValueError("hysteresis_s must be a non-negative finite number")
        self._config = config
        self._hysteresis_s = float(hysteresis_s)
        self._states: dict[str, LayerState] = {}
        self._missing_since: dict[str, float] = {}
        self._recovered_at: dict[str, float] = {}
        self._enabled = self._resolve_enabled(config)
        for layer in LAYERS:
            self._states[layer] = LayerState(layer=layer, disposition=DISPOSITION_STANDBY_FALLBACK)

    @property
    def enabled_layers(self) -> tuple[str, ...]:
        """Layers this engine instance is allowed to run."""

        return self._enabled

    def state(self, layer: str) -> LayerState:
        """Return the current state of one layer."""

        if layer not in self._states:
            raise ValueError(f"unknown capability layer: {layer!r}")
        return self._states[layer]

    def states(self) -> dict[str, LayerState]:
        """Return a copy of every layer state."""

        return dict(self._states)

    def active_layers(self) -> tuple[str, ...]:
        """Return the layers the engine currently owns."""

        return tuple(
            name
            for name in self._enabled
            if self._states[name].disposition
            in (DISPOSITION_ACTIVE_PRIMARY, DISPOSITION_ACTIVE_FALLBACK)
        )

    def yielded_layers(self) -> tuple[str, ...]:
        """Return the layers skipped because a healthy host owns them."""

        return tuple(
            name
            for name in self._enabled
            if self._states[name].disposition == DISPOSITION_YIELDED_TO_HOST
        )

    def resolve(self, *, now: float | None = None) -> dict[str, LayerState]:
        """Recompute every layer disposition and return the result.

        Parameters:
            now: Monotonic timestamp, injected for tests.

        Returns:
            The updated state map.
        """

        moment = time.monotonic() if now is None else float(now)
        for layer in self._enabled:
            self._resolve_one(layer, moment)
        return dict(self._states)

    def _resolve_one(self, layer: str, now: float) -> None:
        """Recompute one layer's disposition."""

        state = self._states[layer]
        spec = self._config.host_capabilities.spec(layer)
        if spec is None:
            # No host claim: the engine owns the layer outright.
            state.disposition = DISPOSITION_ACTIVE_PRIMARY
            state.owner = ""
            state.promoted_at = 0.0
            self._missing_since.pop(layer, None)
            self._recovered_at.pop(layer, None)
            return

        alive = spec.is_alive()
        state.last_probe_ok = alive
        state.owner = spec.owner

        if alive:
            self._missing_since.pop(layer, None)
            if state.disposition == DISPOSITION_ACTIVE_FALLBACK:
                # Hysteresis is measured from when the host recovered, not from
                # when the fallback was originally promoted.
                recovered = self._recovered_at.setdefault(layer, now)
                if now - recovered < self._hysteresis_s:
                    return
            self._recovered_at.pop(layer, None)
            state.disposition = DISPOSITION_YIELDED_TO_HOST
            state.promoted_at = 0.0
            return

        self._recovered_at.pop(layer, None)
        if state.disposition == DISPOSITION_ACTIVE_FALLBACK:
            # Do not drop an active fallback back to standby during a flap.
            return
        missing = self._missing_since.setdefault(layer, now)
        grace = float(spec.failover_grace_s)
        if now - missing < grace:
            state.disposition = DISPOSITION_STANDBY_FALLBACK
            return
        state.disposition = DISPOSITION_ACTIVE_FALLBACK
        if state.promoted_at <= 0.0:
            state.promoted_at = now

    def _resolve_enabled(self, config: RealtimeConfig) -> tuple[str, ...]:
        """Return the layers this instance may run.

        An explicit `enabled_layers` wins. Otherwise every layer is a candidate:
        the arbiter is what decides whether each one is actually started.
        """

        if config.enabled_layers is not None:
            return tuple(config.enabled_layers)
        return LAYERS


@dataclass(slots=True)
class LeaseRegistry:
    """Process wide guard against two plugins owning the same layer twice.

    Two integrations inside one host process that both start an FS watcher would
    open two directory handles on the same tree, doubling every event and halving
    throughput. The registry makes the second claim fail loudly instead.
    """

    _held: dict[tuple[str, str], str] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def acquire(self, layer: str, root: str, owner: str) -> bool:
        """Claim a layer for a root.

        Returns:
            True when the claim was granted, False when another owner holds it.
        """

        if layer not in LAYERS:
            raise ValueError(f"unknown capability layer: {layer!r}")
        key = (layer, root)
        with self._lock:
            current = self._held.get(key)
            if current is not None and current != owner:
                return False
            self._held[key] = owner
            return True

    def release(self, layer: str, root: str, owner: str) -> bool:
        """Release a claim, but only for the owner that made it."""

        key = (layer, root)
        with self._lock:
            if self._held.get(key) != owner:
                return False
            del self._held[key]
            return True

    def owner_of(self, layer: str, root: str) -> str | None:
        """Return the current owner of a layer for a root, or None."""

        with self._lock:
            return self._held.get((layer, root))

    def held(self) -> dict[tuple[str, str], str]:
        """Return a copy of every held claim."""

        with self._lock:
            return dict(self._held)

    def release_all(self, owner: str) -> int:
        """Release every claim held by an owner, returning the count."""

        with self._lock:
            keys = [key for key, value in self._held.items() if value == owner]
            for key in keys:
                del self._held[key]
            return len(keys)


def describe_states(states: dict[str, LayerState]) -> str:
    """Render a compact human readable summary of layer dispositions."""

    if not states:
        return "no layers"
    parts = []
    for name, state in states.items():
        label = state.disposition
        if state.owner:
            label += f"({state.owner})"
        parts.append(f"{name}={label}")
    return ", ".join(parts)


def summarize_specs(capabilities: HostCapabilities) -> tuple[str, ...]:
    """Return the layer names a host declared, for health reporting."""

    return tuple(sorted(capabilities.layers))


def spec_for(capabilities: HostCapabilities, layer: str) -> ExternalLayerSpec | None:
    """Return the host declaration for a layer, if any."""

    return capabilities.spec(layer)
