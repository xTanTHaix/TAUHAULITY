"""Bounded, priority aware event bus for the real-time engine.

The bus is the seam between producers (a kernel watcher, an audit hook, a
periodic sweep) and the single consumer that classifies and responds. It has to
survive a filesystem storm without growing, without blocking the producer, and
without dropping a critical event because a background sweep filled the queue.

Four lanes implement that last requirement. Each lane is an independent bounded
ring, so a flood of `P3_PERIODIC` items can never delay a `P0_CRITICAL` canary
trip. Draining always serves the highest non-empty lane first.

Coalescing happens before the ring: a repeated `modified` notification for the
same path inside the window is folded into the previous item instead of
consuming a slot. Canary paths, definition matches and high entropy alerts bypass
coalescing entirely, because two touches on a tripwire are two pieces of evidence.
"""

from __future__ import annotations

import json
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Final, Iterator

#: Lane identifiers, ordered from most to least urgent.
LANE_CRITICAL: Final[str] = "P0_CRITICAL"
LANE_RUNTIME: Final[str] = "P1_RUNTIME"
LANE_FILESYSTEM: Final[str] = "P2_FILESYSTEM"
LANE_PERIODIC: Final[str] = "P3_PERIODIC"

LANES: Final[tuple[str, ...]] = (
    LANE_CRITICAL,
    LANE_RUNTIME,
    LANE_FILESYSTEM,
    LANE_PERIODIC,
)

#: Default slot capacity per lane. The critical lane is intentionally small: a
#: queue that deep means the consumer is already failing, and a short lane makes
#: that visible in the drop counter instead of hiding it behind memory growth.
DEFAULT_LANE_CAPACITY: Final[dict[str, int]] = {
    LANE_CRITICAL: 256,
    LANE_RUNTIME: 1024,
    LANE_FILESYSTEM: 2048,
    LANE_PERIODIC: 512,
}

#: Default coalescing window in seconds.
DEFAULT_COALESCE_WINDOW_S: Final[float] = 0.15


@dataclass(frozen=True, slots=True)
class BusItem:
    """One queued notification.

    Attributes:
        lane: Lane the item was queued on.
        kind: Detector specific kind string, such as `modified` or `canary`.
        target: Path, command or address the notification concerns.
        payload: Extra structured detail, JSON serialisable.
        queued_ns: `time.perf_counter_ns()` at enqueue time.
        coalesced: How many notifications were folded into this item.
    """

    lane: str
    kind: str
    target: str
    payload: dict[str, Any] = field(default_factory=dict)
    queued_ns: int = 0
    coalesced: int = 0

    def to_json(self) -> str:
        """Return the item as a single line of JSON."""

        return json.dumps(
            {
                "lane": self.lane,
                "kind": self.kind,
                "target": self.target,
                "payload": self.payload,
                "coalesced": self.coalesced,
            },
            sort_keys=True,
            separators=(",", ":"),
        )


@dataclass(slots=True)
class BusStats:
    """Counters describing bus utilisation.

    Attributes:
        queued: Total items enqueued.
        dequeued: Total items handed to the consumer.
        dropped_by_lane: Per lane drop counters.
        coalesced: Total notifications folded into an existing item.
        high_water: Largest single lane depth observed.
    """

    queued: int = 0
    dequeued: int = 0
    dropped_by_lane: dict[str, int] = field(default_factory=dict)
    coalesced: int = 0
    high_water: int = 0


class EventBus:
    """Four lane bounded queue with adaptive coalescing.

    The bus is not thread safe by design: the specification puts a single
    dispatcher thread on the consumer side and requires producers to funnel
    through one producer per lane. A host that needs multi-threaded producers
    wraps `publish` in its own lock, which is cheaper than paying for a lock on
    every enqueue in the common single-producer case.
    """

    def __init__(
        self,
        *,
        lane_capacity: dict[str, int] | None = None,
        coalesce_window_s: float = DEFAULT_COALESCE_WINDOW_S,
    ) -> None:
        capacities = dict(DEFAULT_LANE_CAPACITY)
        if lane_capacity:
            for name, size in lane_capacity.items():
                if name not in LANES:
                    raise ValueError(f"unknown lane: {name!r}")
                if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
                    raise ValueError("lane capacity must be a positive integer")
                capacities[name] = size
        if isinstance(coalesce_window_s, bool) or not isinstance(coalesce_window_s, (int, float)):
            raise ValueError("coalesce_window_s must be a number")
        if float(coalesce_window_s) < 0:
            raise ValueError("coalesce_window_s must not be negative")

        self._lanes: dict[str, deque[BusItem]] = {
            name: deque(maxlen=capacities[name]) for name in LANES
        }
        self._capacity = capacities
        self._window_ns = int(float(coalesce_window_s) * 1_000_000_000)
        self._last_seen: dict[tuple[str, str], int] = {}
        self._max_coalesce_keys = max(1024, sum(capacities.values()) * 2)
        self._lock = threading.Lock()
        self._stats = BusStats(dropped_by_lane={name: 0 for name in LANES})

    @property
    def capacity(self) -> dict[str, int]:
        """Return a copy of the per lane capacity map."""

        return dict(self._capacity)

    def depth(self, lane: str) -> int:
        """Return the current depth of one lane."""

        with self._lock:
            return len(self._lanes[lane])

    def depths(self) -> dict[str, int]:
        """Return the depth of every lane."""

        with self._lock:
            return {name: len(queue) for name, queue in self._lanes.items()}

    def stats(self) -> BusStats:
        """Return a copy of the counters."""

        with self._lock:
            return BusStats(
                queued=self._stats.queued,
                dequeued=self._stats.dequeued,
                dropped_by_lane=dict(self._stats.dropped_by_lane),
                coalesced=self._stats.coalesced,
                high_water=self._stats.high_water,
            )

    def _record_coalesce_stamp(self, key: tuple[str, str], now: int) -> None:
        """Record a coalescing timestamp while keeping `_last_seen` bounded."""

        self._last_seen.pop(key, None)
        self._last_seen[key] = now
        if len(self._last_seen) <= self._max_coalesce_keys:
            return
        cutoff = now - self._window_ns
        stale = [k for k, stamp in self._last_seen.items() if stamp < cutoff]
        for k in stale:
            del self._last_seen[k]
        overflow = len(self._last_seen) - self._max_coalesce_keys
        if overflow > 0:
            for k in list(self._last_seen)[:overflow]:
                del self._last_seen[k]

    def publish(
        self,
        lane: str,
        kind: str,
        target: str,
        payload: dict[str, Any] | None = None,
        *,
        coalesce: bool = True,
    ) -> bool:
        """Queue one notification.

        Parameters:
            lane: One of `LANES`.
            kind: Detector specific kind string.
            target: Path, command or address.
            payload: Extra structured detail.
            coalesce: When False the item always consumes a slot. Canary and
                definition hits pass False so no evidence is merged away.

        Returns:
            True when the item was queued, False when the lane was full and the
            item was dropped.
        """

        if lane not in self._lanes:
            raise ValueError(f"unknown lane: {lane!r}")
        now = time.perf_counter_ns()
        key = (lane, target)
        with self._lock:
            queue = self._lanes[lane]
            if coalesce and self._window_ns > 0:
                previous = self._last_seen.get(key)
                if previous is not None and now - previous < self._window_ns:
                    if queue and queue[-1].target == target and queue[-1].kind == kind:
                        merged = queue.pop()
                        queue.append(
                            BusItem(
                                lane=merged.lane,
                                kind=merged.kind,
                                target=merged.target,
                                payload=dict(payload) if payload is not None else merged.payload,
                                queued_ns=merged.queued_ns,
                                coalesced=merged.coalesced + 1,
                            )
                        )
                        self._record_coalesce_stamp(key, now)
                        self._stats.coalesced += 1
                        return True

            if len(queue) >= self._capacity[lane]:
                self._stats.dropped_by_lane[lane] = self._stats.dropped_by_lane.get(lane, 0) + 1
                return False
            queue.append(
                BusItem(
                    lane=lane,
                    kind=kind,
                    target=target,
                    payload=dict(payload or {}),
                    queued_ns=now,
                )
            )
            if coalesce and self._window_ns > 0:
                self._record_coalesce_stamp(key, now)
            self._stats.queued += 1
            depth = len(queue)
            if depth > self._stats.high_water:
                self._stats.high_water = depth
            return True

    def drain(self, limit: int | None = None) -> list[BusItem]:
        """Remove and return up to `limit` items, most urgent lane first."""

        if limit is not None and limit <= 0:
            return []
        collected: list[BusItem] = []
        remaining = limit
        with self._lock:
            for name in LANES:
                queue = self._lanes[name]
                while queue and (remaining is None or remaining > 0):
                    collected.append(queue.popleft())
                    self._stats.dequeued += 1
                    if remaining is not None:
                        remaining -= 1
                if remaining is not None and remaining <= 0:
                    break
        return collected

    def __iter__(self) -> Iterator[BusItem]:
        """Iterate over a drained snapshot, most urgent lane first."""

        return iter(self.drain())

    def __len__(self) -> int:
        """Return the total number of queued items."""

        with self._lock:
            return sum(len(queue) for queue in self._lanes.values())

    def clear(self) -> None:
        """Drop every queued item and reset the coalescing memory."""

        with self._lock:
            for queue in self._lanes.values():
                queue.clear()
            self._last_seen.clear()


def lane_for_trigger(trigger_kind: str, *, critical: bool = False) -> str:
    """Return the lane a trigger belongs on.

    Parameters:
        trigger_kind: One of the `TRIGGER_*` strings from `events`.
        critical: True for a confirmed tripwire, which always takes the top lane.
    """

    if critical:
        return LANE_CRITICAL
    mapping: dict[str, str] = {
        "file": LANE_FILESYSTEM,
        "runtime": LANE_RUNTIME,
        "process": LANE_RUNTIME,
        "network": LANE_RUNTIME,
        "periodic": LANE_PERIODIC,
        "manual": LANE_FILESYSTEM,
    }
    return mapping.get(trigger_kind, LANE_PERIODIC)


def make_handler(sink: Callable[[BusItem], None]) -> Callable[[EventBus], int]:
    """Return a function that drains a bus into `sink` and reports the count.

    Provided so a host dispatcher thread needs three lines rather than a loop,
    and so the drain contract stays identical everywhere it is used.
    """

    def _drain(bus: EventBus) -> int:
        items = bus.drain()
        for item in items:
            sink(item)
        return len(items)

    return _drain
