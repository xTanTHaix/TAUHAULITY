"""Resource governor and per-detector circuit breakers.

Two failure modes matter when a scanner runs inside someone else's process:

* **A detector throws.** One broken adapter must not stop the other five from
  running. Each detector therefore gets its own breaker: after `max_failures`
  consecutive faults it is skipped for a cooldown window, then retried once.
* **The engine eats the host.** A token bucket caps I/O rate, a byte cap caps per
  file work, and an optional RSS watchdog sheds background sweeps when the process
  approaches a memory ceiling.

A `ThreatBlockedError` is a security verdict, not a detector fault, and never
trips a breaker. That distinction is the difference between "this adapter is
broken" and "this adapter is working correctly and telling you something".
"""

from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass
from typing import Final

#: Breaker states.
BREAKER_CLOSED: Final[str] = "closed"
BREAKER_OPEN: Final[str] = "open"
BREAKER_HALF_OPEN: Final[str] = "half_open"

#: Default consecutive fault count before a breaker opens.
DEFAULT_MAX_FAILURES: Final[int] = 3

#: Default cooldown before a tripped breaker is retried.
DEFAULT_COOLDOWN_S: Final[float] = 30.0


@dataclass(slots=True)
class BreakerState:
    """State of one detector's circuit breaker.

    Attributes:
        name: Detector identifier.
        state: One of the `BREAKER_*` constants.
        failures: Consecutive faults observed.
        opened_at: Monotonic time the breaker opened, zero when closed.
        total_faults: Lifetime fault count, for diagnostics.
        total_successes: Lifetime success count.
    """

    name: str
    state: str = BREAKER_CLOSED
    failures: int = 0
    opened_at: float = 0.0
    total_faults: int = 0
    total_successes: int = 0


class CircuitBreaker:
    """Per detector fault isolation.

    The breaker is a plain state machine with an injected clock, so its behaviour
    under a cooldown can be tested without sleeping.
    """

    def __init__(
        self,
        name: str,
        *,
        max_failures: int = DEFAULT_MAX_FAILURES,
        cooldown_s: float = DEFAULT_COOLDOWN_S,
    ) -> None:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name must be a non-empty string")
        if isinstance(max_failures, bool) or not isinstance(max_failures, int) or max_failures < 1:
            raise ValueError("max_failures must be a positive integer")
        if isinstance(cooldown_s, bool) or not isinstance(cooldown_s, (int, float)):
            raise ValueError("cooldown_s must be a number")
        if float(cooldown_s) < 0:
            raise ValueError("cooldown_s must not be negative")
        self._name = name
        self._max_failures = int(max_failures)
        self._cooldown_s = float(cooldown_s)
        self._state = BreakerState(name=name)

    @property
    def name(self) -> str:
        """Detector identifier."""

        return self._name

    @property
    def state(self) -> str:
        """Current breaker state."""

        return self._state.state

    @property
    def failures(self) -> int:
        """Consecutive faults since the last success."""

        return self._state.failures

    def snapshot(self) -> BreakerState:
        """Return a copy of the state."""

        return BreakerState(
            name=self._state.name,
            state=self._state.state,
            failures=self._state.failures,
            opened_at=self._state.opened_at,
            total_faults=self._state.total_faults,
            total_successes=self._state.total_successes,
        )

    def allow(self, *, now: float | None = None) -> bool:
        """Return True when the detector may run.

        An open breaker whose cooldown has elapsed transitions to half open and
        allows exactly one probe call; a success closes it, a fault reopens it.
        """

        moment = time.monotonic() if now is None else float(now)
        if self._state.state == BREAKER_CLOSED:
            return True
        if self._state.state == BREAKER_HALF_OPEN:
            return True
        if moment - self._state.opened_at >= self._cooldown_s:
            self._state.state = BREAKER_HALF_OPEN
            return True
        return False

    def record_success(self) -> None:
        """Record a healthy call and close the breaker."""

        self._state.failures = 0
        self._state.state = BREAKER_CLOSED
        self._state.opened_at = 0.0
        self._state.total_successes += 1

    def record_failure(self, *, now: float | None = None) -> None:
        """Record a fault and open the breaker once the limit is reached."""

        moment = time.monotonic() if now is None else float(now)
        self._state.failures += 1
        self._state.total_faults += 1
        if self._state.state == BREAKER_HALF_OPEN:
            self._state.state = BREAKER_OPEN
            self._state.opened_at = moment
            return
        if self._state.failures >= self._max_failures:
            self._state.state = BREAKER_OPEN
            self._state.opened_at = moment

    def reset(self) -> None:
        """Return the breaker to a clean closed state."""

        self._state = BreakerState(name=self._name)


class TokenBucket:
    """Rate limiter for engine initiated I/O.

    A simple token bucket is enough: the goal is to keep a large extract or copy
    job from saturating the disk, not to enforce a precise bandwidth contract.
    """

    def __init__(self, rate_per_sec: int, *, burst: int | None = None) -> None:
        if isinstance(rate_per_sec, bool) or not isinstance(rate_per_sec, int):
            raise ValueError("rate_per_sec must be an integer")
        if rate_per_sec <= 0:
            raise ValueError("rate_per_sec must be positive")
        capacity = int(burst) if burst is not None else max(rate_per_sec, 1)
        if capacity <= 0:
            raise ValueError("burst must be positive")
        self._rate = float(rate_per_sec)
        self._capacity = float(capacity)
        self._tokens = float(capacity)
        self._updated = time.monotonic()

    @property
    def rate_per_sec(self) -> float:
        """Configured refill rate."""

        return self._rate

    @property
    def capacity(self) -> float:
        """Bucket capacity in bytes."""

        return self._capacity

    def _refill(self, now: float) -> None:
        """Refill the bucket for the time elapsed since the last call.

        The clock is injected so tests can drive the bucket without sleeping. A
        timestamp that moves backwards is ignored rather than treated as negative
        elapsed time: an injected clock starting at zero is a legitimate pattern,
        and subtracting a large `time.monotonic()` from it must not drain the
        bucket. The first call therefore rebases the clock instead of refilling.
        """

        elapsed = now - self._updated
        if elapsed < 0.0:
            self._updated = now
            return
        if elapsed <= 0.0:
            return
        self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
        self._updated = now

    def try_consume(self, amount: int, *, now: float | None = None) -> bool:
        """Consume `amount` tokens when available.

        Returns:
            True when the work may proceed, False when it must wait or be skipped.
        """

        if isinstance(amount, bool) or not isinstance(amount, int):
            raise ValueError("amount must be an integer")
        if amount <= 0:
            return True
        moment = time.monotonic() if now is None else float(now)
        self._refill(moment)
        if self._tokens < amount:
            return False
        self._tokens -= amount
        return True

    def available(self, *, now: float | None = None) -> float:
        """Return the currently available tokens."""

        moment = time.monotonic() if now is None else float(now)
        self._refill(moment)
        return self._tokens


def current_rss_mb() -> float:
    """Return the resident set size of this process in MiB, or zero.

    Uses only the standard library: `GetProcessMemoryInfo` through ctypes on
    Windows, `/proc/self/statm` on Linux. A platform where neither works reports
    zero, which the governor treats as "no measurement" rather than "no memory
    used".
    """

    if sys.platform.startswith("linux"):
        try:
            with open("/proc/self/statm", "r", encoding="ascii") as handle:
                fields = handle.read().split()
            resident_pages = int(fields[1])
            page_size = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
            return (resident_pages * int(page_size)) / (1024 * 1024)
        except (OSError, ValueError, IndexError):
            return 0.0
    if os.name == "nt":
        try:
            import ctypes
            import ctypes.wintypes as wintypes

            class _Counters(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _Counters()
            counters.cb = ctypes.sizeof(_Counters)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            handle = kernel32.GetCurrentProcess()
            if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return 0.0
            return float(counters.WorkingSetSize) / (1024 * 1024)
        except (OSError, AttributeError, ValueError):
            return 0.0
    return 0.0


@dataclass(slots=True)
class GovernorStats:
    """Counters describing governor activity.

    Attributes:
        throttled: Times the token bucket refused work.
        rss_sheds: Times a background sweep was skipped for memory.
        breaker_trips: Times a breaker opened.
    """

    throttled: int = 0
    rss_sheds: int = 0
    breaker_trips: int = 0


class ResourceGovernor:
    """Enforce the budget and own the per detector breakers.

    The governor is deliberately not thread safe: the engine calls it from one
    dispatcher thread. A host that drives the engine from several threads wraps
    the call sites, which is cheaper than a lock on every budget check.
    """

    def __init__(
        self,
        *,
        max_file_bytes: int = 2 * 1024 * 1024,
        max_bytes_per_sec: int = 32 * 1024 * 1024,
        rss_soft_limit_mb: int = 0,
        max_failures: int = DEFAULT_MAX_FAILURES,
        cooldown_s: float = DEFAULT_COOLDOWN_S,
    ) -> None:
        if isinstance(max_file_bytes, bool) or not isinstance(max_file_bytes, int):
            raise ValueError("max_file_bytes must be an integer")
        if max_file_bytes <= 0:
            raise ValueError("max_file_bytes must be positive")
        self._max_file_bytes = int(max_file_bytes)
        self._bucket = TokenBucket(max_bytes_per_sec)
        self._rss_limit = float(rss_soft_limit_mb)
        self._max_failures = int(max_failures)
        self._cooldown_s = float(cooldown_s)
        self._breakers: dict[str, CircuitBreaker] = {}
        self._stats = GovernorStats()

    @property
    def max_file_bytes(self) -> int:
        """Per file byte ceiling."""

        return self._max_file_bytes

    @property
    def stats(self) -> GovernorStats:
        """Return a copy of the counters."""

        return GovernorStats(
            throttled=self._stats.throttled,
            rss_sheds=self._stats.rss_sheds,
            breaker_trips=self._stats.breaker_trips,
        )

    def breaker(self, name: str) -> CircuitBreaker:
        """Return the breaker for a detector, creating it on first use."""

        existing = self._breakers.get(name)
        if existing is not None:
            return existing
        created = CircuitBreaker(
            name, max_failures=self._max_failures, cooldown_s=self._cooldown_s
        )
        self._breakers[name] = created
        return created

    def breaker_states(self) -> dict[str, str]:
        """Return the state of every breaker that has been used."""

        return {name: breaker.state for name, breaker in self._breakers.items()}

    def allow_bytes(self, amount: int, *, now: float | None = None) -> bool:
        """Return True when `amount` bytes of work fit the rate budget."""

        allowed = self._bucket.try_consume(amount, now=now)
        if not allowed:
            self._stats.throttled += 1
        return allowed

    def allow_file(self, size: int) -> bool:
        """Return True when a file of `size` bytes may be triaged."""

        if isinstance(size, bool) or not isinstance(size, int):
            raise ValueError("size must be an integer")
        return 0 <= size <= self._max_file_bytes

    def allow_periodic(self, *, now: float | None = None) -> bool:
        """Return True when a background sweep may run.

        A configured RSS ceiling sheds background work first: a periodic integrity
        sweep is the least urgent thing the engine does, so it is the first thing
        to give up when memory is tight.
        """

        if self._rss_limit <= 0:
            return True
        measured = current_rss_mb()
        if measured <= 0.0:
            return True
        if measured >= self._rss_limit:
            self._stats.rss_sheds += 1
            return False
        return True

    def note_breaker_trip(self) -> None:
        """Record that a breaker opened."""

        self._stats.breaker_trips += 1

    def run_guarded(self, name: str, action: object, *args: object, **kwargs: object) -> object:
        """Call `action` under the detector's breaker.

        Parameters:
            name: Detector name, also the breaker key.
            action: Callable to invoke.
            *args: Positional arguments for the callable.
            **kwargs: Keyword arguments for the callable.

        Returns:
            Whatever the callable returned, or None when the breaker refused the
            call or the call raised. Faults are counted, never propagated: a
            broken adapter must not take down the dispatcher.

        Raises:
            TypeError: When action is not callable.
        """

        if not callable(action):
            raise TypeError("action must be callable")
        breaker = self.breaker(name)
        if not breaker.allow():
            return None
        try:
            result = action(*args, **kwargs)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:
            # A security verdict must propagate rather than trip the detector's
            # fault breaker.
            from tauhaulity.realtime.responder import ThreatBlockedError

            if isinstance(exc, ThreatBlockedError):
                raise
            was_open = breaker.state == BREAKER_OPEN
            breaker.record_failure()
            if not was_open and breaker.state == BREAKER_OPEN:
                self.note_breaker_trip()
            return None
        breaker.record_success()
        return result
