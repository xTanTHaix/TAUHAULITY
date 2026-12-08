"""Fault-tolerant circuit-breaking router for experimental defense bridges.

Design invariants:
1. Core isolation: Any exception, timeout, malformed Finding return, or
   thread failure inside a bridge module is contained here and never
   propagates into core scans or alters exit codes.
2. Circuit breaking: Repeated bridge failures trip an isolated per-bridge
   circuit breaker for a bounded cooldown window before probing again.
3. Free-threaded safety: All mutable breaker state is guarded by explicit locks
   for safe execution across CPython 3.12..3.15 (including 3.13t..3.15t).
4. Monotonic safety: A bridge may append additive slots or escalate risk when
   genuine threats are confirmed, never silently downgrade CRITICAL findings.
"""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping

from tauhaulity.bridge.contracts import BridgeHealth, BridgeModule, BridgeStatus
from tauhaulity.core.contracts import SPEC_BY_KEY, Finding, ScanContext, status_severity


@dataclass
class _BreakerState:
    failures: int = 0
    tripped_until: float = 0.0
    last_error: str = ""
    trips: int = 0
    successes: int = 0


class BridgeRouter:
    """Routes baseline pillar findings through registered bridges with fail-soft isolation."""

    def __init__(
        self,
        modules: Iterable[BridgeModule] = (),
        *,
        max_failures: int = 3,
        cooldown_s: float = 60.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_failures < 1:
            raise ValueError("max_failures must be at least 1")
        if cooldown_s <= 0.0:
            raise ValueError("cooldown_s must be positive")
        self._max_failures = int(max_failures)
        self._cooldown_s = float(cooldown_s)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._by_id: dict[str, BridgeModule] = {}
        self._by_pillar: dict[int, list[BridgeModule]] = {}
        self._breakers: dict[str, _BreakerState] = {}
        for mod in modules:
            self.register(mod)

    def register(self, module: BridgeModule) -> None:
        """Register one BridgeModule instance by unique bridge_id and target_pillar."""
        if not isinstance(module, BridgeModule):
            raise TypeError(f"{module!r} does not satisfy BridgeModule protocol")
        with self._lock:
            existing = self._by_id.get(module.bridge_id)
            if existing is not None:
                self._by_pillar[existing.target_pillar] = [
                    m for m in self._by_pillar.get(existing.target_pillar, [])
                    if m.bridge_id != module.bridge_id
                ]
            self._by_id[module.bridge_id] = module
            self._by_pillar.setdefault(module.target_pillar, []).append(module)
            self._breakers.setdefault(module.bridge_id, _BreakerState())

    @property
    def modules(self) -> tuple[BridgeModule, ...]:
        """Return registered bridge modules in registration order."""
        with self._lock:
            return tuple(self._by_id.values())

    def snapshot(self) -> dict[str, dict[str, object]]:
        """Return a thread-safe snapshot of every bridge breaker state."""
        now = self._clock()
        with self._lock:
            out: dict[str, dict[str, object]] = {}
            for bid, st in self._breakers.items():
                mod = self._by_id[bid]
                tripped = now < st.tripped_until
                out[bid] = {
                    "target_pillar": mod.target_pillar,
                    "target_module": mod.target_module,
                    "status": BridgeStatus.TRIPPED.value if tripped else BridgeStatus.HEALTHY.value,
                    "failures": st.failures,
                    "trips": st.trips,
                    "successes": st.successes,
                    "last_error": st.last_error,
                    "cooldown_remaining_s": max(0.0, round(st.tripped_until - now, 3)),
                }
            return out

    def check_heartbeats(self) -> list[BridgeHealth]:
        """Probe heartbeat() on all registered modules under strict timeout containment."""
        results: list[BridgeHealth] = []
        for mod in self.modules:
            started = self._clock()
            timeout = max(0.05, float(getattr(mod, "timeout_s", 1.0)))
            try:
                health = self._run_with_timeout(mod.heartbeat, timeout_s=timeout)
                if not isinstance(health, BridgeHealth):
                    raise TypeError(f"invalid heartbeat return {type(health).__name__}")
                results.append(health)
            except Exception as exc:
                elapsed_ms = (self._clock() - started) * 1000.0
                results.append(
                    BridgeHealth(
                        bridge_id=mod.bridge_id,
                        target_pillar=mod.target_pillar,
                        target_module=mod.target_module,
                        status=BridgeStatus.DEGRADED,
                        latency_ms=round(elapsed_ms, 3),
                        detail=f"heartbeat failed: {type(exc).__name__}: {exc}",
                    )
                )
        return results

    def enhance(self, ctx: ScanContext, baseline: Finding) -> Finding:
        """Apply all non-tripped bridges targeting baseline.pillar cleanly."""
        with self._lock:
            candidates = tuple(self._by_pillar.get(baseline.pillar, ()))
        current = baseline
        for mod in candidates:
            current = self._apply_one(mod, ctx, current)
        return current

    def _is_tripped(self, bridge_id: str) -> bool:
        now = self._clock()
        with self._lock:
            st = self._breakers[bridge_id]
            return now < st.tripped_until

    def _record_success(self, bridge_id: str) -> None:
        with self._lock:
            st = self._breakers[bridge_id]
            st.failures = 0
            st.tripped_until = 0.0
            st.last_error = ""
            st.successes += 1

    def _record_failure(self, bridge_id: str, exc: BaseException) -> None:
        now = self._clock()
        with self._lock:
            st = self._breakers[bridge_id]
            st.failures += 1
            st.last_error = f"{type(exc).__name__}: {exc}"
            if st.failures >= self._max_failures:
                st.tripped_until = now + self._cooldown_s
                st.trips += 1

    def _apply_one(self, mod: BridgeModule, ctx: ScanContext, baseline: Finding) -> Finding:
        if self._is_tripped(mod.bridge_id):
            return baseline
        timeout = max(0.05, float(getattr(mod, "timeout_s", 2.0)))
        try:
            enhanced = self._run_with_timeout(lambda: mod.enhance(ctx, baseline), timeout_s=timeout)
            validated = _validate_finding(baseline, enhanced)
        except Exception as exc:
            self._record_failure(mod.bridge_id, exc)
            return baseline
        self._record_success(mod.bridge_id)
        return validated

    @staticmethod
    def _run_with_timeout(fn: Callable[[], object], *, timeout_s: float) -> object:
        executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="tauhaulity-bridge")
        future = executor.submit(fn)
        try:
            return future.result(timeout=timeout_s)
        except FutureTimeoutError as exc:
            future.cancel()
            raise TimeoutError(f"bridge call exceeded {timeout_s:.2f}s") from exc
        finally:
            # Never block caller waiting on a stalled external I/O socket thread.
            executor.shutdown(wait=False, cancel_futures=True)


def _validate_finding(baseline: Finding, candidate: object) -> Finding:
    """Ensure candidate Finding matches pillar identity and never lowers severity."""
    if not isinstance(candidate, Finding):
        raise TypeError(f"bridge returned {type(candidate).__name__}, expected Finding")
    if candidate.pillar != baseline.pillar:
        raise ValueError(f"bridge mutated pillar {baseline.pillar} -> {candidate.pillar}")
    spec = next((s for s in SPEC_BY_KEY.values() if s.number == baseline.pillar), None)
    if spec is None:
        raise ValueError(f"unknown pillar {baseline.pillar}")
    if candidate.status not in spec.statuses:
        raise ValueError(f"illegal status {candidate.status!r} for pillar {baseline.pillar}")
    if not 0.0 <= float(candidate.risk) <= spec.risk_scale:
        raise ValueError(f"risk {candidate.risk} outside 0..{spec.risk_scale}")
    if status_severity(candidate.status) < status_severity(baseline.status):
        raise ValueError("bridge attempted to weaken baseline status severity")
    if candidate.risk < baseline.risk:
        raise ValueError("bridge attempted to lower baseline risk")
    return candidate


def merge_finding_evidence(
    baseline: Finding,
    *,
    status: str | None = None,
    risk: float | None = None,
    detail_suffix: str = "",
    slots: Mapping[str, str] | None = None,
    repro_hint: str | None = None,
) -> Finding:
    """Pure helper constructing an upgraded monotonic Finding from baseline."""
    next_status = baseline.status
    if status is not None and status_severity(status) > status_severity(baseline.status):
        next_status = status
    next_risk = max(baseline.risk, float(risk)) if risk is not None else baseline.risk
    merged_slots = dict(baseline.slots)
    if slots:
        for k, v in slots.items():
            merged_slots[str(k)] = str(v)
    next_detail = baseline.detail
    if detail_suffix:
        sep = "; " if baseline.detail else ""
        next_detail = f"{baseline.detail}{sep}{detail_suffix}"
    return Finding(
        pillar=baseline.pillar,
        status=next_status,
        detail=next_detail,
        risk=next_risk,
        slots=merged_slots,
        repro_hint=repro_hint or baseline.repro_hint,
    )
