"""Bridge e05: Sliding-window secret-access and outbound-egress correlation sentinel."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Final

from tauhaulity.bridge.contracts import BridgeHealth, BridgeStatus
from tauhaulity.bridge.e04_socket_egress import classify_outbound_process
from tauhaulity.bridge.router import merge_finding_evidence
from tauhaulity.core.contracts import Finding, ScanContext

_DEFAULT_WINDOW_S: Final[float] = 2.0


@dataclass(frozen=True, slots=True)
class ExfilCorrelationAlert:
    """Issued when one PID touches sensitive credential stores and emits outbound bytes."""

    pid: int
    secret_path: str
    remote_peer: str
    delta_ms: float
    process_name: str = ""
    reason: str = ""


class ExfilCorrelationWindow:
    """Thread-safe correlation window matching secret reads followed by egress events."""

    def __init__(self, *, window_s: float = _DEFAULT_WINDOW_S, capacity: int = 256) -> None:
        self._window_s = max(0.05, float(window_s))
        self._lock = threading.Lock()
        self._secret_reads: dict[int, deque[tuple[float, str]]] = {}
        self._alerts: deque[ExfilCorrelationAlert] = deque(maxlen=max(16, capacity))

    def record_secret_read(self, pid: int, path: str, *, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            q = self._secret_reads.setdefault(int(pid), deque(maxlen=32))
            q.append((ts, path))

    def record_egress(self, pid: int, remote_peer: str, *, now: float | None = None) -> ExfilCorrelationAlert | None:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            q = self._secret_reads.get(int(pid))
            if not q:
                return None
            while q and (ts - q[0][0]) > self._window_s:
                q.popleft()
            if not q:
                return None
            read_ts, secret_path = q[-1]
            alert = ExfilCorrelationAlert(
                pid=int(pid),
                secret_path=secret_path,
                remote_peer=remote_peer,
                delta_ms=round(max(0.0, (ts - read_ts) * 1000.0), 3),
            )
            self._alerts.append(alert)
            return alert

    def alerts(self) -> tuple[ExfilCorrelationAlert, ...]:
        with self._lock:
            return tuple(self._alerts)


def _extract_field(event: object, *names: str) -> object:
    """Read the first present field from a Mapping or attribute-bearing object."""
    if isinstance(event, Mapping):
        for name in names:
            if name in event and event[name] is not None:
                return event[name]
        return None
    for name in names:
        value = getattr(event, name, None)
        if value is not None:
            return value
    return None


def _extract_remote_host(remote_peer: str) -> str:
    """Extract bare IP or hostname from ``host:port`` or ``[ipv6]:port`` strings."""
    cleaned = remote_peer.strip()
    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket > 1:
            return cleaned[1:end_bracket]
    if cleaned.count(":") == 1:
        return cleaned.split(":", 1)[0]
    return cleaned


def correlate_socket_egress_with_reads(
    socket_events: Iterable[object],
    read_events: Iterable[object],
    *,
    window_seconds: float = 5.0,
) -> list[ExfilCorrelationAlert]:
    """Correlate process credential reads with subsequent socket egress within ``window_seconds``.

    Each item in ``read_events`` must expose ``pid``, ``path`` (or ``secret_path``),
    and ``timestamp`` (or ``ts``). Each item in ``socket_events`` must expose ``pid``,
    ``remote_peer`` (or ``remote_ip`` / ``endpoint``), ``timestamp`` (or ``ts``),
    and optional ``process_name``.
    """
    if (
        isinstance(window_seconds, bool)
        or not isinstance(window_seconds, (int, float))
        or not math.isfinite(float(window_seconds))
        or float(window_seconds) <= 0.0
    ):
        raise ValueError("window_seconds must be a positive finite number")

    timeline: list[tuple[float, int, int, str, str]] = []
    # Sort order key: (timestamp, kind_priority [0=read, 1=egress], pid, primary, extra)
    for event in read_events:
        raw_pid = _extract_field(event, "pid")
        raw_path = _extract_field(event, "path", "secret_path")
        raw_ts = _extract_field(event, "timestamp", "ts", "time")
        if raw_pid is None or raw_path is None or raw_ts is None:
            continue
        if isinstance(raw_pid, bool) or isinstance(raw_ts, bool):
            continue
        ts_val = float(raw_ts)
        if not math.isfinite(ts_val):
            continue
        timeline.append((ts_val, 0, int(raw_pid), str(raw_path), ""))

    for event in socket_events:
        raw_pid = _extract_field(event, "pid")
        raw_peer = _extract_field(event, "remote_peer", "remote_ip", "endpoint", "remote")
        raw_ts = _extract_field(event, "timestamp", "ts", "time")
        raw_proc = _extract_field(event, "process_name", "process", "comm")
        if raw_pid is None or raw_peer is None or raw_ts is None:
            continue
        if isinstance(raw_pid, bool) or isinstance(raw_ts, bool):
            continue
        ts_val = float(raw_ts)
        if not math.isfinite(ts_val):
            continue
        proc_name = str(raw_proc) if raw_proc is not None else ""
        timeline.append((ts_val, 1, int(raw_pid), str(raw_peer), proc_name))

    timeline.sort(key=lambda item: (item[0], item[1]))

    window = ExfilCorrelationWindow(window_s=float(window_seconds))
    results: list[ExfilCorrelationAlert] = []
    for ts_val, kind_prio, pid, primary, proc_name in timeline:
        if kind_prio == 0:
            window.record_secret_read(pid, primary, now=ts_val)
            continue
        hit = window.record_egress(pid, primary, now=ts_val)
        if hit is None:
            continue
        remote_host = _extract_remote_host(primary)
        egress_reason = classify_outbound_process(proc_name or "process", remote_host) or ""
        if not egress_reason:
            proc_tag = f" ({proc_name})" if proc_name else ""
            egress_reason = (
                f"pid {pid}{proc_tag} read {hit.secret_path} and connected to {primary} "
                f"within {hit.delta_ms:.1f}ms"
            )
        results.append(
            ExfilCorrelationAlert(
                pid=hit.pid,
                secret_path=hit.secret_path,
                remote_peer=hit.remote_peer,
                delta_ms=hit.delta_ms,
                process_name=proc_name,
                reason=egress_reason,
            )
        )
    return results


class TokenExfilBridge:
    """Experimental sentinel checking active audit alerts for secret+egress pairs."""

    bridge_id = "e05_token_exfil"
    target_pillar = 8
    target_module = "tauhaulity.pillars.p08_ransom"
    timeout_s = 1.0

    def heartbeat(self) -> BridgeHealth:
        started = time.monotonic()
        win = ExfilCorrelationWindow(window_s=1.0)
        win.record_secret_read(42, ".env", now=10.0)
        hit = win.record_egress(42, "198.51.100.10:443", now=10.05)
        elapsed = (time.monotonic() - started) * 1000.0
        return BridgeHealth(
            bridge_id=self.bridge_id,
            target_pillar=self.target_pillar,
            target_module=self.target_module,
            status=BridgeStatus.HEALTHY if hit is not None else BridgeStatus.DEGRADED,
            latency_ms=round(elapsed, 3),
            detail="secret-read + egress correlation sentinel ready",
        )

    def enhance(self, ctx: ScanContext, baseline: Finding) -> Finding:
        try:
            from tauhaulity.runtime import audit_hook

            denials = audit_hook.denials(32)
            egress_hits = [d for d in denials if d.get("kind") == "secret_egress"]
        except Exception:
            egress_hits = []
        if not egress_hits:
            return merge_finding_evidence(
                baseline,
                slots={"e05_token_exfil": "0 secret_egress alerts in current process"},
            )
        return merge_finding_evidence(
            baseline,
            status="WARNING",
            risk=max(baseline.risk, 8.0),
            detail_suffix=f"bridge e05 recorded {len(egress_hits)} secret_egress alert(s)",
            slots={"e05_token_exfil": f"{len(egress_hits)} alerts"},
        )
