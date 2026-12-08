"""Bridge e05: Sliding-window secret-access and outbound-egress correlation sentinel."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Final

from tauhaulity.bridge.contracts import BridgeHealth, BridgeStatus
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
