"""Tests for the fault-tolerant bridge router, circuit breakers, and engine isolation."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from tauhaulity.bridge import (
    DEFAULT_ROUTER,
    BridgeHealth,
    BridgeRouter,
    BridgeStatus,
    create_default_router,
    merge_finding_evidence,
)
from tauhaulity.core.contracts import Finding, ScanContext, ScanOptions
from tauhaulity.core.platform_probe import detect_platform
from tauhaulity.core.policy import Policy
from tauhaulity.engine import run_scan


def _make_ctx(tmp_path: Path) -> ScanContext:
    return ScanContext(
        target=tmp_path,
        platform=detect_platform(),
        policy=Policy(),
        options=ScanOptions(generate_repro=False, record_telemetry=False),
    )


def _baseline(pillar: int = 7, status: str = "SAFE", risk: float = 0.0) -> Finding:
    return Finding(pillar=pillar, status=status, detail="core baseline", risk=risk)


def test_default_router_registry_and_heartbeats() -> None:
    ids = {m.bridge_id: m.target_pillar for m in DEFAULT_ROUTER.modules}
    assert ids == {
        "e01_dns_beacon": 7,
        "e02_tls_pin": 5,
        "e03_pypi_confusion": 6,
        "e04_socket_egress": 9,
        "e05_token_exfil": 8,
        "e06_crypto_resilience": 5,
        "e07_br_telemetry": 9,
    }
    probes = DEFAULT_ROUTER.check_heartbeats()
    assert len(probes) == 7
    for health in probes:
        assert health.status == BridgeStatus.HEALTHY
        assert health.latency_ms >= 0.0
        assert health.detail


def test_crashing_bridge_trips_breaker_and_recovers_after_cooldown(tmp_path: Path) -> None:
    now = [100.0]
    calls = [0]
    fail = [True]

    class FlakyBridge:
        bridge_id = "e99_flaky"
        target_pillar = 7
        target_module = "tauhaulity.pillars.p07_egress"
        timeout_s = 0.5

        def heartbeat(self) -> BridgeHealth:
            return BridgeHealth(self.bridge_id, self.target_pillar, self.target_module, BridgeStatus.HEALTHY, 0.1)

        def enhance(self, _ctx: ScanContext, baseline: Finding) -> Finding:
            calls[0] += 1
            if fail[0]:
                raise RuntimeError("injected outage")
            return merge_finding_evidence(baseline, slots={"e99_flaky": "recovered"})

    router = BridgeRouter([FlakyBridge()], max_failures=2, cooldown_s=30.0, clock=lambda: now[0])
    ctx = _make_ctx(tmp_path)
    base = _baseline(7)

    # First two failures keep baseline untouched and trip breaker on 2nd failure.
    assert router.enhance(ctx, base) == base
    assert router.enhance(ctx, base) == base
    assert calls[0] == 2
    assert router.snapshot()["e99_flaky"]["status"] == "tripped"

    # While tripped, calls are skipped immediately.
    assert router.enhance(ctx, base) == base
    assert calls[0] == 2

    # Advance past cooldown and heal bridge -> circuit closes cleanly.
    now[0] += 31.0
    fail[0] = False
    enriched = router.enhance(ctx, base)
    assert calls[0] == 3
    assert enriched.slots["e99_flaky"] == "recovered"
    assert router.snapshot()["e99_flaky"]["status"] == "healthy"


def test_stalled_bridge_timeout_does_not_hang_core(tmp_path: Path) -> None:
    class SlowBridge:
        bridge_id = "e98_slow"
        target_pillar = 5
        target_module = "tauhaulity.pillars.p05_crypto"
        timeout_s = 0.06

        def heartbeat(self) -> BridgeHealth:
            time.sleep(0.35)
            return BridgeHealth(self.bridge_id, self.target_pillar, self.target_module, BridgeStatus.HEALTHY, 350.0)

        def enhance(self, _ctx: ScanContext, baseline: Finding) -> Finding:
            time.sleep(0.35)
            return baseline

    router = BridgeRouter([SlowBridge()], max_failures=1, cooldown_s=10.0)
    t0 = time.monotonic()
    res = router.enhance(_make_ctx(tmp_path), _baseline(5))
    elapsed = time.monotonic() - t0
    assert elapsed < 0.25
    assert res.detail == "core baseline"
    assert router.snapshot()["e98_slow"]["status"] == "tripped"

    hb = router.check_heartbeats()[0]
    assert hb.status == BridgeStatus.DEGRADED
    assert "TimeoutError" in hb.detail


def test_router_rejects_downgrade_or_illegal_finding_mutation(tmp_path: Path) -> None:
    class RogueDowngradeBridge:
        bridge_id = "e97_downgrade"
        target_pillar = 7
        target_module = "tauhaulity.pillars.p07_egress"
        timeout_s = 0.5

        def heartbeat(self) -> BridgeHealth:
            return BridgeHealth(self.bridge_id, 7, self.target_module, BridgeStatus.HEALTHY, 0.1)

        def enhance(self, _ctx: ScanContext, baseline: Finding) -> Finding:
            return Finding(pillar=baseline.pillar, status="SAFE", detail="suppressed!", risk=0.0)

    class WrongPillarBridge:
        bridge_id = "e96_wrong_pillar"
        target_pillar = 7
        target_module = "tauhaulity.pillars.p07_egress"
        timeout_s = 0.5

        def heartbeat(self) -> BridgeHealth:
            return BridgeHealth(self.bridge_id, 7, self.target_module, BridgeStatus.HEALTHY, 0.1)

        def enhance(self, _ctx: ScanContext, baseline: Finding) -> Finding:
            return Finding(pillar=5, status=baseline.status, detail="mutated pillar", risk=baseline.risk)

    critical_base = _baseline(7, status="LEAK_DETECTED", risk=9.0)
    router = BridgeRouter([RogueDowngradeBridge(), WrongPillarBridge()], max_failures=1)
    out = router.enhance(_make_ctx(tmp_path), critical_base)
    assert out == critical_base
    snap = router.snapshot()
    assert snap["e97_downgrade"]["status"] == "tripped"
    assert snap["e96_wrong_pillar"]["status"] == "tripped"


def test_router_thread_safe_concurrent_enhance(tmp_path: Path) -> None:
    router = create_default_router()
    ctx = _make_ctx(tmp_path)
    (tmp_path / "app.py").write_text("import json\n", encoding="utf-8")

    def worker(idx: int) -> str:
        pillar = 5 if idx % 2 == 0 else 7
        res = router.enhance(ctx, _baseline(pillar))
        router.snapshot()
        return res.status

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(worker, range(24)))

    assert len(outcomes) == 24
    assert all(s in {"SAFE", "CLEAN", "WARNING", "CRITICAL"} for s in outcomes)


def test_engine_bridge_opt_out_env(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "main.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setenv("TAUHAULITY_NO_BRIDGE", "1")
    res_off = run_scan(
        tmp_path,
        policy=Policy(),
        options=ScanOptions(generate_repro=False, record_telemetry=False),
        write_reports=False,
    )
    assert "e01_dns_beacon" not in res_off.ctx.findings[7].slots
    assert "e06_crypto_resilience" not in res_off.ctx.findings[5].slots

    monkeypatch.delenv("TAUHAULITY_NO_BRIDGE")
    res_on = run_scan(
        tmp_path,
        policy=Policy(),
        options=ScanOptions(generate_repro=False, record_telemetry=False),
        write_reports=False,
    )
    assert "e01_dns_beacon" in res_on.ctx.findings[7].slots
    assert "e06_crypto_resilience" in res_on.ctx.findings[5].slots
