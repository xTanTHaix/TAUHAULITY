"""Regression tests for the real-time hardening work landing in `v0.7.0`.

Three defects and two new primitives are covered here:

* the 24/7 watch loop kept `dedupe` and `seen_entropy` as unbounded containers,
  so RSS grew with the number of distinct paths the tree had ever produced
  (`tauhaulity/daemon/watch.py`),
* `deploy_canary_farm` could not plant a decoy in a directory that held no
  regular file of its own, which made a dedicated trap root permanently empty
  (`tauhaulity/daemon/canary.py`),
* the runtime guard offered no push interface, forcing consumers to poll a
  256 entry ring (`tauhaulity/runtime/audit_hook.py`).

The new primitives are the single pass native triage call and the tier selecting
entropy helper. Both are tested for parity against the pure Python reference,
because a divergence there would let one backend call a payload benign while the
other calls it suspicious.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

import pytest

from tauhaulity.core.entropy import block_entropies, fast_shannon_entropy, shannon_entropy
from tauhaulity.daemon.canary import deploy_canary_farm
from tauhaulity.daemon.watch import TtlKeyCache
from tauhaulity.runtime.audit_hook import AuditGuard, MAX_SUBSCRIBERS as GUARD_MAX_SUBSCRIBERS


# ---------------------------------------------------------------------------
# Bounded cache (watch.py memory leak)
# ---------------------------------------------------------------------------


def test_ttl_cache_reports_a_live_key_once_and_expires_it() -> None:
    cache = TtlKeyCache(ttl_s=10.0, max_entries=64)
    assert cache.seen(("a", "b"), 0.0) is False
    cache.remember(("a", "b"), 0.0)
    assert cache.seen(("a", "b"), 1.0) is True
    # The TTL is measured from the last touch, so a continuous stream on one path
    # never expires mid-burst.
    assert cache.seen(("a", "b"), 9.0) is True
    # 9.0 refreshed the stamp, so expiry lands at 19.0 rather than 10.0.
    assert cache.seen(("a", "b"), 19.5) is False
    assert len(cache) == 0
    assert cache.expired_count >= 1


def test_ttl_cache_re_detects_a_repeat_after_the_rearm_window() -> None:
    """A second encryption pass on the same path must be visible again."""

    cache = TtlKeyCache(ttl_s=300.0, max_entries=4096)
    key = ("victim.txt", "7.99")
    assert cache.seen(key, 0.0) is False
    cache.remember(key, 0.0)
    assert cache.seen(key, 100.0) is True
    # Past the re-arm window the same path and entropy are a new event.
    assert cache.seen(key, 500.0) is False


def test_ttl_cache_stays_capped_under_one_hundred_thousand_paths() -> None:
    """The 24/7 regression: memory must not scale with the number of paths seen."""

    cache = TtlKeyCache(ttl_s=300.0, max_entries=4096)
    for index in range(100_000):
        cache.remember((f"path-{index}.txt", "7.50"), float(index) * 0.001)
        assert len(cache) <= cache.max_entries
    assert len(cache) == 4096
    assert cache.evicted_count > 0


def test_ttl_cache_rejects_invalid_construction() -> None:
    with pytest.raises(ValueError):
        TtlKeyCache(ttl_s=0.0, max_entries=10)
    with pytest.raises(ValueError):
        TtlKeyCache(ttl_s=1.0, max_entries=0)
    with pytest.raises(ValueError):
        TtlKeyCache(ttl_s=True, max_entries=10)  # type: ignore[arg-type]


def test_ttl_cache_evicts_the_oldest_insertion_first() -> None:
    cache = TtlKeyCache(ttl_s=1000.0, max_entries=3)
    cache.remember("first", 0.0)
    cache.remember("second", 0.1)
    cache.remember("third", 0.2)
    cache.remember("fourth", 0.3)
    assert len(cache) == 3
    assert cache.seen("first", 0.4) is False
    assert cache.seen("fourth", 0.4) is True


# ---------------------------------------------------------------------------
# Empty trap roots (canary.py)
# ---------------------------------------------------------------------------


def test_canary_farm_skips_empty_roots_by_default() -> None:
    with tempfile.TemporaryDirectory() as handle:
        root = Path(handle)
        (root / "trap").mkdir()
        report = deploy_canary_farm(root)
        assert len(report.deployed) == 0


def test_canary_farm_plants_into_an_empty_trap_root_when_opted_in() -> None:
    with tempfile.TemporaryDirectory() as handle:
        root = Path(handle)
        (root / "trap").mkdir()
        report = deploy_canary_farm(root, allow_empty_roots=True)
        assert report.deployed
        assert any(record.rel_path.startswith("trap/") for record in report.deployed)
        for record in report.deployed:
            assert (root / record.rel_path).is_file()


def test_canary_farm_opt_in_stays_idempotent() -> None:
    with tempfile.TemporaryDirectory() as handle:
        root = Path(handle)
        (root / "trap").mkdir()
        first = deploy_canary_farm(root, allow_empty_roots=True)
        second = deploy_canary_farm(root, allow_empty_roots=True)
        assert {r.rel_path for r in first.deployed} == {r.rel_path for r in second.deployed}


# ---------------------------------------------------------------------------
# Push subscribers (audit_hook.py)
# ---------------------------------------------------------------------------


def test_guard_publishes_recorded_events_to_a_subscriber(tmp_path: Path) -> None:
    guard = AuditGuard()
    seen: list[str] = []
    probe = str(tmp_path / "probe")
    token = guard.subscribe(lambda entry: seen.append(entry["event"]))
    try:
        guard.active = True
        guard._record("open", (probe, "r"))
        assert seen == ["open"]
    finally:
        guard.unsubscribe(token)


def test_guard_subscriber_kind_filter_is_honoured(tmp_path: Path) -> None:
    guard = AuditGuard()
    seen: list[str] = []
    probe = str(tmp_path / "probe")
    token = guard.subscribe(
        lambda entry: seen.append(entry["event"]), kinds=frozenset({"socket.connect"})
    )
    try:
        guard.active = True
        guard._record("open", (probe, "r"))
        guard._record("socket.connect", (None, ("127.0.0.1", 80)))
        assert seen == ["socket.connect"]
    finally:
        guard.unsubscribe(token)


def test_guard_unsubscribe_stops_delivery(tmp_path: Path) -> None:
    guard = AuditGuard()
    seen: list[str] = []
    token = guard.subscribe(lambda entry: seen.append(entry["event"]))
    guard.active = True
    guard._record("open", (str(tmp_path / "first"), "r"))
    assert guard.unsubscribe(token) is True
    guard._record("open", (str(tmp_path / "second"), "r"))
    assert seen == ["open"]
    assert guard.unsubscribe(token) is False


def test_guard_contains_a_failing_subscriber(tmp_path: Path) -> None:
    """A broken host callback must never break audited Python execution."""

    guard = AuditGuard()

    def explode(_entry: dict[str, object]) -> None:
        raise RuntimeError("host integration bug")

    token = guard.subscribe(explode)
    try:
        guard.active = True
        guard._record("open", (str(tmp_path / "probe"), "r"))
        assert guard.subscriber_dropped >= 1
    finally:
        guard.unsubscribe(token)


def test_guard_rejects_a_non_callable_subscriber() -> None:
    guard = AuditGuard()
    with pytest.raises(TypeError):
        guard.subscribe(42)  # type: ignore[arg-type]


def test_guard_enforces_the_subscriber_cap() -> None:
    guard = AuditGuard()
    tokens = [guard.subscribe(lambda entry: None) for _ in range(GUARD_MAX_SUBSCRIBERS)]
    try:
        with pytest.raises(RuntimeError):
            guard.subscribe(lambda entry: None)
    finally:
        for token in tokens:
            guard.unsubscribe(token)


def test_guard_dormant_path_records_nothing_while_inactive(tmp_path: Path) -> None:
    """The dormant fast path returns before recording, so no event is published."""

    guard = AuditGuard()
    seen: list[str] = []
    token = guard.subscribe(lambda entry: seen.append(entry["event"]))
    try:
        guard.active = False
        # `_on_audit` is the real entry point; `_record` is only reachable from it.
        guard._on_audit("open", (str(tmp_path / "probe"), "r"))
        assert seen == []
        assert guard.stats()["recorded"] == 0
    finally:
        guard.unsubscribe(token)


# ---------------------------------------------------------------------------
# Native triage (triage.rs)
# ---------------------------------------------------------------------------


def _engine():
    from tauhaulity.primitives.loader import get_engine

    return get_engine()


def test_triage_requires_a_native_tier() -> None:
    engine = _engine()
    if engine.backend != "rust":
        pytest.skip("native tier unavailable on this host")


def test_triage_digest_and_checksum_match_the_stdlib() -> None:
    engine = _engine()
    summary = engine.triage_buffer(b"tauhaulity triage parity" * 64)
    if summary is None:
        pytest.skip("native tier unavailable on this host")
    payload = b"tauhaulity triage parity" * 64
    assert summary.digest_bytes == hashlib.sha256(payload).digest()
    assert summary.length == len(payload)


def test_triage_entropy_matches_the_reference() -> None:
    engine = _engine()
    payload = os.urandom(32 * 1024)
    summary = engine.triage_buffer(payload)
    if summary is None:
        pytest.skip("native tier unavailable on this host")
    assert abs(summary.entropy - shannon_entropy(payload)) <= 1e-9
    assert abs(summary.max_window_entropy - max(block_entropies(payload, 4096))) <= 1e-9


def test_triage_flags_an_executable_pickle() -> None:
    engine = _engine()
    payload = b"\x80\x04\x8c\x08builtins\x8c\x04eval\x93\x8c\x051+1+1\x85R."
    summary = engine.triage_buffer(payload)
    if summary is None:
        pytest.skip("native tier unavailable on this host")
    assert summary.flags & 0x20  # FLAG_PICKLE
    assert summary.flags & 0x40  # FLAG_PICKLE_EXEC


def test_triage_does_not_flag_plain_prose_as_a_pickle() -> None:
    engine = _engine()
    summary = engine.triage_buffer(b"ordinary documentation text, nothing binary here")
    if summary is None:
        pytest.skip("native tier unavailable on this host")
    assert not summary.flags & 0x20
    assert not summary.flags & 0x40


def test_triage_empty_buffer_is_a_real_measurement() -> None:
    engine = _engine()
    summary = engine.triage_buffer(b"")
    if summary is None:
        pytest.skip("native tier unavailable on this host")
    assert summary.length == 0
    assert summary.entropy == 0.0
    assert summary.digest_bytes == hashlib.sha256(b"").digest()


def test_triage_rejects_a_negative_window() -> None:
    engine = _engine()
    if engine.backend != "rust":
        pytest.skip("native tier unavailable on this host")
    with pytest.raises(ValueError):
        engine.triage_buffer(b"payload", block_size=-1)


# ---------------------------------------------------------------------------
# Tier selecting entropy helper (entropy.py)
# ---------------------------------------------------------------------------


def test_fast_entropy_matches_the_reference() -> None:
    for payload in (b"", b"abc", bytes(range(256)), bytes(range(256)) * 8, os.urandom(4096)):
        assert abs(fast_shannon_entropy(payload) - shannon_entropy(payload)) <= 1e-9


def test_block_entropies_still_returns_every_block() -> None:
    payload = os.urandom(16 * 1024)
    blocks = block_entropies(payload, 4096)
    assert len(blocks) == 4
    assert all(0.0 <= value <= 8.0 for value in blocks)
