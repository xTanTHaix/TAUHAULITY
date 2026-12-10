"""Tests for the remediated ``tauhaulity.br`` cyber defense bridge subsystem."""

from __future__ import annotations

import json
import logging
import math
import secrets
import threading
import time

import pytest

from tauhaulity import br
from tauhaulity.br import (
    SYSTEM_NAME,
    VERSION,
    BridgeInterface,
    CryptoUtils,
    CyberDefenseBridge,
    KeyManager,
    PatternRecognizer,
    RandomUtils,
    TrafficAnalyzer,
    UncertaintyMonitor,
    create_bridge,
)
from tauhaulity.defense.certificate import GapLadder
from tauhaulity.defense.it_mac import (
    KeyReuseError,
    OneTimeKeyLedger,
    OneTimeKeyMaterial,
)


def _require(condition: bool, message: str = "assertion failed") -> None:
    if not condition:
        raise AssertionError(message)


def test_public_api_exports() -> None:
    expected = {
        "BridgeInterface",
        "CryptoUtils",
        "CyberDefenseBridge",
        "KeyManager",
        "PatternRecognizer",
        "RandomUtils",
        "SYSTEM_NAME",
        "TrafficAnalyzer",
        "UncertaintyMonitor",
        "VERSION",
        "create_bridge",
    }
    _require(expected.issubset(set(br.__all__)), "missing expected public exports")
    _require(VERSION == "1.0.0", "unexpected VERSION")
    _require(SYSTEM_NAME == "PurePython-CyberDefense-Bridge", "unexpected SYSTEM_NAME")


def test_crypto_utils_hashing_compare_and_random_bytes() -> None:
    data = b"tauhaulity-bridge-payload"
    h256 = CryptoUtils.secure_hash(data, "sha256")
    h384 = CryptoUtils.secure_hash(data, "sha384")
    h512 = CryptoUtils.secure_hash(data, "sha512")
    hb2 = CryptoUtils.secure_hash(data, "blake2b")

    _require(len(h256) == 64, "sha256 digest length mismatch")
    _require(len(h384) == 96, "sha384 digest length mismatch")
    _require(len(h512) == 128, "sha512 digest length mismatch")
    _require(len(hb2) == 128, "blake2b digest length mismatch")
    _require(h256 == CryptoUtils.secure_hash(data), "default hash should be deterministic sha256")
    _require(len(CryptoUtils.secure_hash(b"")) == 64, "empty input hash failed")

    # Unicode payloads encoded as UTF-8 (escaped to keep source pure ASCII).
    unicode_samples = [
        "\u65e5\u672c\u8a9e",
        "\u03b5\u03bb\u03bb\u03b7\u03bd\u03b9\u03ba\u03ac",
        "\u0627\u0644\u0639\u0631\u0628\u064a\u0629",
        "\u4e2d\u6587",
        "\ud55c\uad6d\uc5b4",
        "\u0e44\u0e17\u0e22",
    ]
    for sample in unicode_samples:
        digest = CryptoUtils.secure_hash(sample.encode("utf-8"), "sha256")
        _require(len(digest) == 64, "unicode payload hash length mismatch")

    _require(CryptoUtils.secure_compare(b"alpha-key", b"alpha-key"), "identical bytes must match")
    _require(not CryptoUtils.secure_compare(b"alpha-key", b"alpha-kez"), "mismatched bytes must fail")
    _require(not CryptoUtils.secure_compare(b"short", b"longer"), "mismatched length must fail")

    rnd = CryptoUtils.generate_random_bytes(32)
    _require(isinstance(rnd, bytes) and len(rnd) == 32, "random bytes length mismatch")
    _require(CryptoUtils.generate_random_bytes(0) == b"", "zero-length random bytes failed")

    with pytest.raises(ValueError):
        CryptoUtils.secure_hash(data, "md5")
    with pytest.raises(TypeError):
        CryptoUtils.secure_hash("not-bytes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        CryptoUtils.generate_random_bytes(-1)
    with pytest.raises(TypeError):
        CryptoUtils.generate_random_bytes(True)  # type: ignore[arg-type]


def test_crypto_utils_derive_key_and_it_mac() -> None:
    salt = b"fixed-salt-16byt"
    k1 = CryptoUtils.derive_key("correct horse battery staple", salt=salt, iterations=120_000, dklen=32)
    k2 = CryptoUtils.derive_key("correct horse battery staple", salt=salt, iterations=120_000, dklen=32)
    k3 = CryptoUtils.derive_key("correct horse battery staple", salt=b"other-salt-16byt", iterations=120_000, dklen=32)
    _require(isinstance(k1, bytes) and len(k1) == 32, "derived key length mismatch")
    _require(k1 == k2, "PBKDF2 with identical parameters must be deterministic")
    _require(k1 != k3, "different salts must produce different keys")

    default_salt_k1 = CryptoUtils.derive_key("master-secret")
    default_salt_k2 = CryptoUtils.derive_key("master-secret")
    _require(len(default_salt_k1) == 32 and default_salt_k1 != default_salt_k2, "default random salt failed")

    for bad_secret in ("", None, 123):
        with pytest.raises((ValueError, TypeError)):
            CryptoUtils.derive_key(bad_secret)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        CryptoUtils.derive_key("secret", salt=b"")
    with pytest.raises(TypeError):
        CryptoUtils.derive_key("secret", salt="string-salt")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        CryptoUtils.derive_key("secret", iterations=99_999)
    with pytest.raises(ValueError):
        CryptoUtils.derive_key("secret", dklen=0)

    ledger = OneTimeKeyLedger()
    key = OneTimeKeyMaterial.generate()
    payload = b"authenticated-command-frame"
    aad = b"channel-01"
    tag = CryptoUtils.authenticate_payload(key, payload, aad=aad, ledger=ledger)
    _require(len(tag) == 16, "Wegman-Carter tag must be 16 bytes")
    _require(CryptoUtils.verify_payload(key, payload, tag, aad=aad), "valid IT-MAC tag rejected")
    _require(not CryptoUtils.verify_payload(key, b"tampered", tag, aad=aad), "tampered payload accepted")
    _require(not CryptoUtils.verify_payload(key, payload, tag, aad=b"wrong-aad"), "wrong aad accepted")
    _require(not CryptoUtils.verify_payload(key, payload, b"\x00" * 16, aad=aad), "forged tag accepted")

    with pytest.raises(KeyReuseError):
        CryptoUtils.authenticate_payload(key, b"second-message", aad=aad, ledger=ledger)

    hmac_key = CryptoUtils.generate_random_bytes(32)
    seal_key = OneTimeKeyMaterial.generate()
    seal = CryptoUtils.seal_payload(payload, hmac_key, it_key=seal_key, ledger=ledger)
    _require(CryptoUtils.verify_seal(seal, payload, hmac_key, it_key=seal_key), "seal verification failed")
    _require(not CryptoUtils.verify_seal(seal, b"mutated", hmac_key, it_key=seal_key), "tampered seal accepted")


def test_random_utils_entropy_and_quality() -> None:
    _require(RandomUtils.shannon_entropy(b"") == 0.0, "empty entropy should be 0.0")
    _require(RandomUtils.shannon_entropy(b"\xaa" * 512) == 0.0, "constant entropy should be 0.0")
    _require(
        math.isclose(RandomUtils.shannon_entropy(bytes(range(256))), 8.0, rel_tol=1e-9),
        "uniform 256-byte cycle should have 8.0 bits/byte entropy",
    )

    _require(RandomUtils.test_random_quality(secrets.token_bytes(1024)), "CSPRNG sample should pass")
    _require(RandomUtils.test_random_quality(rng=secrets.SystemRandom(), sample_size=1024), "SystemRandom should pass")
    _require(not RandomUtils.test_random_quality(b"\x00" * 1024), "constant zeros must fail")
    _require(not RandomUtils.test_random_quality(b"\x00\x01" * 512), "low-entropy pattern must fail")
    _require(not RandomUtils.test_random_quality(secrets.token_bytes(32)), "short buffer must fail")

    with pytest.raises(ValueError):
        RandomUtils.test_random_quality(sample_size=32)
    with pytest.raises(TypeError):
        RandomUtils.test_random_quality(rng=object())  # type: ignore[arg-type]


def test_uncertainty_monitor_deterministic_and_gap_ladder() -> None:
    monitor = UncertaintyMonitor()

    m1 = monitor.measure_hardness("factoring")
    m2 = monitor.measure_hardness("factoring")
    _require(m1 == m2, "measure_hardness must be strictly deterministic")
    _require(0.0 <= m1["lower_bound"] <= m1["hardness"] <= m1["upper_bound"] <= 1.0, "invalid bound ordering")
    _require(m1["assumption_tier"] == "bqp_exposed", "factoring should be tagged bqp_exposed")

    dl = monitor.get_uncertainty_bounds("discrete_log")
    _require(dl["is_critical"] is True, "discrete_log baseline (0.92) should be critical (< 0.95)")

    lwe = monitor.get_uncertainty_bounds("lwe")
    _require(lwe["is_critical"] is False and lwe["assumption_tier"] == "post_bqp_hardness", "unexpected lwe bounds")

    unknown = monitor.get_uncertainty_bounds("custom_problem")
    _require(unknown["hardness"] == 0.85 and unknown["is_critical"] is True, "unknown prior mismatch")

    # Repeated consistent measurements shrink deterministic uncertainty and lift confidence.
    for _ in range(5):
        updated = monitor.update_measurement("lwe", 0.98)
    _require(updated["sample_count"] == 5, "sample count mismatch")
    _require(updated["confidence"] > m1["confidence"], "consistent samples should raise confidence")

    ladder = monitor.get_gap_ladder()
    _require(isinstance(ladder, GapLadder), "expected GapLadder instance")
    _require(len(ladder.claims) >= 4, "GapLadder should contain tracked claims")

    with pytest.raises(ValueError):
        monitor.measure_hardness("")
    with pytest.raises(ValueError):
        monitor.update_measurement("lwe", 1.2)
    with pytest.raises(ValueError):
        monitor.update_measurement("lwe", float("nan"))
    with pytest.raises(TypeError):
        monitor.update_measurement("lwe", True)  # type: ignore[arg-type]


def test_key_manager_lifecycle_rotation_and_no_secret_leakage() -> None:
    km = KeyManager(key_refresh_interval=0.05)

    for ktype in ("hybrid", "it_mac", "classical"):
        meta = km.generate_key(ktype)
        _require(meta["type"] == ktype, "key_type mismatch")
        _require("expires" in meta and meta["expires"] is not None, "expires must be populated")
        _require("secret" not in meta, "secret must not appear in returned metadata")
        parsed_pub = json.loads(meta["public"])
        _require("secret" not in parsed_pub and "h_key" not in parsed_pub and "pad" not in parsed_pub, "raw secret leaked in public field")

    current = km.get_current_key()
    first_id = current["key_id"]
    _require(km.get_hmac_key(first_id) is not None, "hybrid key should retain internal HMAC secret")
    _require(km.get_it_key(first_id) is not None, "hybrid key should retain internal IT-MAC key")

    # Wait past expiry to verify automatic rotation.
    time.sleep(0.07)
    rotated = km.get_current_key()
    _require(rotated["key_id"] != first_id, "expired key must rotate automatically")
    _require(len(km.fallback_keys) == 1, "expired key metadata should be archived in fallback_keys")
    _require(isinstance(km.fallback_keys[0], dict) and km.fallback_keys[0]["key_id"] == first_id, "fallback entry mismatch")

    extra = km.generate_key("classical")
    km.add_fallback(extra)
    _require(len(km.fallback_keys) == 2, "add_fallback failed")

    with pytest.raises(ValueError):
        km.generate_key("pqc")
    with pytest.raises(ValueError):
        km.generate_key("hybrid", key_id="   ")
    with pytest.raises(ValueError):
        km.add_fallback({"key_id": "k1", "type": "classical", "secret": "raw"})
    with pytest.raises(ValueError):
        KeyManager(key_refresh_interval=0.0)


def test_traffic_analyzer_bounds_flows_and_anomalies() -> None:
    analyzer = TrafficAnalyzer(window_size=50, threshold=3.0, max_flows=3)
    _require(analyzer.get_statistics()["status"] == "no_data", "empty analyzer status mismatch")

    # Constant sizes should report std_dev == 0.0 and no anomalies.
    for idx in range(10):
        analyzer.record_packet(100.0 + idx, 512, "alpha:443")
    const_stats = analyzer.get_statistics()
    _require(const_stats["std_dev"] == 0.0, "constant packet stream should have zero std_dev")
    _require(const_stats["is_anomalous"] is False, "constant packet stream should not be anomalous")

    flows = analyzer.get_flow_snapshot()
    _require(flows["alpha:443"]["first_seen"] == 100.0, "first_seen should be initialized on first packet")
    _require(flows["alpha:443"]["last_seen"] == 109.0, "last_seen mismatch")
    _require(flows["alpha:443"]["count"] == 10, "flow packet count mismatch")

    # Test max_flows LRU bound.
    analyzer.record_packet(200.0, 512, "beta:443")
    analyzer.record_packet(201.0, 512, "gamma:443")
    analyzer.record_packet(202.0, 512, "delta:443")
    snap = analyzer.get_flow_snapshot()
    _require(len(snap) == 3 and "alpha:443" not in snap, "max_flows eviction failed")

    # Inject tight baseline + extreme outlier to trigger 3-sigma anomaly.
    burst_analyzer = TrafficAnalyzer(window_size=60, threshold=3.0)
    for idx in range(40):
        burst_analyzer.record_packet(float(idx), 100 + (idx % 3), "steady:80")
    burst_analyzer.record_packet(41.0, 10_000, "outlier:80")
    burst_stats = burst_analyzer.get_statistics()
    _require(burst_stats["is_anomalous"] is True and burst_stats["anomaly_count"] == 1, "outlier must trigger 3-sigma anomaly")

    with pytest.raises(ValueError):
        analyzer.record_packet(1.0, -5, "bad:80")
    with pytest.raises(ValueError):
        analyzer.record_packet(float("nan"), 100, "bad:80")
    with pytest.raises(TypeError):
        analyzer.record_packet(1.0, True, "bad:80")  # type: ignore[arg-type]


def test_pattern_recognizer_deterministic_text_and_numeric() -> None:
    recognizer = PatternRecognizer()
    _require(recognizer.classify("anything")["prediction"] == "unknown", "untrained recognizer should return unknown")

    recognizer.train(
        ["normal health check ok", "routine status heartbeat ok", "regular benign log entry"],
        "benign",
    )
    recognizer.train(
        ["critical intrusion alert shellcode", "alert unauthorized root shell", "critical exploit payload detected"],
        "threat",
    )

    benign_res = recognizer.classify("routine status heartbeat ok", threshold=0.5)
    threat_res = recognizer.classify("critical intrusion alert shellcode", threshold=0.5)
    _require(benign_res["prediction"] == "benign", f"expected benign, got {benign_res}")
    _require(threat_res["prediction"] == "threat", f"expected threat, got {threat_res}")
    _require(benign_res["confidence"] >= 0.99, "exact trained sample should score near 1.0")
    _require(
        recognizer.classify("critical intrusion alert shellcode", threshold=0.5) == threat_res,
        "text classification must be strictly deterministic",
    )
    _require(recognizer.classify("completely unrelated words xyzzy", threshold=0.5)["prediction"] == "unknown", "unrelated text must be unknown")
    _require(recognizer.classify("   ")["prediction"] == "unknown", "blank text must classify as unknown")

    recognizer.train([100.0, 102.0, 98.0, 101.0, 99.0], "baseline_latency")
    num_hit = recognizer.classify(100.5, threshold=0.5)
    num_miss = recognizer.classify(500.0, threshold=0.5)
    _require(num_hit["prediction"] == "baseline_latency" and num_hit["confidence"] > 0.8, "numeric inlier mismatch")
    _require(num_miss["prediction"] == "unknown" and num_miss["confidence"] < 0.1, "numeric outlier mismatch")

    with pytest.raises(ValueError):
        recognizer.train([], "empty")
    with pytest.raises(TypeError):
        recognizer.train(["text", 42], "mixed")
    with pytest.raises(TypeError):
        recognizer.train([1.0, 2.0], "benign")
    with pytest.raises(TypeError):
        recognizer.classify(None)


def test_bridge_interface_callback_isolation_and_error_logging(
    caplog: pytest.LogCaptureFixture,
) -> None:
    iface = BridgeInterface(max_callback_errors=3)
    delivered: list[dict[str, object]] = []

    def broken_cb(_data: dict[str, object]) -> None:
        raise RuntimeError("boom")

    def healthy_cb(data: dict[str, object]) -> None:
        delivered.append(data)

    iface.register_callback("alert", broken_cb)
    iface.register_callback("alert", healthy_cb)

    with caplog.at_level(logging.WARNING):
        for idx in range(5):
            count = iface.emit_event("alert", {"seq": idx})
            _require(count == 1, "healthy callback must still succeed when another callback fails")

    _require(len(delivered) == 5, "healthy callback missed events")
    _require(len(iface.callback_errors) == 3, "callback_errors must be bounded at max_callback_errors")
    _require("RuntimeError: boom" in iface.callback_errors[-1]["error"], "error detail not recorded")
    _require(any("BridgeInterface callback" in rec.message for rec in caplog.records), "warning log missing")

    with pytest.raises(TypeError):
        iface.register_callback("alert", "not-callable")  # type: ignore[arg-type]


def test_cyber_defense_bridge_monitoring_alerts_and_auth() -> None:
    direct_bridge = CyberDefenseBridge()
    _require(direct_bridge.is_running is False, "fresh CyberDefenseBridge should not be running")
    bridge = create_bridge()
    events: list[dict[str, object]] = []
    bridge.connect_external("unit-sensor", events.append)

    started = bridge.start_monitoring(interval=0.05)
    _require(started["status"] == "monitoring_started", "monitoring did not start")
    _require(bridge.start_monitoring(interval=0.05)["status"] == "already_running", "idempotent start failed")

    time.sleep(0.12)
    stop_t0 = time.perf_counter()
    stopped = bridge.stop_monitoring(timeout=2.0)
    stop_elapsed = time.perf_counter() - stop_t0

    _require(stopped["status"] == "stopped" and stopped["was_running"] is True, "stop status mismatch")
    _require(stopped["thread_alive"] is False, "monitor thread did not terminate")
    _require(stop_elapsed <= 0.05, f"stop_monitoring took {stop_elapsed:.4f}s (> 50ms)")

    initial_key_id = bridge.key_manager.get_current_key()["key_id"]
    alert = bridge.handle_alert("critical", "ids-node", {"size": 2048, "destination": "203.0.113.5"})
    _require(alert["alert_id"] == 1, "alert_id mismatch")
    _require(bridge.key_manager.get_current_key()["key_id"] != initial_key_id, "critical alert should rotate key")
    _require(any(ev.get("source") == "ids-node" for ev in events), "external alert callback not invoked")

    msg = "status-frame-\u03b1\u03b2\u03b3"
    auth = bridge.authenticate_message(msg)
    _require(auth["algorithm"] == "Wegman-Carter-GF128", "unexpected MAC algorithm label")
    _require(bridge.verify_message(msg, auth["tag_hex"], auth["key_id"]), "valid message failed verification")
    _require(not bridge.verify_message(msg + "x", auth["tag_hex"], auth["key_id"]), "tampered message verified")
    _require(not bridge.verify_message(msg, "not-hex", auth["key_id"]), "invalid hex accepted")

    status = bridge.get_status_report()
    _require(status["system"]["is_running"] is False, "expected stopped status")
    _require(status["system"]["monitor_cycles"] >= 1, "expected at least 1 background monitor cycle")
    _require(status["crypto"]["key_expires"] is not None, "key_expires should be populated")

    recs = bridge.get_recommendations()
    _require(any(r["category"] == "problem_hardness" for r in recs), "expected discrete_log recommendation")

    with pytest.raises(ValueError):
        bridge.start_monitoring(interval=0.0)
    with pytest.raises(ValueError):
        bridge.stop_monitoring(timeout=-1.0)


def test_concurrent_thread_safety_across_subsystems() -> None:
    bridge = create_bridge()
    errors: list[BaseException] = []

    def key_worker() -> None:
        try:
            for _ in range(25):
                bridge.key_manager.generate_key("hybrid")
                bridge.key_manager.get_current_key()
                bridge.key_manager.rotate_key()
        except BaseException as exc:  # pragma: no cover - surfaced in assertion
            errors.append(exc)

    def traffic_worker(worker_id: int) -> None:
        try:
            for idx in range(50):
                bridge.traffic_analyzer.record_packet(float(idx), 256 + (idx % 10), f"host-{worker_id}-{idx % 4}")
                bridge.traffic_analyzer.get_statistics()
        except BaseException as exc:  # pragma: no cover - surfaced in assertion
            errors.append(exc)

    def bridge_worker() -> None:
        try:
            for idx in range(10):
                bridge.start_monitoring(interval=0.02)
                bridge.handle_alert("medium", f"worker-{idx}", {"size": 512})
                bridge.get_status_report()
                bridge.stop_monitoring(timeout=1.0)
        except BaseException as exc:  # pragma: no cover - surfaced in assertion
            errors.append(exc)

    threads = [
        threading.Thread(target=key_worker),
        threading.Thread(target=key_worker),
        threading.Thread(target=traffic_worker, args=(1,)),
        threading.Thread(target=traffic_worker, args=(2,)),
        threading.Thread(target=bridge_worker),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30.0)

    bridge.stop_monitoring(timeout=1.0)
    _require(not errors, f"concurrent execution raised errors: {errors!r}")


def test_key_manager_add_fallback_guards_metadata_and_nested_secrets() -> None:
    km = KeyManager(max_fallbacks=4)
    km.add_fallback({"key_id": "fb-none-meta", "type": "classical", "public_metadata": None})
    _require(len(km.fallback_keys) == 1, "add_fallback should accept public_metadata=None")
    _require(km.fallback_keys[0]["public_metadata"] == {}, "None public_metadata must normalize to {}")

    with pytest.raises(TypeError):
        km.add_fallback({"key_id": "fb-bad-meta", "type": "classical", "public_metadata": ["not", "mapping"]})  # type: ignore[dict-item]

    nested_secret_payloads = [
        {"key_id": "fb-1", "type": "hybrid", "public_metadata": {"h_key": "deadbeef"}},
        {"key_id": "fb-2", "type": "hybrid", "public_metadata": {"nested": {"deep": {"pad": "abcd"}}}},
        {"key_id": "fb-3", "type": "classical", "public_metadata": {"items": [{"private_key": "raw"}]}},
        {"key_id": "fb-4", "type": "classical", "public_metadata": {"nested": {"SECRET": "raw"}}},
    ]
    for bad_payload in nested_secret_payloads:
        with pytest.raises(ValueError, match="sensitive key"):
            km.add_fallback(bad_payload)


def test_key_manager_evicts_pruned_secrets_and_enforces_expiry_on_getters() -> None:
    km = KeyManager(key_refresh_interval=0.04, max_fallbacks=2)
    ids: list[str] = []
    first = km.get_current_key()
    ids.append(first["key_id"])
    for _ in range(5):
        ids.append(km.rotate_key()["key_id"])

    # Only current_key + last 2 fallbacks should be retained across keys and secret stores.
    expected_retained = set(ids[-3:])
    evicted_ids = ids[:-3]
    _require(len(km.keys) <= 3, f"keys store unbounded: {len(km.keys)}")
    _require(len(km._secret_bytes) <= 3, f"_secret_bytes unbounded: {len(km._secret_bytes)}")
    _require(len(km._it_keys) <= 3, f"_it_keys unbounded: {len(km._it_keys)}")
    _require(set(km.keys.keys()) == expected_retained, "retained keys mismatch")
    for old_id in evicted_ids:
        _require(old_id not in km.keys, f"evicted key {old_id} still in keys")
        _require(old_id not in km._secret_bytes, f"evicted key {old_id} still in _secret_bytes")
        _require(old_id not in km._it_keys, f"evicted key {old_id} still in _it_keys")

    # Verify expiry enforcement inside get_hmac_key() when key_id is None.
    km_hmac = KeyManager(key_refresh_interval=0.04, max_fallbacks=2)
    k1 = km_hmac.generate_key("hybrid")
    hmac1 = km_hmac.get_hmac_key()
    _require(hmac1 is not None, "expected active HMAC key")
    time.sleep(0.06)
    hmac2 = km_hmac.get_hmac_key()
    _require(hmac2 is not None and hmac2 != hmac1, "expired get_hmac_key() must auto-rotate")
    _require(km_hmac.current_key != k1["key_id"], "current_key must advance after expired get_hmac_key()")
    _require(km_hmac.get_hmac_key(k1["key_id"]) == hmac1, "explicit fallback key_id lookup should still succeed")

    # Verify expiry enforcement inside get_it_key() when key_id is None.
    km_it = KeyManager(key_refresh_interval=0.04, max_fallbacks=2)
    it_meta1 = km_it.generate_key("it_mac")
    it1 = km_it.get_it_key()
    _require(it1 is not None, "expected active IT-MAC key")
    time.sleep(0.06)
    it2 = km_it.get_it_key()
    _require(it2 is not None and it2.key_id != it1.key_id, "expired get_it_key() must auto-rotate")
    _require(km_it.current_key != it_meta1["key_id"], "current_key must advance after expired get_it_key()")


def test_handle_alert_validates_size_field() -> None:
    bridge = create_bridge()

    # size=None should cleanly skip recording a packet without raising.
    res_none = bridge.handle_alert("low", "sensor-a", {"size": None, "note": "no-bytes"})
    _require(res_none["alert_id"] == 1, "alert with size=None should still succeed")
    _require(
        bridge.traffic_analyzer.get_statistics()["status"] == "no_data",
        "size=None must not record a packet",
    )

    # bool or non-int size must raise TypeError cleanly without mutating alert_count or traffic_analyzer.
    for bad_size in (True, False, "256", 12.5):
        with pytest.raises(TypeError, match="size"):
            bridge.handle_alert("medium", "sensor-b", {"size": bad_size})

    with pytest.raises(ValueError, match="size"):
        bridge.handle_alert("medium", "sensor-b", {"size": -10})

    _require(bridge.alert_count == 1, "invalid size alerts must fail-fast before incrementing alert_count")
    _require(
        bridge.traffic_analyzer.get_statistics()["status"] == "no_data",
        "invalid size alerts must not record any packet",
    )


def test_monitoring_rapid_stop_restart_event_isolation_and_crash_cleanup() -> None:
    bridge = create_bridge()

    # Block run-1 inside status_update callback so stop(timeout=0.0) returns before thread 1 exits.
    entered_cb = threading.Event()
    release_cb = threading.Event()

    def slow_cb(_payload: dict[str, object]) -> None:
        entered_cb.set()
        release_cb.wait(timeout=2.0)

    bridge.bridge_interface.register_callback("status_update", slow_cb)
    bridge.start_monitoring(interval=0.01)
    first_event = bridge._stop_event
    first_thread = bridge._monitor_thread
    _require(entered_cb.wait(timeout=1.0), "first monitor thread did not enter callback")

    # Non-blocking stop followed immediately by fresh start must isolate stop events.
    bridge.stop_monitoring(timeout=0.0)
    bridge.start_monitoring(interval=0.05)
    second_event = bridge._stop_event
    second_thread = bridge._monitor_thread

    _require(first_event is not second_event, "start_monitoring must allocate a fresh stop_event per run")
    _require(first_event.is_set() is True, "prior run stop_event must remain set after restart")
    _require(second_event.is_set() is False, "new run stop_event must be unset")

    # Release thread 1 and verify it exits cleanly without clobbering run 2 state.
    release_cb.set()
    if first_thread is not None:
        first_thread.join(timeout=1.0)
    _require(first_thread is not None and not first_thread.is_alive(), "prior thread was resurrected instead of exiting")
    _require(bridge.is_running is True, "prior thread exit must not clear new run is_running flag")
    _require(bridge._monitor_thread is second_thread, "prior thread exit must not clear new run thread handle")

    bridge.stop_monitoring(timeout=1.0)

    # Verify finally block clears is_running on unexpected exception inside monitor loop.
    crash_bridge = create_bridge()

    def boom_get_key() -> dict[str, object]:
        raise ZeroDivisionError("unexpected-monitor-fault")

    crash_bridge.key_manager.get_current_key = boom_get_key  # type: ignore[method-assign]
    caught_thread_exc: list[BaseException] = []
    prev_hook = threading.excepthook

    def _capture_hook(args: threading.ExceptHookArgs) -> None:
        if args.exc_value is not None:
            caught_thread_exc.append(args.exc_value)

    threading.excepthook = _capture_hook
    try:
        crash_bridge.start_monitoring(interval=0.01)
        crash_thread = crash_bridge._monitor_thread
        if crash_thread is not None:
            crash_thread.join(timeout=1.0)
    finally:
        threading.excepthook = prev_hook

    _require(crash_thread is not None and not crash_thread.is_alive(), "crashing monitor thread should exit")
    _require(
        any(isinstance(exc, ZeroDivisionError) for exc in caught_thread_exc),
        "expected ZeroDivisionError to propagate out of monitor loop",
    )
    _require(crash_bridge.is_running is False, "finally block must reset is_running=False after crash")
    _require(crash_bridge._monitor_thread is None, "finally block must clear _monitor_thread after crash")


def test_cyber_defense_bridge_circuit_authenticated_sealing_and_e07_integration() -> None:
    from tauhaulity.bridge import BrTelemetryBridge, BridgeStatus, create_default_router
    from tauhaulity.circuit.aead import AeadAuthenticationError

    bridge = create_bridge()

    # Verify HKDF-SHA-512 key derivation via CryptoUtils.derive_circuit_key.
    dk1 = CryptoUtils.derive_circuit_key(b"input-secret-ikm", salt=b"salt-1", info=b"ctx-a", length=32)
    dk2 = CryptoUtils.derive_circuit_key(b"input-secret-ikm", salt=b"salt-1", info=b"ctx-a", length=32)
    dk3 = CryptoUtils.derive_circuit_key(b"input-secret-ikm", salt=b"salt-2", info=b"ctx-a", length=32)
    _require(len(dk1) == 32 and dk1 == dk2 and dk1 != dk3, "derive_circuit_key HKDF-SHA-512 mismatch")

    # Verify authenticate_message/verify_message routes through LIB Circuit XChaCha20-Poly1305.
    msg = b"circuit-backed-defense-frame"
    auth = bridge.authenticate_message(msg, aad=b"hdr-1")
    _require(auth["algorithm"] == "Wegman-Carter-GF128", "missing Wegman-Carter label")
    _require(auth["circuit_algorithm"] == "XChaCha20-Poly1305", "missing circuit AEAD label")
    _require(auth["circuit_kdf"] == "HKDF-SHA-512", "missing circuit KDF label")
    _require(
        bridge.verify_message(
            msg,
            auth["tag_hex"],
            auth["key_id"],
            aad=b"hdr-1",
            circuit_seal_hex=auth["circuit_seal_hex"],
            circuit_nonce_hex=auth["circuit_nonce_hex"],
        ),
        "valid circuit-authenticated message failed verification",
    )
    # Tampering circuit seal must fail closed even if Wegman-Carter tag matches.
    bad_seal_hex = ("00" if not auth["circuit_seal_hex"].startswith("00") else "ff") + auth["circuit_seal_hex"][2:]
    _require(
        not bridge.verify_message(
            msg,
            auth["tag_hex"],
            auth["key_id"],
            aad=b"hdr-1",
            circuit_seal_hex=bad_seal_hex,
            circuit_nonce_hex=auth["circuit_nonce_hex"],
        ),
        "tampered circuit seal must be rejected",
    )

    # Verify seal_message / open_message round-trip and tamper rejection.
    sealed = bridge.seal_message(msg, aad=b"envelope-aad")
    _require(sealed["algorithm"] == "XChaCha20-Poly1305", "unexpected seal algorithm")
    opened = bridge.open_message(
        sealed["ciphertext_hex"],
        sealed["nonce_hex"],
        sealed["key_id"],
        aad=b"envelope-aad",
    )
    _require(opened == msg, "open_message plaintext mismatch")
    with pytest.raises(AeadAuthenticationError):
        bridge.open_message(
            sealed["ciphertext_hex"],
            sealed["nonce_hex"],
            sealed["key_id"],
            aad=b"wrong-aad",
        )

    # Verify get_status_report never leaks secret key material.
    status = bridge.get_status_report()
    _require(status["crypto"]["circuit_aead"] == "XChaCha20-Poly1305", "missing circuit_aead in status")
    _require(status["crypto"]["circuit_kdf"] == "HKDF-SHA-512", "missing circuit_kdf in status")
    serialized = json.dumps(status)
    for secret_bytes in bridge.key_manager._secret_bytes.values():
        _require(secret_bytes.hex() not in serialized, "secret bytes leaked in get_status_report")
    for it_key in bridge.key_manager._it_keys.values():
        _require(it_key.h_key.hex() not in serialized, "it_key.h_key leaked in get_status_report")
        _require(it_key.pad.hex() not in serialized, "it_key.pad leaked in get_status_report")

    # Verify e07_br_telemetry integration in default router.
    router = create_default_router()
    e07 = next((m for m in router.modules if m.bridge_id == "e07_br_telemetry"), None)
    _require(isinstance(e07, BrTelemetryBridge), "e07_br_telemetry not registered in create_default_router")
    hb = e07.heartbeat()
    _require(hb.status == BridgeStatus.HEALTHY, f"e07_br_telemetry heartbeat unhealthy: {hb}")


