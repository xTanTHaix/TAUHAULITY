"""Targeted tests for e01..e06 defense bridges, Restart Manager lookup, and containment."""

from __future__ import annotations

import http.server
import json
import os
import sys
import threading
from pathlib import Path

import pytest

from tauhaulity.bridge.e01_dns_beacon import detect_beacon_cadence, score_domain_lexical
from tauhaulity.bridge.e02_tls_pin import PinStore, TlsPinBridge
from tauhaulity.bridge.e03_pypi_confusion import (
    OsvCacheClient,
    canonical_confusable,
    check_confusion_candidates,
    damerau_levenshtein,
)
from tauhaulity.bridge.e04_socket_egress import (
    classify_outbound_process,
    is_metadata_or_link_local,
)
from tauhaulity.bridge.e05_token_exfil import ExfilCorrelationWindow
from tauhaulity.bridge.e06_crypto_resilience import CryptoResilienceBridge, audit_crypto_resilience
from tauhaulity.core.contracts import Finding, ScanContext, ScanOptions
from tauhaulity.core.platform_probe import detect_platform
from tauhaulity.core.policy import Policy
from tauhaulity.daemon.watch import win32_file_locker_pids
from tauhaulity.defense.containment import ContainmentPolicy, run_contained


def _ctx(root: Path) -> ScanContext:
    return ScanContext(
        target=root,
        platform=detect_platform(),
        policy=Policy(),
        options=ScanOptions(generate_repro=False, record_telemetry=False),
    )


def test_e01_dns_beacon_lexical_and_cadence_detection() -> None:
    assert score_domain_lexical("api.osv.dev").suspicious is False
    assert score_domain_lexical("pypi.org").suspicious is False

    tunnel = score_domain_lexical("a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9.c2-drop.invalid")
    assert tunnel.suspicious is True
    assert tunnel.reason in {"tunnel_label", "dga_shape"}

    dga = score_domain_lexical("qzxwvbmnkpljhgfds8899.xyz")
    assert dga.suspicious is True

    # Strict 10s periodic callback -> suspected beaconing.
    periodic_ok, cv_low = detect_beacon_cadence([100.0, 110.0, 120.1, 130.0, 140.0, 150.0])
    assert periodic_ok is True
    assert cv_low <= 0.12

    # Jittered natural human traffic -> not flagged.
    jitter_ok, cv_high = detect_beacon_cadence([100.0, 102.0, 135.0, 137.0, 199.0])
    assert jitter_ok is False
    assert cv_high > 0.12


def test_e02_tls_pin_store_and_static_bridge(tmp_path: Path) -> None:
    store = PinStore()
    ok1, reason1 = store.verify_or_record("api.example.com", "aa" * 32)
    assert ok1 is True
    assert "initial" in reason1

    ok2, _ = store.verify_or_record("api.example.com", "AA" * 32)
    assert ok2 is True

    drift_ok, drift_reason = store.verify_or_record("api.example.com", "bb" * 32)
    assert drift_ok is False
    assert "pin drift" in drift_reason

    (tmp_path / "tls_client.py").write_text(
        "import ssl\nCTX = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n", encoding="utf-8"
    )
    bridge = TlsPinBridge()
    base = Finding(pillar=5, status="SAFE", detail="core", risk=0.0)
    out = bridge.enhance(_ctx(tmp_path), base)
    assert out.status == "WARNING"
    assert out.risk >= 5.0
    assert "tls_client.py" in out.slots["e02_tls_pin"]


def test_e03_damerau_homoglyph_and_osv_etag_cache() -> None:
    assert damerau_levenshtein("reqeusts", "requests") == 1
    assert canonical_confusable("r\u0435quests") == "requests"  # Cyrillic ie -> e

    alerts = check_confusion_candidates(
        ["requests", "reqeusts", "r\u0435quests", "totally-custom-internal"],
        ["requests", "urllib3", "cryptography"],
    )
    flagged = {name: sim for name, sim, _d in alerts}
    assert "requests" not in flagged
    assert flagged["reqeusts"] == "requests"
    assert flagged["r\u0435quests"] == "requests"

    # Spin ephemeral localhost HTTP server supporting ETag + 304 conditional cache.
    seen_etags: list[str | None] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            seen_etags.append(self.headers.get("If-None-Match"))
            if self.headers.get("If-None-Match") == '"v1"':
                self.send_response(304)
                self.end_headers()
                return
            body = json.dumps({"vulns": [{"id": "PYSEC-0001"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("ETag", '"v1"')
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = OsvCacheClient(ttl_s=10.0, allow_http=True, allow_loopback=True)
        url = f"http://127.0.0.1:{port}/pkg"
        p1, hit1 = client.fetch_with_etag("pkg@1.0", url, now=100.0)
        assert hit1 is False
        assert p1 == {"vulns": [{"id": "PYSEC-0001"}]}

        # Inside TTL: purely cached, zero HTTP hits.
        p2, hit2 = client.fetch_with_etag("pkg@1.0", url, now=105.0)
        assert hit2 is True
        assert p2 == p1
        assert len(seen_etags) == 1

        # After TTL: conditional If-None-Match -> server returns 304.
        p3, hit3 = client.fetch_with_etag("pkg@1.0", url, now=125.0)
        assert hit3 is True
        assert p3 == p1
        assert seen_etags[-1] == '"v1"'
    finally:
        server.shutdown()
        server.server_close()


def test_e04_ssrf_ipv4_mapped_and_process_egress() -> None:
    assert is_metadata_or_link_local("169.254.169.254") is True
    assert is_metadata_or_link_local("::ffff:169.254.169.254") is True
    assert is_metadata_or_link_local("fd00:ec2::254") is True
    assert is_metadata_or_link_local("metadata.google.internal") is True
    assert is_metadata_or_link_local("1.1.1.1") is False

    msg_shell = classify_outbound_process("/bin/bash", "8.8.8.8")
    assert msg_shell is not None and "bash" in msg_shell

    msg_imds = classify_outbound_process("python.exe", "::ffff:169.254.169.254")
    assert msg_imds is not None and "metadata" in msg_imds

    assert classify_outbound_process("uvicorn", "8.8.8.8") is None


def test_e05_secret_read_and_egress_correlation_window() -> None:
    win = ExfilCorrelationWindow(window_s=2.0)
    assert win.record_egress(501, "198.51.100.5:443", now=10.0) is None

    win.record_secret_read(501, ".env", now=10.0)
    # Different PID does not correlate.
    assert win.record_egress(502, "198.51.100.5:443", now=10.1) is None
    # Same PID inside window correlates cleanly.
    alert = win.record_egress(501, "198.51.100.5:443", now=10.45)
    assert alert is not None
    assert alert.pid == 501
    assert alert.secret_path == ".env"
    assert abs(alert.delta_ms - 450.0) < 0.1

    # Expired read beyond 2.0s drops cleanly.
    assert win.record_egress(501, "198.51.100.5:443", now=13.5) is None


def test_e06_crypto_resilience_detects_bqp_exposure(tmp_path: Path) -> None:
    pem_header = "-----" + "BEGIN RSA" + " PRIVATE KEY-----"
    (tmp_path / "legacy.py").write_text(
        f'import hashlib\nh = hashlib.md5(b"x")\nKEY = "{pem_header}"\n',
        encoding="utf-8",
    )
    ctx = _ctx(tmp_path)
    hits, ladder = audit_crypto_resilience(ctx)
    assert len(hits) == 1
    assert hits[0].file_name == "legacy.py"
    counts = ladder.summary_counts()
    assert counts["unconditional"] == 2
    assert counts["post_bqp_hardness"] == 1
    assert counts["bqp_exposed"] == 1

    base = Finding(pillar=5, status="SAFE", detail="core", risk=0.0)
    enriched = CryptoResilienceBridge().enhance(ctx, base)
    assert enriched.status == "WARNING"
    assert "bqp_exposed=1" in enriched.slots["e06_crypto_resilience"]


def test_win32_restart_manager_lookup_and_clean_empty_return(tmp_path: Path) -> None:
    probe_file = tmp_path / "rm_probe.txt"
    probe_file.write_text("probe", encoding="utf-8")
    pids = win32_file_locker_pids([str(probe_file)], root=tmp_path)
    assert isinstance(pids, list)
    assert os.getpid() not in pids


def test_os_containment_runner_enforces_sanitized_env_and_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "dummy-do-not-leak-to-child")
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-token-scrubbed")
    res = run_contained(
        [
            sys.executable,
            "-c",
            "import os, sys; sys.stdout.write(str('AWS_SECRET_ACCESS_KEY' in os.environ) + ':' + str('GITHUB_TOKEN' in os.environ))",
        ],
        cwd=tmp_path,
        policy=ContainmentPolicy(timeout_s=8.0, max_processes=4, memory_limit_mb=512),
    )
    assert res.returncode == 0
    assert res.timed_out is False
    assert res.stdout.strip() == "False:False"
    assert "sanitized_env" in res.boundaries_applied
    if sys.platform == "win32":
        assert res.backend == "win32_job"
        assert "win32_job_kill_on_close" in res.boundaries_applied

    timeout_res = run_contained(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        cwd=tmp_path,
        policy=ContainmentPolicy(timeout_s=0.25, max_processes=2, memory_limit_mb=256),
    )
    assert timeout_res.timed_out is True
    assert timeout_res.returncode == 124
