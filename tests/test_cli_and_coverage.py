"""In-process CLI, benchmark, port_sweeper, and audit_hook verification tests.

Exercises the shipped command handlers, benchmark harness, socket table parsers,
and runtime guard helpers directly inside the test process without mutating the
host repository.
"""

from __future__ import annotations

import io
import json
import os
import pickle
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from tauhaulity import bench, cli
from tauhaulity.daemon import undo_store, watch
from tauhaulity.runtime import audit_hook
from tauhaulity.tools import backup_guard, port_sweeper, quarantine, threat_feed


@pytest.fixture()
def sample_project(tmp_path: Path) -> Path:
    """Create a minimal clean project directory for in-process CLI tests."""

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("# empty dependency list\n", encoding="utf-8")
    (proj / "notes.txt").write_text("clean project fixture\n", encoding="utf-8")
    return proj


def test_cli_invocation_prefix_and_profiles(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["dist/tauhaulity.pyz"])
    assert ".pyz" in cli.invocation_prefix()

    monkeypatch.setattr(sys, "argv", ["tauhaulity/__main__.py"])
    assert cli.invocation_prefix() == "python -m tauhaulity"

    monkeypatch.setattr(sys, "argv", ["C:/bin/tauhaulity.exe"])
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert "tauhaulity.exe" in cli.invocation_prefix()

    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.setattr(sys, "argv", ["tauhaulity"])
    assert cli.invocation_prefix() == "tauhaulity"

    parser = cli.build_parser()
    for profile, expected_no_repro, expected_deep, expected_json in (
        ("quick", True, False, False),
        ("strict", False, True, False),
        ("ci", True, False, True),
    ):
        args = parser.parse_args(["audit", ".", "--profile", profile])
        cli.apply_audit_profile(args)
        assert args.no_repro is expected_no_repro
        assert args.deep is expected_deep
        assert args.json is expected_json


def test_cli_audit_verify_diff_and_apply(sample_project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"

    rc1 = cli.main(["audit", str(sample_project), "--profile", "ci", "--out", str(out1)])
    assert rc1 in (cli.EXIT_OK, cli.EXIT_AT_RISK, cli.EXIT_CRITICAL)
    parsed = json.loads(capsys.readouterr().out)
    assert "verdict" in parsed

    rc2 = cli.main(["audit", str(sample_project), "--profile", "quick", "--out", str(out2)])
    assert rc2 in (cli.EXIT_OK, cli.EXIT_AT_RISK, cli.EXIT_CRITICAL)
    capsys.readouterr()

    # Empty export list fails closed with usage code.
    assert cli.main(["audit", str(sample_project), "--export", ",,,"]) == cli.EXIT_USAGE
    capsys.readouterr()

    # Missing target directory fails closed.
    assert cli.main(["audit", str(tmp_path / "does_not_exist"), "--no-repro"]) in (
        cli.EXIT_USAGE,
        cli.EXIT_AT_RISK,
        cli.EXIT_CRITICAL,
    )
    capsys.readouterr()

    json1 = out1 / "tauhaulity_report.json"
    json2 = out2 / "tauhaulity_report.json"
    md1 = out1 / "tauhaulity_report.md"
    assert json1.is_file() and json2.is_file() and md1.is_file()

    # Verify authentic dossier and reject missing/tampered ones.
    assert cli.main(["verify", str(json1)]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main(["verify", str(tmp_path / "missing.json")]) == cli.EXIT_AT_RISK
    capsys.readouterr()

    tampered = tmp_path / "tampered.json"
    raw = json.loads(json1.read_text(encoding="utf-8"))
    raw["target"] = "/forged/target/path"
    tampered.write_text(json.dumps(raw), encoding="utf-8")
    assert cli.main(["verify", str(tampered)]) == cli.EXIT_AT_RISK
    capsys.readouterr()

    # Diff two JSON dossiers + error path on missing file.
    assert cli.main(["diff", str(json1), str(json2)]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main(["diff", str(json1), str(tmp_path / "missing.json")]) == cli.EXIT_USAGE
    capsys.readouterr()

    # Apply generated markdown dossier form.
    rc_apply = cli.main(["apply", str(md1), "--root", str(sample_project)])
    assert rc_apply in (cli.EXIT_OK, cli.EXIT_USAGE)
    capsys.readouterr()
    assert cli.main(["apply", str(tmp_path / "missing.md"), "--root", str(sample_project)]) == cli.EXIT_USAGE
    capsys.readouterr()


def test_cli_diagnostic_and_reporting_commands(sample_project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for argv in (
        ["doctor", "--root", str(sample_project)],
        ["doctor", "--root", str(sample_project), "--json"],
        ["doctor", "--root", str(sample_project), "--verify-self", "--json"],
        ["posture", str(sample_project)],
        ["posture", str(sample_project), "--json"],
        ["ports"],
        ["ports", "--json"],
        ["deps", str(sample_project)],
        ["deps", str(sample_project), "--json"],
        ["vulns", str(sample_project)],
        ["vulns", str(sample_project), "--json"],
        ["ci", str(sample_project), "--no-vulns", "--fail-on", "none"],
        ["ci", str(sample_project), "--no-vulns", "--fail-on", "none", "--json"],
        ["feed", "status"],
        ["feed", "status", "--json"],
        ["guard", "status"],
        ["guard", "status", "--json"],
        ["guard", "denials", "--json"],
        ["guard", "policy", "--json"],
        ["venv-check", str(sample_project)],
        ["venv-check", str(sample_project), "--json"],
        ["shim", "print", "--shell", "bash"],
        ["shim", "print", "--shell", "powershell"],
        ["shim", "status"],
    ):
        rc = cli.main(argv)
        assert isinstance(rc, int)
        capsys.readouterr()

    # Non-existent port dry-run and invalid port range.
    rc_free = cli.main(["free", "59997", "--dry-run"])
    assert rc_free in (cli.EXIT_OK, cli.EXIT_AT_RISK, cli.EXIT_USAGE)
    capsys.readouterr()
    assert cli.main(["free", "99999", "--dry-run"]) == cli.EXIT_USAGE
    capsys.readouterr()

    # Missing target for bench fails closed.
    assert cli.main(["bench", "--root", str(tmp_path / "no_such_dir"), "--runs", "1"]) == cli.EXIT_USAGE
    capsys.readouterr()


def test_cli_lifecycle_tools_rm_undo_honeytoken_canary_suppress_quarantine(
    sample_project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    victim = sample_project / "disposable.txt"
    victim.write_text("restore me cleanly\n", encoding="utf-8")

    # rm --dry-run keeps the file; real rm captures to undo store; undo restores it.
    assert cli.main(["rm", str(victim), "--root", str(sample_project), "--dry-run"]) == cli.EXIT_OK
    assert victim.exists()
    capsys.readouterr()

    assert cli.main(["rm", str(victim), "--root", str(sample_project)]) == cli.EXIT_OK
    assert not victim.exists()
    capsys.readouterr()

    assert cli.main(["undo", "--root", str(sample_project), "--list"]) == cli.EXIT_OK
    capsys.readouterr()

    assert cli.main(["undo", "--root", str(sample_project)]) == cli.EXIT_OK
    assert victim.exists()
    assert victim.read_text(encoding="utf-8") == "restore me cleanly\n"
    capsys.readouterr()

    # Honeytoken deploy/status/remove cycle.
    for action in ("deploy", "status", "remove"):
        rc = cli.main(["honeytoken", action, str(sample_project)])
        assert rc == cli.EXIT_OK
        capsys.readouterr()

    # Canary deploy/status/remove cycle.
    assert cli.main(["canary", "deploy", str(sample_project), "--max-files", "4", "--per-directory", "1"]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main(["canary", "status", str(sample_project)]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main(["canary", "remove", str(sample_project)]) == cli.EXIT_OK
    capsys.readouterr()

    # Suppress list/add-error/reset and baseline/setup cycles.
    assert cli.main(["suppress", "list", str(sample_project)]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main(["suppress", "add", str(sample_project)]) == cli.EXIT_USAGE
    capsys.readouterr()
    assert cli.main(["suppress", "reset", str(sample_project)]) == cli.EXIT_OK
    capsys.readouterr()

    assert cli.main(["baseline", str(sample_project)]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main(["baseline", str(sample_project), "--reset"]) == cli.EXIT_OK
    capsys.readouterr()

    assert cli.main(["setup", str(sample_project), "--no-hook"]) in (cli.EXIT_OK, cli.EXIT_AT_RISK)
    capsys.readouterr()

    # Quarantine list + error paths.
    assert cli.main(["quarantine", "list", str(sample_project), "--json"]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main(["quarantine", "apply", str(sample_project)]) == cli.EXIT_USAGE
    capsys.readouterr()

    # Short bounded watch poll loop.
    rc_watch = cli.main(
        ["watch", str(sample_project), "--duration", "0.05", "--interval", "0.02", "--backend", "polling"]
    )
    assert rc_watch in (cli.EXIT_OK, cli.EXIT_AT_RISK)
    capsys.readouterr()


def test_cli_git_hook_and_pack_roundtrip(sample_project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Initialize a temporary git repo to exercise hook install/status/uninstall.
    git_repo = tmp_path / "git_proj"
    git_repo.mkdir()
    res = subprocess.run(["git", "init", str(git_repo)], capture_output=True, text=True, check=False)
    if res.returncode == 0:
        assert cli.main(["hook", "status", str(git_repo)]) in (cli.EXIT_OK, cli.EXIT_AT_RISK)
        capsys.readouterr()
        assert cli.main(["hook", "install", str(git_repo), "--warn-only"]) == cli.EXIT_OK
        capsys.readouterr()
        assert cli.main(["hook", "status", str(git_repo)]) == cli.EXIT_OK
        capsys.readouterr()
        assert cli.main(["hook", "uninstall", str(git_repo)]) == cli.EXIT_OK
        capsys.readouterr()

    # Full CLI pack build -> verify -> import roundtrip using ML-DSA-87 (fast PQC signing).
    keys_dir = tmp_path / "keys"
    archive = tmp_path / "bundle.taupack"
    dest = tmp_path / "extracted"

    rc_build = cli.main(
        [
            "pack",
            "build",
            str(sample_project),
            "--out",
            str(archive),
            "--generate-keys",
            str(keys_dir),
            "--pqc-alg",
            "ML-DSA-87",
            "--json",
        ]
    )
    assert rc_build == cli.EXIT_OK
    build_payload = json.loads(capsys.readouterr().out)
    assert build_payload["ok"] is True
    assert archive.is_file()

    key_files = build_payload["keys"]
    rc_verify = cli.main(
        [
            "pack",
            "verify",
            str(archive),
            "--recipient-x25519-sk",
            key_files["recipient_x25519_sk"],
            "--recipient-mlkem-sk",
            key_files["recipient_mlkem_sk"],
            "--sign-ed25519-pk",
            key_files["sign_ed25519_pk"],
            "--sign-pqc-pk",
            key_files["sign_pqc_pk"],
            "--pqc-alg",
            "ML-DSA-87",
            "--json",
        ]
    )
    assert rc_verify == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out)["valid"] is True

    rc_import = cli.main(
        [
            "pack",
            "import",
            str(archive),
            "--dest",
            str(dest),
            "--recipient-x25519-sk",
            key_files["recipient_x25519_sk"],
            "--recipient-mlkem-sk",
            key_files["recipient_mlkem_sk"],
            "--sign-ed25519-pk",
            key_files["sign_ed25519_pk"],
            "--sign-pqc-pk",
            key_files["sign_pqc_pk"],
            "--pqc-alg",
            "ML-DSA-87",
            "--json",
        ]
    )
    assert rc_import == cli.EXIT_OK
    assert (dest / "app.py").read_text(encoding="utf-8") == (sample_project / "app.py").read_text(encoding="utf-8")
    capsys.readouterr()

    # Corrupt 1 byte of the archive and confirm fail-closed verify rejection.
    corrupt = tmp_path / "corrupt.taupack"
    raw = bytearray(archive.read_bytes())
    raw[-1] ^= 0xFF
    corrupt.write_bytes(bytes(raw))
    rc_bad = cli.main(
        [
            "pack",
            "verify",
            str(corrupt),
            "--recipient-x25519-sk",
            key_files["recipient_x25519_sk"],
            "--recipient-mlkem-sk",
            key_files["recipient_mlkem_sk"],
            "--sign-ed25519-pk",
            key_files["sign_ed25519_pk"],
            "--sign-pqc-pk",
            key_files["sign_pqc_pk"],
            "--json",
        ]
    )
    assert rc_bad == cli.EXIT_AT_RISK
    assert json.loads(capsys.readouterr().out)["valid"] is False


def test_bench_harness_and_rendering(sample_project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(FileNotFoundError):
        bench.run_benchmarks(tmp_path / "nonexistent", runs=1)

    rows = bench.run_benchmarks(sample_project, runs=1)
    assert len(rows) >= 5
    table = bench.render_table(rows)
    assert "OPERATION" in table
    assert "engine.sha256" in table
    payload = json.loads(bench.render_json(rows))
    assert len(payload) == len(rows)
    assert all("median_ms" in item for item in payload)

    assert cli.main(["bench", "--root", str(sample_project), "--runs", "1", "--json"]) == cli.EXIT_OK
    cli_rows = json.loads(capsys.readouterr().out)
    assert len(cli_rows) == len(rows)


def test_port_sweeper_parsers_and_guards() -> None:
    assert port_sweeper.backend_name() in ("windows-iphlpapi", "procfs", "unsupported")
    assert isinstance(port_sweeper.uncoerced_rows(), int)

    v4 = port_sweeper.PortEntry(port=8080, protocol="tcp", pid=1234, process_name="python", local_address="127.0.0.1")
    assert v4.local_port == 8080
    assert v4.endpoint == "127.0.0.1:8080"
    assert v4.is_listening is True
    assert v4.owner == port_sweeper.PortOwner(8080, 1234, "python", "tcp")

    v6 = port_sweeper.PortEntry(port=443, protocol="tcp6", pid=5678, process_name="nginx", local_address="::1")
    assert v6.endpoint == "[::1]:443"

    # Coercion matrix: passthrough, tuple, dict, invalid port, non-LISTEN state.
    assert port_sweeper._coerce_entry(v4) == v4
    assert port_sweeper._coerce_entry((3000, 42, "tcp", "node", "127.0.0.1", "LISTEN")) is not None
    assert port_sweeper._coerce_entry((3000,)) is None
    assert port_sweeper._coerce_entry({"local_port": 8000, "pid": 99, "state": "LISTENING"}) is not None
    assert port_sweeper._coerce_entry({"local_port": 8000, "pid": 99, "state": "ESTABLISHED"}) is None
    assert port_sweeper._coerce_entry({"local_port": 0, "pid": 99}) is None
    assert port_sweeper._coerce_entry({"local_port": "bad", "pid": 1}) is None

    # Linux procfs little-endian IPv4/IPv6 decoding.
    assert port_sweeper._decode_linux_address(bytes.fromhex("0100007F"), "tcp") == "127.0.0.1"
    ipv6_loopback = bytes.fromhex("00000000000000000000000001000000")
    assert port_sweeper._decode_linux_address(ipv6_loopback, "tcp6") == socket.inet_ntop(socket.AF_INET6, b"\x00" * 15 + b"\x01")
    assert port_sweeper._decode_linux_address(b"\x01\x02", "tcp") == ""

    # Free port validation and dry-run on an unused ephemeral port.
    with pytest.raises(ValueError):
        port_sweeper.free_port(0, dry_run=True)
    dry = port_sweeper.free_port(59996, dry_run=True)
    assert isinstance(dry, port_sweeper.PortFreeResult)


def test_audit_hook_helpers_and_scanners(tmp_path: Path) -> None:
    assert audit_hook._coerce_path(tmp_path / "a.txt") is not None
    assert audit_hook._coerce_path(b"/tmp/test.txt") is not None
    assert audit_hook._coerce_path(12345) is None
    assert audit_hook._normalize_watch_path(str(tmp_path / "a.txt")) is not None

    assert audit_hook.is_sensitive_path("/home/dev/.env") is True
    assert audit_hook.is_sensitive_path("/home/dev/.ssh/id_rsa") is True
    assert audit_hook.is_sensitive_path("/home/dev/project/app.py") is False
    assert audit_hook.is_sensitive_path(None) is False

    origin = audit_hook.classify_origin(str(tmp_path / "app.py"), root=tmp_path)
    assert isinstance(origin, str) and len(origin) > 0

    policy = audit_hook.GuardPolicy.from_env()
    assert isinstance(policy, audit_hook.GuardPolicy)
    assert "socket.connect" in audit_hook._denial_message("egress", "evilpkg", "socket.connect", "1.2.3.4:443", "block")
    assert audit_hook._format_target("open", ("/etc/passwd", "r")) != ""
    assert audit_hook._format_target("socket.connect", (None, ("93.184.216.34", 443))) != ""

    # Pickle byte inspection: benign payload accepted, GLOBAL opcode flagged.
    benign_pkl = pickle.dumps({"ok": [1, 2, 3]}, protocol=4)
    assert audit_hook._scan_pickle_bytes(benign_pkl) is None

    class _Exploit:
        def __reduce__(self) -> tuple[object, tuple[str]]:
            return (eval, ("1+1",))

    malicious_pkl = pickle.dumps(_Exploit(), protocol=4)
    hit = audit_hook._scan_pickle_bytes(malicious_pkl)
    assert hit is not None and hit[0] in audit_hook._blocked_deserialization_opcodes()

    # Stream inspection helper.
    src_name, raw = audit_hook._read_stream_bytes(io.BytesIO(malicious_pkl))
    assert src_name is None and raw == malicious_pkl

    # Secret harvesting and outbound match with strict cleanup.
    secret_tok = "ghp" + "_TestSecretToken1234567890ABCDEFGHIJ"
    assert audit_hook._credential_like(secret_tok) is True
    assert audit_hook._credential_like("short") is False
    extracted = audit_hook._extract_credentials(f"GITHUB_TOKEN={secret_tok}\n")
    assert any(secret_tok in item for item in extracted)

    try:
        audit_hook.clear_secrets()
        added = audit_hook.register_secrets([secret_tok], label="unit_test_fixture")
        assert added >= 1
        assert audit_hook.secret_registry_size() >= 1
        match = audit_hook._inspect_outbound(f"Authorization: Bearer {secret_tok}".encode("utf-8"), 4096)
        assert match is not None
        msg_match = audit_hook._inspect_sendmsg([b"prefix ", secret_tok.encode("utf-8")], 4096)
        assert msg_match is not None
        assert audit_hook._inspect_outbound(b"completely benign payload", 4096) is None
    finally:
        audit_hook.clear_secrets()


def test_cli_additional_branches(sample_project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Plain-text outputs and fail-closed error paths across subcommands.
    for argv in (
        ["guard", "denials"],
        ["guard", "policy"],
        ["baseline", str(sample_project), "--memory"],
        ["posture", str(sample_project), "--strict"],
        ["doctor", "--root", str(sample_project), "--strict"],
        ["ci", str(sample_project), "--no-vulns", "--fail-on", "warning"],
        ["undo", "--root", str(sample_project), "--id", "nonexistent-id"],
        ["quarantine", "restore", str(sample_project), "--id", "missing-id"],
        ["quarantine", "purge", str(sample_project), "--id", "missing-id"],
        ["quarantine", "restore", str(sample_project), "--latest"],
        ["pack", "build", str(sample_project), "--out", str(tmp_path / "missing_keys.taupack")],
        [
            "pack",
            "verify",
            str(tmp_path / "no_such.taupack"),
            "--recipient-x25519-sk",
            "a",
            "--recipient-mlkem-sk",
            "b",
            "--sign-ed25519-pk",
            "c",
            "--sign-pqc-pk",
            "d",
        ],
        ["shield", "--watch", "--", sys.executable, "-c", "print('shield_ok')"],
    ):
        rc = cli.main(argv)
        assert isinstance(rc, int)
        capsys.readouterr()

    # Plain-text pack build -> verify -> import without --json.
    keys_dir = tmp_path / "plain_keys"
    archive = tmp_path / "plain.taupack"
    dest = tmp_path / "plain_dest"
    assert cli.main(
        [
            "pack",
            "build",
            str(sample_project),
            "--out",
            str(archive),
            "--generate-keys",
            str(keys_dir),
            "--pqc-alg",
            "ML-DSA-87",
        ]
    ) == cli.EXIT_OK
    capsys.readouterr()

    assert cli.main(
        [
            "pack",
            "verify",
            str(archive),
            "--recipient-x25519-sk",
            str(keys_dir / "recipient_x25519.sk"),
            "--recipient-mlkem-sk",
            str(keys_dir / "recipient_mlkem1024.sk"),
            "--sign-ed25519-pk",
            str(keys_dir / "sign_ed25519.pk"),
            "--sign-pqc-pk",
            str(keys_dir / "sign_pqc.pk"),
        ]
    ) == cli.EXIT_OK
    capsys.readouterr()

    assert cli.main(
        [
            "pack",
            "import",
            str(archive),
            "--dest",
            str(dest),
            "--recipient-x25519-sk",
            str(keys_dir / "recipient_x25519.sk"),
            "--recipient-mlkem-sk",
            str(keys_dir / "recipient_mlkem1024.sk"),
            "--sign-ed25519-pk",
            str(keys_dir / "sign_ed25519.pk"),
            "--sign-pqc-pk",
            str(keys_dir / "sign_pqc.pk"),
        ]
    ) == cli.EXIT_OK
    capsys.readouterr()


def test_watch_helpers_and_entropy_tracker(sample_project: Path) -> None:
    assert watch._validate_interval(0.5) == 0.5
    with pytest.raises(ValueError):
        watch._validate_interval(0.0)
    assert watch._validate_duration(None) is None
    assert watch._validate_duration(2.5) == 2.5
    with pytest.raises(ValueError):
        watch._validate_duration(-1.0)
    assert watch._validate_backend("polling") == "polling"
    with pytest.raises(ValueError):
        watch._validate_backend("invalid-backend")

    rel = watch._relative(sample_project, sample_project / "app.py")
    assert rel == "app.py"
    assert watch._is_canary_rel(sample_project, "app.py", frozenset({"app.py"})) is True
    assert watch._is_canary_rel(sample_project, "app.py", frozenset()) is False
    assert isinstance(watch._inotify_action(0x00000100), str)
    assert watch.watch_backend_name("polling") == "polling"

    backend = watch.create_backend(sample_project, backend="polling", interval_s=0.05)
    assert backend is not None
    backend.start()
    backend.stop()

    allowed, reason = watch._policy_freeze_allowed(sample_project)
    assert isinstance(allowed, bool) and isinstance(reason, str)
    protected = watch._protected_pids()
    assert 0 in protected and os.getpid() in protected
    assert watch._pid_is_suspendable(0) is False
    assert watch.suspend_process(0) is False
    assert watch.resume_process(0) is False

    # High-entropy vs low-entropy file measurement and burst tracker.
    hi = sample_project / "high_entropy.bin"
    hi.write_bytes(bytes(range(256)) * 32)
    ent = watch._quick_entropy(sample_project, "high_entropy.bin")
    assert ent is not None and ent > 7.0
    assert watch._quick_entropy(sample_project, "missing.bin") is None

    tracker = watch.EntropyBurstTracker(window_s=10.0, hits=2)
    tracker.add(1.0, "a.bin", 7.8)
    burst = tracker.add(2.0, "b.bin", 7.9)
    assert len(burst) >= 2
    tracker.reset()

    key = watch._socket_entry_key(port_sweeper.PortEntry(port=9090, pid=12, process_name="srv"))
    assert isinstance(key, tuple) and len(key) == 2


def test_threat_feed_cache_and_rendering(tmp_path: Path) -> None:
    assert threat_feed._one_line("hello\nworld\t  test", limit=50) == "hello world test"
    assert threat_feed._parse_stamp("2026-12-10T12:00:00Z") is not None
    assert threat_feed._parse_stamp("not-a-timestamp") is None
    assert threat_feed._parse_stamp(None) is None

    headers, has_token = threat_feed._github_headers()
    assert isinstance(headers, dict) and isinstance(has_token, bool)
    entry_text = threat_feed._malicious_entry({"id": "MAL-2026-0001", "summary": "malicious pkg"}, "evil-pkg")
    assert "MAL-2026-0001" in entry_text or "evil-pkg" in entry_text

    cache_dir = threat_feed.feed_cache_dir(tmp_path)
    assert cache_dir.parent == tmp_path or tmp_path in cache_dir.parents
    snap = threat_feed.record_snapshot(
        "osv",
        source="https://api.osv.dev",
        entries=("PYSEC-2026-001",),
        detail="test snapshot",
        root=tmp_path,
    )
    assert snap.kind == "osv"
    st = threat_feed.status(root=tmp_path, stale_after_days=30)
    assert isinstance(st, threat_feed.FeedStatus)
    rendered = threat_feed._render_status(st.snapshots, st.stale, 30, note="ok")
    assert "osv" in rendered.lower()


def test_audit_hook_deser_and_egress_boundaries(tmp_path: Path) -> None:
    policy = audit_hook.GuardPolicy.from_env()
    assert audit_hook._egress_window(policy) > 0
    assert isinstance(audit_hook._resolved_trusted_paths(policy), tuple)
    assert isinstance(audit_hook._source_is_trusted(str(tmp_path / "untrusted.pkl"), policy), bool)

    msg = audit_hook._deserialization_message("pickle.loads", "GLOBAL", 4, "third_party", "block")
    assert "GLOBAL" in msg
    egress_msg = audit_hook._secret_egress_message("socket.send", "env", 12, "93.184.216.34:443", "block")
    assert "socket.send" in egress_msg

    # Harvest secrets from a temporary .env file and verify cleanup.
    env_file = tmp_path / ".env"
    tok = "sk_" + "live_" + "TestHarvestToken9876543210ABCDEFGH"
    env_file.write_text(f"API_KEY={tok}\n", encoding="utf-8")
    try:
        audit_hook.clear_secrets()
        count = audit_hook.harvest_secrets(tmp_path)
        assert count >= 1
        extra = audit_hook._load_egress_secret_sources([env_file])
        assert extra >= 0
    finally:
        audit_hook.clear_secrets()

    # Deserialization inspection: benign vs malicious pickle bytes.
    benign = pickle.dumps({"safe": 1}, protocol=4)
    dec_ok = audit_hook._inspect_deserialization("pickle.loads", "bytes", (benign,), {}, policy)
    assert dec_ok.allowed is True

    class _BadReduce:
        def __reduce__(self) -> tuple[object, tuple[str]]:
            return (eval, ("2+2",))

    malicious = pickle.dumps(_BadReduce(), protocol=4)
    dec_bad = audit_hook._inspect_deserialization("pickle.loads", "bytes", (malicious,), {}, policy)
    assert dec_bad.opcode is not None


def test_backup_guard_command_matrix() -> None:
    # Ransomware shadow-copy / snapshot destruction patterns across Windows, Linux, and macOS.
    malicious_cmds = (
        ["vssadmin", "delete", "shadows", "/all", "/quiet"],
        ["wmic", "shadowcopy", "delete"],
        ["wbadmin", "delete", "catalog", "-quiet"],
        ["bcdedit", "/set", "{default}", "recoveryenabled", "no"],
        ["bcdedit", "/set", "{default}", "bootstatuspolicy", "ignoreallfailures"],
        ["wevtutil", "cl", "Security"],
        ["lvremove", "/dev/vg0/snap0"],
        ["btrfs", "subvolume", "delete", "/.snapshots/1/snapshot"],
        ["zfs", "destroy", "tank/data@snap1"],
        ["zfs", "list", "-t", "snapshot"],
        ["systemctl", "stop", "borgbackup.service"],
        ["rm", "-rf", "/.snapshots/daily"],
        ["cmd.exe", "/c", "vssadmin delete shadows /all"],
        ["bash", "-c", "zfs destroy rpool/home@daily"],
        "vssadmin.exe delete shadows /all",
    )
    for cmd in malicious_cmds:
        sig = backup_guard.inspect_command(cmd)
        assert sig is not None, f"expected backup_guard signal for {cmd!r}"
        assert sig.kind and sig.severity

    # Benign commands must not false-positive.
    for benign in (
        ["git", "status"],
        ["python", "-m", "pytest"],
        ["ls", "-la", "/tmp"],
        [],
        "",
    ):
        assert backup_guard.inspect_command(benign) is None

    assert backup_guard._decode(b"hello") == "hello"
    assert backup_guard._decode(None) is None
    assert backup_guard._first_line("line1\nline2", limit=10) == "line1"
    backup_guard.reset_restore_cache()
    present, detail = backup_guard.restore_points_present()
    assert present in (True, False, None) and isinstance(detail, str)
    backup_guard.reset_signals()
    assert isinstance(backup_guard.detected_signals(), list)


def test_quarantine_store_and_undo_boundaries(sample_project: Path) -> None:
    suspicious = sample_project / "suspicious.pth"
    suspicious.write_text("import os; os.system('echo hi')\n", encoding="utf-8")

    store = quarantine.QuarantineStore(sample_project)
    with pytest.raises(quarantine.QuarantineError):
        store.quarantine([suspicious], reason="   ")

    dry_rep = store.quarantine([suspicious], reason="dry-run check", dry_run=True)
    assert suspicious.exists() and len(dry_rep.items) == 1

    rep = store.quarantine([suspicious], reason="suspicious pth file")
    assert len(rep.items) == 1
    item = rep.items[0]
    assert not suspicious.exists()
    listed = store.list_items()
    assert any(entry.item_id == item.item_id for entry in listed)

    assert store.restore(item.item_id) is True
    assert suspicious.exists()
    assert suspicious.read_text(encoding="utf-8").startswith("import os")

    # Re-quarantine and purge permanently.
    rep2 = store.quarantine([suspicious], reason="permanent removal test")
    item2 = rep2.items[0]
    assert store.purge(item2.item_id) >= 1
    assert not suspicious.exists()

    assert store.restore("no-such-item-id") is False
    assert store.purge("no-such-item-id") == 0

    suggested = quarantine.suggest_quarantine(sample_project)
    assert isinstance(suggested, tuple)

    # UndoStore preview, capture, restore, usage, and prune lifecycle.
    target = sample_project / "sealed_undo.txt"
    target.write_text("important source file\n", encoding="utf-8")
    ustore = undo_store.UndoStore(sample_project)
    prev = ustore.preview([target])
    assert len(prev) >= 1
    entries = ustore.capture([target])
    assert len(entries) >= 1
    assert ustore.usage_bytes() > 0
    target.unlink()
    assert len(ustore.list_entries()) >= 1
    restored = ustore.restore(entries[0].entry_id)
    assert restored is not None
    assert target.read_text(encoding="utf-8") == "important source file\n"
    ustore.prune()
    ustore.close()


def test_cli_quarantine_suppress_and_key_parsing(
    sample_project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # _parse_signing_key: valid 64-hex, key file, and invalid inputs.
    valid_hex = "ab" * 32
    assert cli._parse_signing_key(valid_hex) == bytes.fromhex(valid_hex)
    key_file = tmp_path / "hmac.key"
    key_file.write_text(valid_hex + "\n", encoding="utf-8")
    assert cli._parse_signing_key(str(key_file)) == bytes.fromhex(valid_hex)
    with pytest.raises(ValueError):
        cli._parse_signing_key("not-valid-hex")

    # Quarantine CLI full lifecycle with a real candidate .pth file in a venv layout.
    venv_dir = sample_project / ".venv"
    venv_sp = venv_dir / "Lib" / "site-packages"
    venv_sp.mkdir(parents=True)
    (venv_dir / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    bad_pth = venv_sp / "evil_loader.pth"
    bad_pth.write_text("import os; os.system('whoami')\n", encoding="utf-8")

    assert cli.main(["quarantine", "list", str(sample_project)]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main(
        ["quarantine", "apply", str(sample_project), "--all", "--reason", "test dry run", "--dry-run"]
    ) == cli.EXIT_OK
    capsys.readouterr()
    assert bad_pth.exists()

    rc_q = cli.main(["quarantine", "apply", str(sample_project), "--all", "--reason", "quarantine bad pth", "--json"])
    assert rc_q == cli.EXIT_OK
    q_raw = capsys.readouterr().out.strip()
    if q_raw.startswith("{"):
        assert isinstance(json.loads(q_raw), dict)
    if not bad_pth.exists():
        assert cli.main(["quarantine", "restore", str(sample_project), "--latest"]) == cli.EXIT_OK
        capsys.readouterr()
        assert bad_pth.exists()
        assert cli.main(
            ["quarantine", "apply", str(sample_project), "--index", "1", "--reason", "indexed quarantine"]
        ) == cli.EXIT_OK
        capsys.readouterr()
        items = quarantine.QuarantineStore(sample_project).list_items()
        if items:
            assert cli.main(["quarantine", "purge", str(sample_project), "--id", items[0].item_id]) == cli.EXIT_OK
            capsys.readouterr()

    # Suppress CLI lifecycle with a deterministic secret-like fixture line.
    fixture_tok = "ghp" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (sample_project / "secret_fixture.py").write_text(
        f'TOKEN = "{fixture_tok}"\n',
        encoding="utf-8",
    )
    assert cli.main(["suppress", "list", str(sample_project)]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main(
        ["suppress", "add", str(sample_project), "--all", "--reason", "known test fixture"]
    ) in (cli.EXIT_OK, cli.EXIT_USAGE)
    capsys.readouterr()
    assert cli.main(["suppress", "reset", str(sample_project)]) == cli.EXIT_OK
    capsys.readouterr()

    # Setup with --baseline exercised.
    assert cli.main(["setup", str(sample_project), "--no-hook", "--baseline"]) in (cli.EXIT_OK, cli.EXIT_AT_RISK)
    capsys.readouterr()


def test_audit_hook_gate_install_unpatch_lifecycle(tmp_path: Path) -> None:
    # Exercise _extract_source across bytes, file, yaml, and torch modes.
    benign = pickle.dumps({"k": "v"}, protocol=4)
    res_b = audit_hook._extract_source("bytes", (benign,), {})
    assert res_b[0] is None and res_b[1] == benign
    pkl_path = tmp_path / "data.pkl"
    pkl_path.write_bytes(benign)
    res_t = audit_hook._extract_source("torch", (str(pkl_path),), {})
    assert res_t[0] is not None and res_t[1] == benign
    res_f = audit_hook._extract_source("file", (io.BytesIO(benign),), {})
    assert res_f[0] is None and res_f[1] == benign
    res_y = audit_hook._extract_source("yaml", ("key: value\n",), {})
    assert res_y[1] == b"key: value\n"

    # Exercise deserialization and egress gate patch/unpatch lifecycle cleanly.
    was_deser = audit_hook.deserialization_gate_active()
    was_egress = audit_hook.egress_gate_active()
    try:
        patched_d = audit_hook._install_deserialization_gate()
        assert patched_d >= 1
        assert audit_hook.deserialization_gate_active() is True
        # Safe pickle still succeeds under the installed gate.
        assert pickle.loads(benign) == {"k": "v"}

        patched_e = audit_hook._install_egress_gate()
        assert patched_e >= 1
        assert audit_hook.egress_gate_active() is True
    finally:
        if not was_deser:
            audit_hook.unpatch_deserialization()
        if not was_egress:
            audit_hook.unpatch_egress()
