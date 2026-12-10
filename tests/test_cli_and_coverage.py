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
import zipfile
from pathlib import Path

import pytest

from tauhaulity import bench, cli
from tauhaulity.core.contracts import ScanContext, ScanOptions
from tauhaulity.core.platform_probe import detect_platform
from tauhaulity.core.policy import Policy
from tauhaulity.daemon import undo_store, watch
from tauhaulity.defense import containment
from tauhaulity.mcp import hud
from tauhaulity.pillars import p11_git
from tauhaulity.primitives import loader
from tauhaulity.runtime import audit_hook, monitoring
from tauhaulity.self_guard import manifest as sg_manifest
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
    ):
        rc = cli.main(argv)
        assert isinstance(rc, int)
        capsys.readouterr()

    # Exercise shield --watch with a real Python script file and verify EXIT_OK.
    shield_script = tmp_path / "echo_ok.py"
    shield_script.write_text("print('shield_ok')\n", encoding="utf-8")
    rc_shield = cli.main(["shield", "--watch", "--", str(shield_script)])
    assert rc_shield == cli.EXIT_OK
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

    # Quarantine CLI full lifecycle with an eligible malicious .pkl artifact outside excluded dirs.
    class _BadPkl:
        def __reduce__(self) -> tuple[object, tuple[str]]:
            return (eval, ("1+1",))

    bad_pkl = sample_project / "malicious_model.pkl"
    bad_pkl.write_bytes(pickle.dumps(_BadPkl(), protocol=4))

    assert cli.main(["quarantine", "list", str(sample_project)]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main(
        ["quarantine", "apply", str(sample_project), "--all", "--reason", "test dry run", "--dry-run"]
    ) == cli.EXIT_OK
    capsys.readouterr()
    assert bad_pkl.exists()

    rc_q = cli.main(["quarantine", "apply", str(sample_project), "--all", "--reason", "quarantine bad pkl"])
    assert rc_q == cli.EXIT_OK
    q_out = capsys.readouterr().out
    assert "malicious_model.pkl" in q_out
    assert not bad_pkl.exists()

    assert cli.main(["quarantine", "restore", str(sample_project), "--latest"]) == cli.EXIT_OK
    capsys.readouterr()
    assert bad_pkl.exists()

    assert cli.main(
        ["quarantine", "apply", str(sample_project), "--index", "1", "--reason", "indexed quarantine"]
    ) == cli.EXIT_OK
    capsys.readouterr()
    items = quarantine.QuarantineStore(sample_project).list_items()
    assert len(items) >= 1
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


def test_containment_subprocess_and_timeout(tmp_path: Path) -> None:
    pol = containment.ContainmentPolicy(timeout_s=5.0)
    env = containment._sanitized_env(pol, extra={"TAUHAULITY_TEST_TAG": "1"})
    assert env.get("TAUHAULITY_TEST_TAG") == "1"

    ok = containment.run_contained(
        [sys.executable, "-c", "print('contained_ok')"],
        cwd=tmp_path,
        policy=pol,
        extra_env={"TAUHAULITY_TEST_TAG": "1"},
    )
    assert ok.returncode == 0
    assert "contained_ok" in ok.stdout
    assert ok.timed_out is False

    short_pol = containment.ContainmentPolicy(timeout_s=0.4)
    timed = containment.run_contained(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        cwd=tmp_path,
        policy=short_pol,
    )
    assert timed.timed_out is True


def test_monitoring_tracer_and_mcp_hud(sample_project: Path) -> None:
    assert isinstance(monitoring.available(), bool)
    tracer = monitoring.MonitoringTracer()
    assert isinstance(tracer.available(), bool)
    st = tracer.self_test()
    assert isinstance(st, dict) and "available" in st
    if tracer.available():
        started = tracer.start()
        try:
            assert monitoring._tauhaulity_monitoring_probe(3, 4) == 7
            stats = tracer.stats()
            assert isinstance(stats, dict)
            funcs = tracer.functions()
            assert isinstance(funcs, (list, tuple, set, dict))
        finally:
            if started:
                tracer.stop()
        tracer.reset()

    hud._enable_vt_mode()
    banner = hud.render_status_banner(sample_project)
    assert isinstance(banner, str) and len(banner) > 0


def test_self_guard_manifest_boundaries(tmp_path: Path) -> None:
    # Duplicate JSON key rejection and helper validators.
    with pytest.raises(ValueError):
        sg_manifest._reject_duplicate_json_keys([("a", 1), ("a", 2)])
    assert sg_manifest._is_strict_int(42) is True
    assert sg_manifest._is_strict_int(True) is False
    assert sg_manifest._is_hex_digest("ab" * 64, 128) is True
    assert sg_manifest._is_hex_digest("zz" * 64, 128) is False
    assert sg_manifest._normalize_relpath("tauhaulity/cli.py") == "tauhaulity/cli.py"
    assert sg_manifest._normalize_relpath("a\\b.py") == "a/b.py"
    for bad_rel in ("../evil.py", "/etc/passwd", "a\x00b.py", ""):
        with pytest.raises(ValueError):
            sg_manifest._normalize_relpath(bad_rel)

    files = [("tauhaulity/__init__.py", b"__version__ = '0.6.0'\n"), ("tauhaulity/mod.py", b"X = 1\n")]
    raw_manifest = sg_manifest.build_canonical_manifest(files, version="0.6.0")
    file_map = dict(files)

    ok, errs, digest = sg_manifest.verify_manifest_payload(
        raw_manifest, lambda rel: file_map.get(rel), expected_version="0.6.0"
    )
    assert ok is True and not errs and len(digest) == 128

    # Corrupt JSON, wrong version, tampered file content, and missing file must all fail closed.
    bad_json_ok, _, _ = sg_manifest.verify_manifest_payload(b"{not-json", lambda rel: file_map.get(rel))
    assert bad_json_ok is False
    bad_ver_ok, _, _ = sg_manifest.verify_manifest_payload(
        raw_manifest, lambda rel: file_map.get(rel), expected_version="9.9.9"
    )
    assert bad_ver_ok is False
    tampered_map = dict(file_map)
    tampered_map["tauhaulity/mod.py"] = b"X = 999\n"
    bad_hash_ok, _, _ = sg_manifest.verify_manifest_payload(
        raw_manifest, lambda rel: tampered_map.get(rel), expected_version="0.6.0"
    )
    assert bad_hash_ok is False
    missing_ok, _, _ = sg_manifest.verify_manifest_payload(
        raw_manifest, lambda rel: None, expected_version="0.6.0"
    )
    assert missing_ok is False

    # Exercise filesystem reader and zip reader against temporary fixtures.
    pkg_dir = tmp_path / "pkg"
    (pkg_dir / "tauhaulity").mkdir(parents=True)
    for rel, content in files:
        (pkg_dir / rel).write_bytes(content)
    fs_reader, fs_list = sg_manifest._build_filesystem_reader(pkg_dir / "tauhaulity")
    assert fs_reader("tauhaulity/mod.py") == b"X = 1\n"
    fs_paths, fs_errs = fs_list()
    assert "tauhaulity/mod.py" in fs_paths and not fs_errs

    zip_path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for rel, content in files:
            zf.writestr(rel, content)
    zip_reader, zip_list, zip_err = sg_manifest._build_zip_reader(zip_path, "")
    assert zip_err is None
    assert zip_reader("tauhaulity/mod.py") == b"X = 1\n"
    zip_paths, zip_errs = zip_list()
    assert "tauhaulity/mod.py" in zip_paths and not zip_errs

    pkg_ok, mode, _, _ = sg_manifest.verify_package_manifest(strict=False)
    assert isinstance(pkg_ok, bool) and isinstance(mode, str)


def test_p11_git_helpers_and_pure_python_engine(sample_project: Path) -> None:
    sample_tok = "ghp" + "_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    redacted, count = p11_git._local_redact(f"token={sample_tok}")
    assert isinstance(redacted, str) and count >= 0
    red_detail, _ = p11_git._redact_detail(f"leaked {sample_tok}")
    assert isinstance(red_detail, str)
    sig = p11_git._sign("hello", sample_project)
    assert isinstance(sig, str) and len(sig) >= 32
    assert isinstance(p11_git._hook_label(True), str)
    assert isinstance(p11_git._hook_label(False), str)

    ctx = ScanContext(
        target=sample_project,
        platform=detect_platform(),
        policy=Policy(),
        options=ScanOptions(generate_repro=False, record_telemetry=False),
    )
    finding = p11_git.probe(ctx)
    assert finding.pillar == 11

    # Exercise pure-Python ShieldEngine fallback methods directly (cross-platform).
    eng = loader._emergency_engine(RuntimeError("forced pure-python fallback"))
    assert len(eng.sha256(b"tauhaulity")) == 32
    assert len(eng.sha512(b"tauhaulity")) == 64
    assert isinstance(eng.crc64(b"tauhaulity"), int)
    assert 0.0 <= eng.shannon(b"tauhaulity") <= 8.0
    gh = eng.gf128_hash(b"\x01" * 16, b"hello", b"aad")
    assert gh is None or len(gh) == 16
    okm = eng.hkdf_sha512(b"ikm", b"salt", b"info", 32)
    assert len(okm) == 32
    key = b"\x42" * 32
    nonce = b"\x24" * 24
    sealed = eng.xchacha20_poly1305_seal(key, nonce, b"secret message", b"aad")
    assert isinstance(sealed, (bytes, bytearray)) and len(sealed) == len(b"secret message") + 16
    pt = eng.xchacha20_poly1305_open(key, nonce, sealed, b"aad")
    assert pt == b"secret message"
    buf = bytearray(b"sensitive-key-material")
    assert isinstance(eng.secure_zero(buf), int)
    assert isinstance(eng.qpc(), int)
    assert isinstance(eng.has_native_circuit, bool)
    assert isinstance(eng.page_seal_status(), dict)
