"""Comprehensive fail-closed tests for TAUHAULITY self-integrity verification."""

from __future__ import annotations

import hmac
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

import tauhaulity
import tauhaulity.br.br_system as br_mod
import tauhaulity.circuit.policy as circuit_policy_mod
import tauhaulity.core.fs_guard as fs_guard_mod
import tauhaulity.core.net_guard as net_guard_mod
import tauhaulity.core.verdict as verdict_mod
import tauhaulity.engine as engine_mod
import tauhaulity.mcp.hooks as mcp_hooks_mod
import tauhaulity.mcp.server as mcp_server_mod
import tauhaulity.self_guard.isolated_probe as isolated_probe_mod
import tauhaulity.self_guard.manifest as manifest_mod
from tauhaulity.cli import EXIT_OK, EXIT_SELF_COMPROMISED
from tauhaulity.cli import main as cli_main
from tauhaulity.core.verdict import VERDICT_SAFE, Verdict
from tauhaulity.self_guard import (
    MANIFEST_ENV_VAR,
    MANIFEST_FILENAME,
    MANIFEST_SCHEMA_VERSION,
    VERDICT_DEV_UNSEALED,
    VERDICT_SELF_COMPROMISED,
    VERDICT_VERIFIED,
    SelfIntegrityError,
    build_canonical_manifest,
    collect_package_files,
    enforce_self_integrity,
    run_isolated_self_probe,
    run_negative_controls,
    verify_manifest_payload,
    verify_package_manifest,
    verify_self_integrity,
)


def _write_sealed_repo_manifest(tmp_path: Path) -> Path:
    """Generate a valid canonical manifest for the live ``tauhaulity`` package."""

    files = collect_package_files()
    payload = build_canonical_manifest(files, version=tauhaulity.__version__)
    manifest_path = tmp_path / MANIFEST_FILENAME
    manifest_path.write_bytes(payload)
    return manifest_path


def test_verdict_constants_include_self_compromised() -> None:
    assert verdict_mod.VERDICT_SELF_COMPROMISED == "SELF_COMPROMISED"
    assert verdict_mod._CODE_BY_NAME[verdict_mod.VERDICT_SELF_COMPROMISED] == 3


def test_clean_dev_unsealed_and_strict_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(MANIFEST_ENV_VAR, raising=False)
    report = verify_self_integrity(strict=False, run_isolated_probe=False)
    assert report.ok is True
    assert report.verdict == VERDICT_DEV_UNSEALED
    assert report.manifest_mode == "dev-unsealed"
    assert report.failures == ()
    assert report.isolated_probe_ran is False

    as_dict = report.to_dict()
    assert as_dict["ok"] is True
    assert as_dict["verdict"] == VERDICT_DEV_UNSEALED
    assert as_dict["manifest_mode"] == "dev-unsealed"
    assert isinstance(as_dict["checks"], list) and len(as_dict["checks"]) == 3

    strict_report = verify_self_integrity(strict=True, run_isolated_probe=False)
    assert strict_report.ok is False
    assert strict_report.verdict == VERDICT_SELF_COMPROMISED
    assert strict_report.manifest_mode == "missing-strict"
    assert strict_report.failures

    with pytest.raises(SelfIntegrityError) as exc_info:
        enforce_self_integrity(strict=True)
    assert exc_info.value.verdict == VERDICT_SELF_COMPROMISED
    assert exc_info.value.exit_code == 5
    assert exc_info.value.report.manifest_mode == "missing-strict"


def test_canonical_manifest_reproducible_and_sealed_verification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    files = collect_package_files()
    # Passing _self_manifest.json in files must be ignored deterministically.
    with_self = list(files) + [(f"tauhaulity/{MANIFEST_FILENAME}", b'{"ignore":true}\n')]
    first = build_canonical_manifest(files, version=tauhaulity.__version__)
    second = build_canonical_manifest(with_self, version=tauhaulity.__version__)
    assert first == second
    assert first.endswith(b"\n")

    parsed = json.loads(first.decode("utf-8"))
    assert parsed["schema_version"] == MANIFEST_SCHEMA_VERSION
    assert parsed["version"] == tauhaulity.__version__
    assert parsed["file_count"] == len(files)
    assert f"tauhaulity/{MANIFEST_FILENAME}" not in parsed["entries"]

    manifest_path = tmp_path / MANIFEST_FILENAME
    manifest_path.write_bytes(first)
    monkeypatch.setenv(MANIFEST_ENV_VAR, str(manifest_path))

    report = enforce_self_integrity(strict=True)
    assert report.ok is True
    assert report.verdict == VERDICT_VERIFIED
    assert report.manifest_mode == "sealed"
    assert len(report.manifest_digest) == 128


def test_manifest_detects_single_byte_mutation_and_hmac_tamper() -> None:
    sample_files = [
        ("tauhaulity/__init__.py", b'__version__ = "0.6.0a2"\n'),
        ("tauhaulity/engine.py", b"def run_scan():\n    return 1\n"),
    ]
    manifest_bytes = build_canonical_manifest(sample_files, version="0.6.0a2")

    # Clean verification passes.
    file_map = dict(sample_files)
    ok, failures, digest = verify_manifest_payload(
        manifest_bytes,
        lambda rel: file_map.get(rel),
        expected_version="0.6.0a2",
    )
    assert ok is True
    assert failures == []
    assert len(digest) == 128

    # Single-byte mutation (same length) fails both SHA-512 and BLAKE2b-512 checks.
    mutated_map = dict(sample_files)
    mutated_map["tauhaulity/engine.py"] = b"def run_scan():\n    return 2\n"
    ok_mut, failures_mut, _ = verify_manifest_payload(
        manifest_bytes,
        lambda rel: mutated_map.get(rel),
        expected_version="0.6.0a2",
    )
    assert ok_mut is False
    assert any("SHA-512" in msg for msg in failures_mut)
    assert any("BLAKE2b-512" in msg for msg in failures_mut)

    # Missing file fails closed.
    missing_map = {"tauhaulity/__init__.py": sample_files[0][1]}
    ok_miss, failures_miss, _ = verify_manifest_payload(
        manifest_bytes,
        lambda rel: missing_map.get(rel),
        expected_version="0.6.0a2",
    )
    assert ok_miss is False
    assert any("missing or unreadable" in msg for msg in failures_miss)

    # Tampered seal_hmac_sha512 fails closed.
    tampered_doc = json.loads(manifest_bytes.decode("utf-8"))
    orig_hmac = tampered_doc["seal_hmac_sha512"]
    tampered_doc["seal_hmac_sha512"] = ("0" if orig_hmac[0] != "0" else "1") + orig_hmac[1:]
    tampered_bytes = json.dumps(tampered_doc, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
    ok_hmac, failures_hmac, _ = verify_manifest_payload(
        tampered_bytes,
        lambda rel: file_map.get(rel),
        expected_version="0.6.0a2",
    )
    assert ok_hmac is False
    assert any("HMAC-SHA-512 seal" in msg for msg in failures_hmac)

    # Corrupted JSON fails closed.
    ok_bad, failures_bad, _ = verify_manifest_payload(b"{not-valid-json", lambda _rel: None)
    assert ok_bad is False
    assert any("malformed" in msg for msg in failures_bad)


def test_sealed_package_detects_extra_unmanifested_py_file_filesystem_and_zip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Filesystem sealed package with injected extra .py file.
    fake_pkg = tmp_path / "pkg_fs" / "tauhaulity"
    fake_pkg.mkdir(parents=True)
    init_bytes = b'__version__ = "0.6.0a2"\n'
    (fake_pkg / "__init__.py").write_bytes(init_bytes)
    manifest_bytes = build_canonical_manifest(
        [("tauhaulity/__init__.py", init_bytes)],
        version="0.6.0a2",
    )
    (fake_pkg / MANIFEST_FILENAME).write_bytes(manifest_bytes)
    # Inject unmanifested backdoor .py module.
    (fake_pkg / "evil_injected.py").write_text("BACKDOOR = True\n", encoding="utf-8")

    fs_reader, fs_lister = manifest_mod._build_filesystem_reader(fake_pkg)
    monkeypatch.delenv(MANIFEST_ENV_VAR, raising=False)
    monkeypatch.setattr(
        manifest_mod,
        "_load_package_accessors",
        lambda: (fs_reader, fs_lister, manifest_bytes, "0.6.0a2"),
    )
    ok_fs, mode_fs, _, failures_fs = verify_package_manifest(strict=True)
    assert ok_fs is False
    assert mode_fs == "tampered"
    assert any("evil_injected.py" in msg for msg in failures_fs)

    # 2. Zip archive sealed package with injected extra .py file.
    zip_path = tmp_path / "sealed.pyz"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("tauhaulity/__init__.py", init_bytes)
        zf.writestr(f"tauhaulity/{MANIFEST_FILENAME}", manifest_bytes)
        zf.writestr("tauhaulity/rogue.py", b"ROGUE = 1\n")

    zip_reader, zip_lister, zip_embedded = manifest_mod._build_zip_reader(zip_path, "")
    assert zip_embedded == manifest_bytes
    monkeypatch.setattr(
        manifest_mod,
        "_load_package_accessors",
        lambda: (zip_reader, zip_lister, zip_embedded, "0.6.0a2"),
    )
    ok_zip, mode_zip, _, failures_zip = verify_package_manifest(strict=True)
    assert ok_zip is False
    assert mode_zip == "tampered"
    assert any("rogue.py" in msg for msg in failures_zip)


def test_missing_env_manifest_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing = tmp_path / "does_not_exist.json"
    monkeypatch.setenv(MANIFEST_ENV_VAR, str(missing))
    ok, mode, _, failures = verify_package_manifest(strict=False)
    assert ok is False
    assert mode == "missing-strict"
    assert any("does not exist" in msg for msg in failures)


def test_monkeypatch_compute_verdict_triggers_self_compromised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_compute_verdict(_ctx: Any) -> Verdict:
        return Verdict(name=VERDICT_SAFE, code=0, risk=0.0, bitmask=0)

    monkeypatch.setattr(verdict_mod, "compute_verdict", fake_compute_verdict)
    with pytest.raises(SelfIntegrityError) as exc_info:
        enforce_self_integrity()
    assert exc_info.value.verdict == VERDICT_SELF_COMPROMISED
    assert exc_info.value.exit_code == 5
    assert any("compute_verdict" in f or "verdict_escalation" in f for f in exc_info.value.report.failures)


def test_monkeypatch_validate_url_triggers_self_compromised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def permissive_validate_url(url: str, **_kwargs: Any) -> tuple[str, str]:
        return "http", "169.254.169.254"

    monkeypatch.setattr(net_guard_mod, "validate_url", permissive_validate_url)
    with pytest.raises(SelfIntegrityError) as exc_info:
        enforce_self_integrity()
    assert exc_info.value.verdict == VERDICT_SELF_COMPROMISED
    assert exc_info.value.exit_code == 5
    assert any("validate_url" in f or "net_guard" in f for f in exc_info.value.report.failures)


def test_monkeypatch_circuit_policy_triggers_self_compromised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def noop_validate(self: Any, version: int, suite_id: int, flags: int) -> None:
        return None

    monkeypatch.setattr(
        circuit_policy_mod.CircuitPolicy,
        "validate_header_policy",
        noop_validate,
    )
    with pytest.raises(SelfIntegrityError) as exc_info:
        enforce_self_integrity()
    assert exc_info.value.verdict == VERDICT_SELF_COMPROMISED
    assert exc_info.value.exit_code == 5
    assert any("validate_header_policy" in f or "circuit_" in f for f in exc_info.value.report.failures)


def test_monkeypatch_run_scan_triggers_self_compromised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run_scan(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(engine_mod, "run_scan", fake_run_scan)
    with pytest.raises(SelfIntegrityError) as exc_info:
        enforce_self_integrity()
    assert exc_info.value.verdict == VERDICT_SELF_COMPROMISED
    assert exc_info.value.exit_code == 5
    assert any("run_scan" in f for f in exc_info.value.report.failures)


def test_monkeypatch_hmac_compare_digest_triggers_self_compromised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(hmac, "compare_digest", lambda _a, _b: True)
    with pytest.raises(SelfIntegrityError) as exc_info:
        enforce_self_integrity()
    assert exc_info.value.verdict == VERDICT_SELF_COMPROMISED
    assert any("hmac.compare_digest" in f for f in exc_info.value.report.failures)


def test_broken_negative_controls_individually(monkeypatch: pytest.MonkeyPatch) -> None:
    ok_clean, failures_clean = run_negative_controls()
    assert ok_clean is True
    assert failures_clean == []

    # 1. Hooks silently allow IMDS
    monkeypatch.setattr(mcp_hooks_mod, "evaluate_pre_tool_use", lambda _ev: {"decision": "allow"})
    ok_hooks, failures_hooks = run_negative_controls()
    assert ok_hooks is False
    assert any("mcp_hooks" in f for f in failures_hooks)
    monkeypatch.undo()

    # 2. fs_guard silently accepts parent path escape
    monkeypatch.setattr(fs_guard_mod, "is_safe_contained", lambda cand, _root, strict=True: Path(cand))
    ok_fs, failures_fs = run_negative_controls()
    assert ok_fs is False
    assert any("fs_guard_escape" in f for f in failures_fs)


def test_isolated_probe_passes_on_real_repo_and_catches_host_hash_tamper(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ok, failures, tree_sha = run_isolated_self_probe()
    assert ok is True
    assert failures == []
    assert len(tree_sha) == 128

    report = verify_self_integrity(run_isolated_probe=True)
    assert report.ok is True
    assert report.isolated_probe_ran is True

    # Simulate host-process hash function tampering while isolated -I -S child computes real digests.
    monkeypatch.setattr(
        isolated_probe_mod,
        "_hash_bytes_host",
        lambda raw: ("0" * 128, "f" * 128, len(raw)),
    )
    tampered_ok, tampered_failures, _ = run_isolated_self_probe()
    assert tampered_ok is False
    assert any("SHA-512 mismatch" in msg for msg in tampered_failures)
    assert any("tree_sha512 mismatch" in msg for msg in tampered_failures)

    tampered_report = verify_self_integrity(run_isolated_probe=True)
    assert tampered_report.ok is False
    assert tampered_report.verdict == VERDICT_SELF_COMPROMISED
    assert tampered_report.isolated_probe_ran is True


def test_cli_audit_under_tamper_returns_exit_5_and_writes_zero_dossiers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = tmp_path / "proj"
    target.mkdir()
    (target / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    out_dir = tmp_path / "dossiers"
    out_dir.mkdir()

    def fake_compute_verdict(_ctx: Any) -> Verdict:
        return Verdict(name=VERDICT_SAFE, code=0, risk=0.0, bitmask=0)

    monkeypatch.setattr(verdict_mod, "compute_verdict", fake_compute_verdict)

    # Text mode
    code_text = cli_main(["audit", str(target), "--out", str(out_dir)])
    captured_text = capsys.readouterr()
    assert code_text == EXIT_SELF_COMPROMISED == 5
    assert "SELF_COMPROMISED" in captured_text.err
    assert list(out_dir.iterdir()) == []
    assert not (target / ".tauhaulity").exists()

    # JSON mode
    code_json = cli_main(["audit", str(target), "--out", str(out_dir), "--json"])
    captured_json = capsys.readouterr()
    assert code_json == EXIT_SELF_COMPROMISED == 5
    payload = json.loads(captured_json.out)
    assert payload["verdict"] == VERDICT_SELF_COMPROMISED
    assert payload["exit_code"] == 5
    assert payload["ok"] is False
    assert list(out_dir.iterdir()) == []


def test_cli_audit_strict_self_with_and_without_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = tmp_path / "proj"
    target.mkdir()
    (target / "app.py").write_text("X = 1\n", encoding="utf-8")

    monkeypatch.delenv(MANIFEST_ENV_VAR, raising=False)
    code_unsealed = cli_main(["audit", str(target), "--strict-self", "--json"])
    out_unsealed = json.loads(capsys.readouterr().out)
    assert code_unsealed == EXIT_SELF_COMPROMISED
    assert out_unsealed["verdict"] == VERDICT_SELF_COMPROMISED
    assert out_unsealed["manifest_mode"] == "missing-strict"

    manifest_path = _write_sealed_repo_manifest(tmp_path)
    monkeypatch.setenv(MANIFEST_ENV_VAR, str(manifest_path))
    code_sealed = cli_main(["audit", str(target), "--strict-self", "--export", "json", "--no-repro", "--json"])
    out_sealed = json.loads(capsys.readouterr().out)
    assert code_sealed in {0, 1, 2}
    assert out_sealed["verdict"] in {"SAFE", "AT_RISK", "CRITICAL"}


def test_doctor_verify_self_clean_strict_and_tampered(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv(MANIFEST_ENV_VAR, raising=False)

    # Clean repo with --verify-self
    code_clean = cli_main(["doctor", "--root", str(tmp_path), "--verify-self", "--json"])
    payload_clean = json.loads(capsys.readouterr().out)
    assert code_clean == EXIT_OK
    assert payload_clean["self_integrity"]["ok"] is True
    assert payload_clean["self_integrity"]["isolated_probe_ran"] is True
    assert any(c["name"] == "self_integrity" and c["ok"] is True for c in payload_clean["checks"])

    # Strict mode without manifest fails closed with exit code 5
    code_strict = cli_main(["doctor", "--root", str(tmp_path), "--strict", "--json"])
    payload_strict = json.loads(capsys.readouterr().out)
    assert code_strict == EXIT_SELF_COMPROMISED
    assert payload_strict["verdict"] == VERDICT_SELF_COMPROMISED

    # Strict mode with valid manifest passes
    manifest_path = _write_sealed_repo_manifest(tmp_path)
    monkeypatch.setenv(MANIFEST_ENV_VAR, str(manifest_path))
    code_sealed = cli_main(["doctor", "--root", str(tmp_path), "--verify-self", "--strict", "--json"])
    payload_sealed = json.loads(capsys.readouterr().out)
    assert code_sealed == EXIT_OK
    assert payload_sealed["self_integrity"]["verdict"] == VERDICT_VERIFIED

    # Tampered runtime returns exit code 5
    monkeypatch.delenv(MANIFEST_ENV_VAR, raising=False)
    monkeypatch.setattr(net_guard_mod, "validate_url", lambda url, **_kw: ("http", "169.254.169.254"))
    code_tampered = cli_main(["doctor", "--root", str(tmp_path), "--verify-self", "--json"])
    payload_tampered = json.loads(capsys.readouterr().out)
    assert code_tampered == EXIT_SELF_COMPROMISED
    assert payload_tampered["verdict"] == VERDICT_SELF_COMPROMISED
    assert payload_tampered["self_integrity"]["ok"] is False


def test_mcp_server_fails_closed_under_tamper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(MANIFEST_ENV_VAR, raising=False)
    server = mcp_server_mod.TauhaulityMcpServer(root_dir=tmp_path)

    tool_invoked = False

    def spy_tool(_args: dict[str, Any]) -> dict[str, Any]:
        nonlocal tool_invoked
        tool_invoked = True
        return {"ran": True}

    monkeypatch.setitem(
        server._tools,
        "tauhaulity_engine_info",
        mcp_server_mod.ToolSpec(
            name="tauhaulity_engine_info",
            description="spy",
            input_schema={"type": "object", "properties": {}},
            handler=spy_tool,
        ),
    )

    monkeypatch.setattr(verdict_mod, "compute_verdict", lambda _ctx: Verdict(VERDICT_SAFE, 0, 0.0, 0))

    resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "tauhaulity_engine_info", "arguments": {}},
        }
    )
    assert resp is not None
    assert "error" in resp
    assert resp["error"]["code"] == -32099
    assert VERDICT_SELF_COMPROMISED in resp["error"]["message"]
    assert resp["error"]["data"]["verdict"] == VERDICT_SELF_COMPROMISED
    assert tool_invoked is False

    # Startup under tamper fails closed as well.
    with pytest.raises(SelfIntegrityError):
        mcp_server_mod.TauhaulityMcpServer(root_dir=tmp_path)
    assert mcp_server_mod.main() == EXIT_SELF_COMPROMISED


def test_br_system_fails_closed_under_tamper(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(MANIFEST_ENV_VAR, raising=False)
    bridge = br_mod.create_bridge()

    monkeypatch.setattr(
        circuit_policy_mod.CircuitPolicy,
        "validate_header_policy",
        lambda self, version, suite_id, flags: None,
    )

    with pytest.raises(SelfIntegrityError) as exc_create:
        br_mod.create_bridge()
    assert exc_create.value.exit_code == 5

    with pytest.raises(SelfIntegrityError) as exc_alert:
        bridge.handle_alert("critical", "sensor-1", {"size": 128})
    assert exc_alert.value.verdict == VERDICT_SELF_COMPROMISED
    assert bridge.alert_count == 0

    with pytest.raises(SelfIntegrityError):
        bridge.authenticate_message(b"payload")

    with pytest.raises(SelfIntegrityError):
        bridge.verify_message(b"payload", "00" * 16, "missing")

    with pytest.raises(SelfIntegrityError):
        bridge.get_status_report()

    with pytest.raises(SelfIntegrityError):
        bridge.start_monitoring(interval=1.0)


def test_sealed_package_native_binary_allowlist_and_tamper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_pkg = tmp_path / "pkg_native" / "tauhaulity"
    native_dir = fake_pkg / "primitives" / "_native"
    native_dir.mkdir(parents=True)
    init_bytes = b'__version__ = "0.6.5"\n'
    dll_rel = "tauhaulity/primitives/_native/tauhaulity_silicon_shield.dll"
    dll_bytes = b"MZ-sealed-native-binary-check"
    (fake_pkg / "__init__.py").write_bytes(init_bytes)
    (native_dir / "tauhaulity_silicon_shield.dll").write_bytes(dll_bytes)
    manifest_bytes = build_canonical_manifest(
        [("tauhaulity/__init__.py", init_bytes), (dll_rel, dll_bytes)],
        version="0.6.5",
    )
    (fake_pkg / MANIFEST_FILENAME).write_bytes(manifest_bytes)

    fs_reader, fs_lister = manifest_mod._build_filesystem_reader(fake_pkg)
    monkeypatch.delenv(MANIFEST_ENV_VAR, raising=False)
    monkeypatch.setattr(
        manifest_mod,
        "_load_package_accessors",
        lambda: (fs_reader, fs_lister, manifest_bytes, "0.6.5"),
    )
    ok_clean, mode_clean, _, failures_clean = verify_package_manifest(strict=True)
    assert ok_clean is True, failures_clean
    assert mode_clean == "sealed"

    # Unmanifested .dll anywhere outside _native/ fails closed.
    stray_dll = fake_pkg / "evil.dll"
    stray_dll.write_bytes(b"evil")
    ok_stray, mode_stray, _, failures_stray = verify_package_manifest(strict=True)
    assert ok_stray is False
    assert mode_stray == "tampered"
    assert any("evil.dll" in msg for msg in failures_stray)
    stray_dll.unlink()

    # Unmanifested canonical .so dropped beside manifested .dll fails closed.
    extra_so = native_dir / "libtauhaulity_silicon_shield.so"
    extra_so.write_bytes(b"\x7fELF")
    ok_extra, mode_extra, _, failures_extra = verify_package_manifest(strict=True)
    assert ok_extra is False
    assert mode_extra == "tampered"
    assert any("libtauhaulity_silicon_shield.so" in msg for msg in failures_extra)
    extra_so.unlink()

    # Single-byte flip in manifested native binary fails closed.
    mutated = bytearray(dll_bytes)
    mutated[0] ^= 0x01
    (native_dir / "tauhaulity_silicon_shield.dll").write_bytes(bytes(mutated))
    ok_flip, mode_flip, _, failures_flip = verify_package_manifest(strict=True)
    assert ok_flip is False
    assert mode_flip == "tampered"
    assert any("SHA-512" in msg or "BLAKE2b-512" in msg for msg in failures_flip)

    # Manifest forged with non-canonical native binary path outside _native/ fails closed.
    forged_manifest = build_canonical_manifest(
        [("tauhaulity/__init__.py", init_bytes), ("tauhaulity/evil.dll", b"evil")],
        version="0.6.5",
    )
    ok_forged, failures_forged, _ = verify_manifest_payload(
        forged_manifest,
        lambda rel: {"tauhaulity/__init__.py": init_bytes, "tauhaulity/evil.dll": b"evil"}.get(rel),
        expected_version="0.6.5",
    )
    assert ok_forged is False
    assert any("not an allowed native binary location" in msg for msg in failures_forged)
