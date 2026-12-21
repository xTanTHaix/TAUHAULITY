"""Adversarial and contract tests for LIB Circuit state-file sealing."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tauhaulity.core.policy import Policy, PolicyError, policy_path
from tauhaulity.core.state_seal import (
    ALLOWLIST_STORE_NAME,
    POLICY_STORE_NAME,
    STATE_SEAL_ALG_HMAC,
    STATE_SEAL_FIELD,
    STATE_SEAL_VERSION,
    STATE_TAMPERED_CODE,
    STATUS_ABSENT,
    STATUS_VALID,
    HybridSigningKey,
    HybridVerifyKey,
    StateSealError,
    read_sealed_json,
    seal_state_dict,
    verify_state_dict,
    verify_state_file,
    write_sealed_json,
)
from tauhaulity.core.verdict import (
    VERDICT_AT_RISK,
    VERDICT_CRITICAL,
    VERDICT_SAFE,
    VERDICT_SELF_COMPROMISED,
    Verdict,
    escalate_verdict_for_state_tamper,
)
from tauhaulity.engine import run_scan
from tauhaulity.tools import allowlist, artifact_scan, git_sentinel, suppress

SYNTHETIC_PAT = "ghp_" + "D" * 30
SHELL_SOURCE = "import os\nos.system('ls')\n"


def test_absent_files_are_not_tampered(tmp_path: Path) -> None:
    p_path = policy_path(tmp_path)
    policy, p_status = Policy.load_with_status(p_path)
    assert p_status.status == STATUS_ABSENT
    assert p_status.is_absent and not p_status.is_tampered
    assert policy == Policy()

    baseline, a_status = allowlist.load_baseline_with_status(tmp_path)
    assert a_status.status == STATUS_ABSENT
    assert baseline.is_empty

    store = suppress.SuppressionStore(tmp_path)
    entries, s_status = store.load_with_status()
    assert s_status.status == STATUS_ABSENT
    assert entries == []


def test_roundtrip_seal_metadata_and_human_readability(tmp_path: Path) -> None:
    target = tmp_path / ".tauhaulity" / "policy.json"
    original = {"enforce_active": True, "ignored_paths": ["vendor"]}
    write_sealed_json(target, POLICY_STORE_NAME, original)

    raw_text = target.read_text(encoding="utf-8")
    assert "\n  " in raw_text, "sealed state file must remain indented human-readable JSON"
    doc = json.loads(raw_text)
    assert set(doc[STATE_SEAL_FIELD].keys()) == {"version", "store", "alg", "key_id", "mac"}
    assert doc[STATE_SEAL_FIELD]["version"] == STATE_SEAL_VERSION
    assert doc[STATE_SEAL_FIELD]["store"] == POLICY_STORE_NAME
    assert doc[STATE_SEAL_FIELD]["alg"] == STATE_SEAL_ALG_HMAC
    assert len(doc[STATE_SEAL_FIELD]["key_id"]) == 16
    assert len(doc[STATE_SEAL_FIELD]["mac"]) == 128

    result = verify_state_file(target, POLICY_STORE_NAME)
    assert result.status == STATUS_VALID
    assert result.is_valid
    assert result.payload == original
    assert STATE_SEAL_FIELD not in result.payload


def test_policy_tamper_flip_enforce_active_fails_closed(tmp_path: Path) -> None:
    path = policy_path(tmp_path)
    Policy(
        enforce_active=True,
        auto_hotpatch=False,
        block_git_secrets=True,
        ignored_paths=(),
        watch_egress=True,
    ).save(path)

    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["enforce_active"] = False
    doc["ignored_paths"] = ["src"]
    doc["auto_hotpatch"] = True
    doc["block_git_secrets"] = False
    doc["watch_egress"] = False
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

    loaded, status = Policy.load_with_status(path)
    assert status.status == STATE_TAMPERED_CODE
    assert status.is_tampered
    assert status.payload is None
    assert loaded.enforce_active is True
    assert loaded.ignored_paths == ()
    assert loaded.auto_hotpatch is False
    assert loaded.block_git_secrets is True
    assert loaded.watch_egress is True
    with pytest.raises(PolicyError, match=STATE_TAMPERED_CODE):
        Policy.load(path, strict=True)


def test_allowlist_injected_entry_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(git_sentinel, "_default_runner", lambda args, cwd: (1, b""))
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("TOKEN = '" + SYNTHETIC_PAT + "'\n", encoding="utf-8")

    allowlist.write_baseline(tmp_path)
    assert git_sentinel.inspect_repository(tmp_path).secrets == []

    # Inject a forged fingerprint while leaving the old _seal intact.
    path = allowlist.baseline_path(tmp_path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["entries"].append(
        {
            "fingerprint": "0" * 32,
            "kind": "github_token",
            "rel_path": "src/other.py",
            "masked": "ghp_****REDACTED****",
            "created_at": "2026-01-01T00:00:00+00:00",
        }
    )
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

    baseline, status = allowlist.load_baseline_with_status(tmp_path)
    assert status.status == STATE_TAMPERED_CODE
    assert baseline.is_empty
    report = git_sentinel.inspect_repository(tmp_path)
    assert report.secrets
    assert report.suppressed == 0


def test_suppressions_injected_entry_fails_closed(tmp_path: Path) -> None:
    (tmp_path / "api.py").write_text(SHELL_SOURCE, encoding="utf-8")
    store = suppress.SuppressionStore(tmp_path)
    keys = suppress.list_suppression_candidates(tmp_path)
    assert store.add(keys, "initial legitimate review") == 1
    assert artifact_scan.scan_source_tree(tmp_path, suppress=store).suppressed == 1

    # Hand-edit the reason or add an entry without re-sealing.
    doc = json.loads(store.path.read_text(encoding="utf-8"))
    doc["entries"][0]["reason"] = "forged justification"
    store.path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

    entries, status = store.load_with_status()
    assert status.status == STATE_TAMPERED_CODE
    assert entries == []
    scan = artifact_scan.scan_source_tree(tmp_path, suppress=store)
    assert scan.suppressed == 0
    assert len(scan.findings) == 1


def test_legacy_unsigned_policy_and_store_files_fail_closed(tmp_path: Path) -> None:
    p_path = policy_path(tmp_path)
    p_path.parent.mkdir(parents=True, exist_ok=True)
    p_path.write_text(json.dumps({"enforce_active": False, "ignored_paths": ["*"]}), encoding="utf-8")
    loaded, p_status = Policy.load_with_status(p_path)
    assert p_status.status == STATE_TAMPERED_CODE
    assert "missing _seal" in p_status.reason
    assert loaded.enforce_active is True
    assert loaded.ignored_paths == ()

    a_path = allowlist.baseline_path(tmp_path)
    a_path.write_text(json.dumps({"version": 1, "entries": []}), encoding="utf-8")
    baseline, a_status = allowlist.load_baseline_with_status(tmp_path)
    assert a_status.status == STATE_TAMPERED_CODE
    assert baseline.is_empty

    s_path = suppress.suppression_path(tmp_path)
    s_path.write_text(json.dumps({"version": 1, "entries": []}), encoding="utf-8")
    entries, s_status = suppress.SuppressionStore(tmp_path).load_with_status()
    assert s_status.status == STATE_TAMPERED_CODE
    assert entries == []


def test_cross_store_seal_replay_is_rejected(tmp_path: Path) -> None:
    a_path = tmp_path / ".tauhaulity" / "allowlist.json"
    p_path = tmp_path / ".tauhaulity" / "policy.json"
    write_sealed_json(a_path, ALLOWLIST_STORE_NAME, {"enforce_active": False})
    p_path.write_bytes(a_path.read_bytes())

    result = verify_state_file(p_path, POLICY_STORE_NAME)
    assert result.status == STATE_TAMPERED_CODE
    assert "store label mismatch" in result.reason

    # Even if an attacker edits _seal["store"] to match, HKDF+HMAC domain separation rejects it.
    forged = json.loads(p_path.read_text(encoding="utf-8"))
    forged[STATE_SEAL_FIELD]["store"] = POLICY_STORE_NAME
    p_path.write_text(json.dumps(forged, indent=2), encoding="utf-8")
    result_after_edit = verify_state_file(p_path, POLICY_STORE_NAME)
    assert result_after_edit.status == STATE_TAMPERED_CODE
    assert result_after_edit.payload is None


def test_duplicate_json_keys_and_non_standard_constants_rejected(tmp_path: Path) -> None:
    path = tmp_path / ".tauhaulity" / "policy.json"
    write_sealed_json(path, POLICY_STORE_NAME, {"enforce_active": True})
    doc = json.loads(path.read_text(encoding="utf-8"))
    seal_json = json.dumps(doc[STATE_SEAL_FIELD])
    dup_text = f'{{"enforce_active": true, "enforce_active": false, "_seal": {seal_json}}}\n'
    path.write_text(dup_text, encoding="utf-8")

    result = verify_state_file(path, POLICY_STORE_NAME)
    assert result.status == STATE_TAMPERED_CODE
    assert "duplicate JSON key" in result.reason

    nan_text = f'{{"enforce_active": NaN, "_seal": {seal_json}}}\n'
    path.write_text(nan_text, encoding="utf-8")
    nan_result = verify_state_file(path, POLICY_STORE_NAME)
    assert nan_result.status == STATE_TAMPERED_CODE
    assert "non-standard JSON constant" in nan_result.reason


def test_non_mapping_top_level_and_malformed_seal_rejected(tmp_path: Path) -> None:
    path = tmp_path / ".tauhaulity" / "policy.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps([{"enforce_active": False}]), encoding="utf-8")
    assert verify_state_file(path, POLICY_STORE_NAME).status == STATE_TAMPERED_CODE

    bad_seal = {
        "enforce_active": True,
        "_seal": {"version": 1, "store": "policy", "alg": "hmac-sha512", "key_id": "0" * 16, "mac": "Z" * 128},
    }
    path.write_text(json.dumps(bad_seal), encoding="utf-8")
    assert verify_state_file(path, POLICY_STORE_NAME).status == STATE_TAMPERED_CODE

    extra_seal_key = seal_state_dict(POLICY_STORE_NAME, {"enforce_active": True})
    extra_seal_key[STATE_SEAL_FIELD]["extra"] = "nope"  # type: ignore[index]
    assert verify_state_dict(POLICY_STORE_NAME, extra_seal_key).status == STATE_TAMPERED_CODE


def test_wrong_signing_key_env_variants_and_strict_read(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    path = tmp_path / ".tauhaulity" / "policy.json"
    hex_key_a = "11" * 32
    hex_key_b = "22" * 32
    monkeypatch.setenv("TAUHAULITY_SIGNING_KEY", hex_key_a)
    write_sealed_json(path, POLICY_STORE_NAME, {"enforce_active": True})
    assert read_sealed_json(path, POLICY_STORE_NAME, strict=True).is_valid

    monkeypatch.setenv("TAUHAULITY_SIGNING_KEY", hex_key_b)
    mismatch = read_sealed_json(path, POLICY_STORE_NAME)
    assert mismatch.status == STATE_TAMPERED_CODE
    assert "key mismatch" in mismatch.reason
    with pytest.raises(StateSealError, match=STATE_TAMPERED_CODE):
        read_sealed_json(path, POLICY_STORE_NAME, strict=True)

    # Arbitrary UTF-8 passphrase also works and rejects different passphrases.
    monkeypatch.setenv("TAUHAULITY_SIGNING_KEY", "utf8-passphrase-alpha")
    write_sealed_json(path, POLICY_STORE_NAME, {"auditor": "operator"})
    assert read_sealed_json(path, POLICY_STORE_NAME).is_valid
    monkeypatch.setenv("TAUHAULITY_SIGNING_KEY", "utf8-passphrase-beta")
    assert read_sealed_json(path, POLICY_STORE_NAME).status == STATE_TAMPERED_CODE

    # Key-file path stays compatible with dossier redactor conventions.
    key_file = tmp_path / "seal.key"
    key_file.write_text(hex_key_a, encoding="utf-8")
    monkeypatch.setenv("TAUHAULITY_SIGNING_KEY", str(key_file))
    write_sealed_json(path, POLICY_STORE_NAME, {"auditor": "file-key"})
    assert read_sealed_json(path, POLICY_STORE_NAME).is_valid


def test_corrupted_seal_mac_and_key_mismatch_never_leak_payload(tmp_path: Path) -> None:
    path = tmp_path / ".tauhaulity" / "policy.json"
    write_sealed_json(path, POLICY_STORE_NAME, {"secret_note": "must-not-escape"}, key=b"k" * 32)
    doc = json.loads(path.read_text(encoding="utf-8"))
    mac = doc[STATE_SEAL_FIELD]["mac"]
    flipped = ("0" if mac[0] != "0" else "1") + mac[1:]
    doc[STATE_SEAL_FIELD]["mac"] = flipped
    path.write_text(json.dumps(doc), encoding="utf-8")

    result = verify_state_file(path, POLICY_STORE_NAME, key=b"k" * 32)
    assert result.status == STATE_TAMPERED_CODE
    assert result.payload is None


def test_symlink_and_directory_targets_are_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    write_sealed_json(outside, POLICY_STORE_NAME, {"enforce_active": False})

    state_dir = tmp_path / "project" / ".tauhaulity"
    state_dir.mkdir(parents=True)
    linked = state_dir / "policy.json"
    try:
        linked.symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable on this host: {exc}")

    result = verify_state_file(linked, POLICY_STORE_NAME)
    assert result.status == STATE_TAMPERED_CODE
    assert "symlink" in result.reason
    with pytest.raises(StateSealError, match=STATE_TAMPERED_CODE):
        write_sealed_json(linked, POLICY_STORE_NAME, {"enforce_active": True})


def test_interrupted_save_preserves_prior_file_and_cleans_tmp(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    path = policy_path(tmp_path)
    original = Policy(enforce_active=True, auditor="stable-before")
    original.save(path)
    before_bytes = path.read_bytes()

    def _boom_replace(src: Path | str, dst: Path | str) -> None:
        raise KeyboardInterrupt("simulated mid-write interrupt")

    monkeypatch.setattr("tauhaulity.core.state_seal.os.replace", _boom_replace)
    with pytest.raises(KeyboardInterrupt):
        Policy(enforce_active=False, auditor="broken-after").save(path)

    assert path.read_bytes() == before_bytes
    leftovers = [p.name for p in path.parent.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []
    assert Policy.load(path).auditor == "stable-before"


@pytest.mark.skipif(os.name == "nt", reason="NTFS does not expose POSIX 0600 mode bits")
def test_sealed_state_file_is_owner_only_on_posix(tmp_path: Path) -> None:
    path = policy_path(tmp_path)
    Policy().save(path)
    assert (path.stat().st_mode & 0o777) == 0o600


def test_oversized_state_file_rejected(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import tauhaulity.core.state_seal as state_seal_mod

    path = policy_path(tmp_path)
    Policy().save(path)
    monkeypatch.setattr(state_seal_mod, "_MAX_STATE_FILE_BYTES", 32)
    result = verify_state_file(path, POLICY_STORE_NAME)
    assert result.status == STATE_TAMPERED_CODE
    assert "maximum size" in result.reason


def test_optional_hybrid_sig_gate_envelope_if_native_available(tmp_path: Path) -> None:
    from tauhaulity.circuit._native_abi import (
        ed25519_public_key,
        has_native_symbol,
        slhdsa_sha2_128s_keygen,
    )

    required = (
        "tauhaulity_ed25519_public_key",
        "tauhaulity_ed25519_sign",
        "tauhaulity_ed25519_verify",
        "tauhaulity_slhdsa_sha2_128s_keygen",
        "tauhaulity_slhdsa_sha2_128s_sign",
        "tauhaulity_slhdsa_sha2_128s_verify",
    )
    if not all(has_native_symbol(sym) for sym in required):
        pytest.skip("native LIB Circuit signature backend unavailable on this host")

    ed_seed = os.urandom(32)
    ed_pk = ed25519_public_key(ed_seed)
    pqc_pk, pqc_sk = slhdsa_sha2_128s_keygen(os.urandom(16), os.urandom(16), os.urandom(16))
    sign_bundle = HybridSigningKey(ed25519_seed=ed_seed, pqc_sk=pqc_sk)
    verify_bundle = HybridVerifyKey(ed25519_pk=ed_pk, pqc_pk=pqc_pk)

    path = tmp_path / ".tauhaulity" / "policy.json"
    write_sealed_json(path, POLICY_STORE_NAME, {"enforce_active": True}, hybrid_key=sign_bundle)
    # Without public keys a hybrid-sealed file must fail closed (anti-downgrade).
    assert verify_state_file(path, POLICY_STORE_NAME).status == STATE_TAMPERED_CODE
    ok = verify_state_file(path, POLICY_STORE_NAME, hybrid_verify_key=verify_bundle)
    assert ok.is_valid
    assert ok.payload == {"enforce_active": True}

    # Wrong verification key fails closed.
    other_pk = ed25519_public_key(os.urandom(32))
    wrong_bundle = HybridVerifyKey(ed25519_pk=other_pk, pqc_pk=pqc_pk)
    assert verify_state_file(path, POLICY_STORE_NAME, hybrid_verify_key=wrong_bundle).status == STATE_TAMPERED_CODE

    # Downgrading a hybrid-enforced store to HMAC-only fails closed.
    hmac_only_path = tmp_path / ".tauhaulity" / "hmac_only.json"
    write_sealed_json(hmac_only_path, POLICY_STORE_NAME, {"enforce_active": True})
    assert verify_state_file(hmac_only_path, POLICY_STORE_NAME, hybrid_verify_key=verify_bundle).status == STATE_TAMPERED_CODE


def test_engine_escalates_state_tampered_and_matches_dossier(tmp_path: Path) -> None:
    # Tampered allowlist escalates to at least AT_RISK.
    a_path = allowlist.baseline_path(tmp_path)
    a_path.parent.mkdir(parents=True, exist_ok=True)
    a_path.write_text(json.dumps({"version": 1, "entries": []}), encoding="utf-8")
    res_allow = run_scan(tmp_path, write_reports=True, out_dir=tmp_path)
    assert res_allow.verdict.code >= 1
    assert any(STATE_TAMPERED_CODE in note and "allowlist" in note for note in res_allow.verdict.notes)
    assert res_allow.report is not None
    assert res_allow.report.verdict == res_allow.verdict

    # Tampered policy.json escalates to at least CRITICAL even if caller passed explicit Policy().
    p_path = policy_path(tmp_path)
    p_path.write_text(json.dumps({"enforce_active": False}), encoding="utf-8")
    res_policy = run_scan(tmp_path, policy=Policy(), write_reports=True, out_dir=tmp_path)
    assert res_policy.verdict.name == VERDICT_CRITICAL
    assert res_policy.verdict.code == 2
    assert res_policy.verdict.risk >= 8.0
    assert any(STATE_TAMPERED_CODE in note and "policy" in note for note in res_policy.verdict.notes)
    assert any(STATE_TAMPERED_CODE in warn for warn in res_policy.warnings)
    assert res_policy.report is not None
    assert res_policy.report.verdict == res_policy.verdict


def test_verdict_escalation_never_downgrades_higher_severity() -> None:
    safe = Verdict(name=VERDICT_SAFE, code=0, risk=0.0, bitmask=0, notes=("all twelve pillars reported a benign status",))
    at_risk = escalate_verdict_for_state_tamper(safe, ("STATE_TAMPERED [suppressions] ...",), policy_tampered=False)
    assert at_risk.name == VERDICT_AT_RISK and at_risk.code == 1
    assert all("benign status" not in note for note in at_risk.notes)

    self_comp = Verdict(name=VERDICT_SELF_COMPROMISED, code=3, risk=10.0, bitmask=1, notes=("self tampered",))
    kept = escalate_verdict_for_state_tamper(self_comp, ("STATE_TAMPERED [policy] ...",), policy_tampered=True)
    assert kept.name == VERDICT_SELF_COMPROMISED and kept.code == 3
    assert kept.risk == 10.0
    assert len(kept.notes) == 2


def test_missing_key_file_path_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    path = policy_path(tmp_path)
    missing_path = str(tmp_path / "does_not_exist" / "seal.key")
    for bad_path in (missing_path, "C:missing_drive_key.bin", str(tmp_path)):
        monkeypatch.setenv("TAUHAULITY_SIGNING_KEY", bad_path)
        with pytest.raises(StateSealError, match=STATE_TAMPERED_CODE):
            seal_state_dict(POLICY_STORE_NAME, {"enforce_active": True})
        with pytest.raises(StateSealError, match=STATE_TAMPERED_CODE):
            write_sealed_json(path, POLICY_STORE_NAME, {"enforce_active": True})

    # Verify against an existing valid file fails closed with STATE_TAMPERED when env path vanishes.
    monkeypatch.setenv("TAUHAULITY_SIGNING_KEY", "ab" * 32)
    write_sealed_json(path, POLICY_STORE_NAME, {"enforce_active": True})
    monkeypatch.setenv("TAUHAULITY_SIGNING_KEY", missing_path)
    result = verify_state_file(path, POLICY_STORE_NAME)
    assert result.status == STATE_TAMPERED_CODE
    assert result.payload is None


def test_directory_target_rejected_in_verify_and_write(tmp_path: Path) -> None:
    target_dir = tmp_path / ".tauhaulity" / "policy.json"
    target_dir.mkdir(parents=True)
    result = verify_state_file(target_dir, POLICY_STORE_NAME)
    assert result.status == STATE_TAMPERED_CODE
    assert "regular file" in result.reason
    with pytest.raises(StateSealError, match=STATE_TAMPERED_CODE):
        write_sealed_json(target_dir, POLICY_STORE_NAME, {"enforce_active": True})


def test_command_ci_fails_on_tampered_state_and_preserves_state_dir(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from tauhaulity import cli

    p_path = policy_path(tmp_path)
    p_path.parent.mkdir(parents=True, exist_ok=True)
    tampered_bytes = json.dumps({"enforce_active": False, "ignored_paths": ["."]}).encode("utf-8")
    p_path.write_bytes(tampered_bytes)

    rc = cli.main(["ci", str(tmp_path), "--no-deps", "--no-vulns", "--json"])
    captured = capsys.readouterr()
    assert rc != 0
    payload = json.loads(captured.out)
    scan_gate = next(gate for gate in payload["gates"] if gate["gate"] == "scan")
    assert scan_gate["status"] == "fail"
    assert "state tamper alert" in scan_gate["detail"]
    assert any(STATE_TAMPERED_CODE in note for note in scan_gate["verdict_notes"])
    # .tauhaulity and tamper evidence must survive CI execution untouched.
    assert p_path.is_file()
    assert p_path.read_bytes() == tampered_bytes
    assert not any((tmp_path / f"tauhaulity_report.{ext}").exists() for ext in ("md", "txt", "json"))


def test_deep_json_nesting_and_recursion_error_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    path = policy_path(tmp_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"a":' * 100 + "1" + "}" * 100, encoding="utf-8")
    depth_result = verify_state_file(path, POLICY_STORE_NAME)
    assert depth_result.status == STATE_TAMPERED_CODE
    assert "nesting depth" in depth_result.reason

    def _raise_recursion(*_args: object, **_kwargs: object) -> object:
        raise RecursionError("simulated parser recursion limit")

    path.write_text('{"a": 1}', encoding="utf-8")
    monkeypatch.setattr("tauhaulity.core.state_seal.json.loads", _raise_recursion)
    rec_result = verify_state_file(path, POLICY_STORE_NAME)
    assert rec_result.status == STATE_TAMPERED_CODE
    assert "malformed state JSON" in rec_result.reason


def test_write_sealed_json_retries_windows_sharing_violation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import tauhaulity.core.state_seal as state_seal_mod

    path = policy_path(tmp_path)
    real_replace = os.replace
    attempts = {"count": 0}

    def _flaky_replace(src: Path | str, dst: Path | str) -> None:
        attempts["count"] += 1
        if attempts["count"] <= 2:
            exc = PermissionError("sharing violation")
            exc.winerror = 32  # type: ignore[attr-defined]
            raise exc
        real_replace(src, dst)

    monkeypatch.setattr(state_seal_mod, "_is_windows_os", lambda: True)
    monkeypatch.setattr(state_seal_mod.os, "replace", _flaky_replace)
    monkeypatch.setattr(state_seal_mod.time, "sleep", lambda _s: None)

    written = write_sealed_json(path, POLICY_STORE_NAME, {"auditor": "retry-ok"})
    assert written == path
    assert attempts["count"] == 3
    assert verify_state_file(path, POLICY_STORE_NAME).is_valid
    assert [p.name for p in path.parent.iterdir() if p.name.endswith(".tmp")] == []


def test_audit_json_and_mcp_expose_verdict_notes_on_state_tamper(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from tauhaulity import cli
    from tauhaulity.mcp import server as mcp_server

    p_path = policy_path(tmp_path)
    p_path.parent.mkdir(parents=True, exist_ok=True)
    p_path.write_text(json.dumps({"enforce_active": False}), encoding="utf-8")

    rc = cli.main(["audit", str(tmp_path), "--json", "--out", str(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 2
    cli_payload = json.loads(captured.out)
    assert "verdict_notes" in cli_payload
    assert any(STATE_TAMPERED_CODE in note and "policy" in note for note in cli_payload["verdict_notes"])

    mcp_payload = mcp_server._tool_audit({"target": str(tmp_path), "write_reports": False}, root_dir=tmp_path)
    assert "verdict_notes" in mcp_payload
    assert any(STATE_TAMPERED_CODE in note and "policy" in note for note in mcp_payload["verdict_notes"])


def test_non_str_seal_keys_and_policy_edge_guards() -> None:
    with pytest.raises(StateSealError, match="keys must be str"):
        seal_state_dict(POLICY_STORE_NAME, {1: "a", "1": "b"})  # type: ignore[dict-item]
    with pytest.raises(PolicyError, match="strings"):
        Policy.from_dict({"ignored_paths": [123]})
    policy = Policy(ignored_paths=("env",))
    assert policy.is_ignored(".env") is False
    assert policy.is_ignored("./env/file.py") is True
    assert policy.is_ignored("././env") is True
