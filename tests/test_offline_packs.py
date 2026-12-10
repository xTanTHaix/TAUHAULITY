# ruff: noqa: S101
"""Offline .taupack threat bundle and encrypted UndoStore CIRC snapshot tests."""

from __future__ import annotations

import json
import os
import struct
import zlib
from datetime import datetime, timezone
from pathlib import Path

import pytest

from tauhaulity.circuit import (
    ALG_ML_DSA_87,
    ALG_SLH_DSA_SHA2_128S,
    AeadAuthenticationError,
    CircuitFlag,
    CircuitPolicy,
    CircuitSuiteId,
    ed25519_public_key,
    mldsa87_keygen,
    mlkem1024_keygen,
    seal_hybrid_envelope,
    slhdsa_sha2_128s_keygen,
    x25519_public_key,
)
from tauhaulity.daemon.undo_store import (
    UndoStore,
    UndoStoreError,
    open_undo_payload,
    seal_undo_payload,
)
from tauhaulity.tools.taupack import (
    TAUPACK_MAGIC,
    TauPackError,
    TauPackManifest,
    build_deterministic_archive,
    pack_build,
    pack_build_local,
    pack_import,
    pack_verify,
    pack_verify_local,
    parse_deterministic_archive,
    validate_pack_entry_path,
)


@pytest.fixture(scope="module")
def pack_keys() -> dict[str, bytes]:
    rx_sk = bytes((i + 1) & 0xFF for i in range(32))
    rx_pk = x25519_public_key(rx_sk)
    mlkem_ek, mlkem_dk = mlkem1024_keygen(b"\xa1" * 32, b"\xb2" * 32)
    ed_seed = bytes((i * 3 + 7) & 0xFF for i in range(32))
    ed_pk = ed25519_public_key(ed_seed)
    slh_pk, slh_sk = slhdsa_sha2_128s_keygen(b"\xc1" * 16, b"\xc2" * 16, b"\xc3" * 16)
    mldsa_pk, mldsa_sk = mldsa87_keygen(b"\xd1" * 32)
    return {
        "rx_sk": rx_sk,
        "rx_pk": rx_pk,
        "mlkem_ek": mlkem_ek,
        "mlkem_dk": mlkem_dk,
        "ed_seed": ed_seed,
        "ed_pk": ed_pk,
        "slh_pk": slh_pk,
        "slh_sk": slh_sk,
        "mldsa_pk": mldsa_pk,
        "mldsa_sk": mldsa_sk,
    }


def _populate_feed_dir(root: Path) -> Path:
    src = root / "feed_src"
    (src / "rules").mkdir(parents=True)
    (src / "osv.json").write_text(
        json.dumps({"kind": "osv", "advisories": ["GHSA-test-0001"]}, sort_keys=True),
        encoding="utf-8",
    )
    (src / "malicious.json").write_text(
        json.dumps({"kind": "malicious", "packages": ["evil-typosquat"]}, sort_keys=True),
        encoding="utf-8",
    )
    (src / "rules" / "supply.json").write_text(
        json.dumps({"version": 1, "rules": ["block-install-hook"]}, sort_keys=True),
        encoding="utf-8",
    )
    return src


def test_deterministic_archive_order_independence() -> None:
    m1, b1 = build_deterministic_archive(
        {"b.json": b"two", "a/1.json": b"one"},
        pack_id="det-pack",
        created_at="2026-12-01T00:00:00+00:00",
    )
    m2, b2 = build_deterministic_archive(
        {"a/1.json": b"one", "b.json": b"two"},
        pack_id="det-pack",
        created_at="2026-12-01T00:00:00+00:00",
    )
    assert m1 == m2
    assert b1 == b2
    parsed_manifest, payloads = parse_deterministic_archive(b1)
    assert parsed_manifest == m1
    assert payloads == {"a/1.json": b"one", "b.json": b"two"}


def test_taupack_build_verify_import_end_to_end_slh_dsa(
    pack_keys: dict[str, bytes],
    tmp_path: Path,
) -> None:
    src = _populate_feed_dir(tmp_path)
    pack_file = tmp_path / "offline_feeds.taupack"

    manifest = pack_build(
        src,
        pack_file,
        recipient_x25519_pk=pack_keys["rx_pk"],
        recipient_mlkem1024_pk=pack_keys["mlkem_ek"],
        signing_ed25519_seed=pack_keys["ed_seed"],
        signing_pqc_sk=pack_keys["slh_sk"],
        pqc_alg=ALG_SLH_DSA_SHA2_128S,
        pack_id="tauhaulity-feed-2026-12",
        expires_at="2099-01-01T00:00:00+00:00",
        metadata={"channel": "stable"},
    )
    assert isinstance(manifest, TauPackManifest)
    assert set(manifest.entries) == {"malicious.json", "osv.json", "rules/supply.json"}
    assert pack_file.read_bytes()[:4] == b"CIRC"

    verified = pack_verify(
        pack_file,
        recipient_x25519_sk=pack_keys["rx_sk"],
        recipient_mlkem1024_dk=pack_keys["mlkem_dk"],
        verify_ed25519_pk=pack_keys["ed_pk"],
        verify_pqc_pk=pack_keys["slh_pk"],
    )
    assert verified == manifest

    dest = tmp_path / "imported_feeds"
    imported_manifest, written = pack_import(
        pack_file,
        dest,
        recipient_x25519_sk=pack_keys["rx_sk"],
        recipient_mlkem1024_dk=pack_keys["mlkem_dk"],
        verify_ed25519_pk=pack_keys["ed_pk"],
        verify_pqc_pk=pack_keys["slh_pk"],
    )
    assert imported_manifest == manifest
    assert len(written) == 3
    for rel in ("osv.json", "malicious.json", "rules/supply.json"):
        assert (dest / rel).read_bytes() == (src / rel).read_bytes()


def test_taupack_tampered_downgraded_and_expired_rejected(
    pack_keys: dict[str, bytes],
    tmp_path: Path,
) -> None:
    src = _populate_feed_dir(tmp_path)
    pack_file = tmp_path / "mldsa_pack.taupack"

    pack_build(
        src,
        pack_file,
        recipient_x25519_pk=pack_keys["rx_pk"],
        recipient_mlkem1024_pk=pack_keys["mlkem_ek"],
        signing_ed25519_seed=pack_keys["ed_seed"],
        signing_pqc_sk=pack_keys["mldsa_sk"],
        pqc_alg=ALG_ML_DSA_87,
        suite_id=int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM),
        expires_at="2020-01-01T00:00:00+00:00",
    )

    # 1. Expired pack MUST fail with EXPIRED_PACK and emit zero files on import.
    dest_exp = tmp_path / "expired_out"
    with pytest.raises(TauPackError) as exc_exp:
        pack_import(
            pack_file,
            dest_exp,
            recipient_x25519_sk=pack_keys["rx_sk"],
            recipient_mlkem1024_dk=pack_keys["mlkem_dk"],
            verify_ed25519_pk=pack_keys["ed_pk"],
            verify_pqc_pk=pack_keys["mldsa_pk"],
            now_utc=datetime(2026, 12, 10, tzinfo=timezone.utc),
        )
    assert exc_exp.value.code == "EXPIRED_PACK"
    assert not dest_exp.exists()

    # 2. Disallowed suite policy MUST fail with POLICY_VIOLATION before payload parsing.
    xchacha_only = CircuitPolicy(
        allowed_suites=frozenset({int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20)}),
        require_dual_signature=True,
    )
    with pytest.raises(TauPackError) as exc_pol:
        pack_verify(
            pack_file,
            recipient_x25519_sk=pack_keys["rx_sk"],
            recipient_mlkem1024_dk=pack_keys["mlkem_dk"],
            verify_ed25519_pk=pack_keys["ed_pk"],
            verify_pqc_pk=pack_keys["mldsa_pk"],
            policy=xchacha_only,
            check_expiry=False,
        )
    assert exc_pol.value.code == "POLICY_VIOLATION"

    # 3. Stripping DUAL_SIGNATURE flag in header -> POLICY_VIOLATION.
    raw = bytearray(pack_file.read_bytes())
    raw[8] &= ~int(CircuitFlag.DUAL_SIGNATURE)
    stripped_path = tmp_path / "stripped.taupack"
    stripped_path.write_bytes(bytes(raw))
    with pytest.raises(TauPackError) as exc_strip:
        pack_verify(
            stripped_path,
            recipient_x25519_sk=pack_keys["rx_sk"],
            recipient_mlkem1024_dk=pack_keys["mlkem_dk"],
            verify_ed25519_pk=pack_keys["ed_pk"],
            verify_pqc_pk=pack_keys["mldsa_pk"],
            check_expiry=False,
        )
    assert exc_strip.value.code == "POLICY_VIOLATION"

    # 4. 1-bit tamper in signature trailer -> INVALID_PACK_SIGNATURE and zero files written.
    tampered = bytearray(pack_file.read_bytes())
    tampered[-10] ^= 0x01
    tampered_path = tmp_path / "tampered.taupack"
    tampered_path.write_bytes(bytes(tampered))
    dest_bad = tmp_path / "tampered_out"
    with pytest.raises(TauPackError) as exc_sig:
        pack_import(
            tampered_path,
            dest_bad,
            recipient_x25519_sk=pack_keys["rx_sk"],
            recipient_mlkem1024_dk=pack_keys["mlkem_dk"],
            verify_ed25519_pk=pack_keys["ed_pk"],
            verify_pqc_pk=pack_keys["mldsa_pk"],
            check_expiry=False,
        )
    assert exc_sig.value.code == "INVALID_PACK_SIGNATURE"
    assert not dest_bad.exists()


@pytest.mark.parametrize(
    "bad_path",
    [
        "../escape.txt",
        "rules/../../escape.txt",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "rules\\evil.txt",
        "rules/a\x00b.txt",
        "rules//dup.txt",
        "./rel.txt",
        "",
    ],
)
def test_taupack_zip_slip_and_traversal_paths_rejected(bad_path: str) -> None:
    with pytest.raises(TauPackError) as exc:
        validate_pack_entry_path(bad_path)
    assert exc.value.code == "PATH_TRAVERSAL"


def test_taupack_forged_zip_slip_archive_and_oversized_entry_blocked(
    pack_keys: dict[str, bytes],
    tmp_path: Path,
) -> None:
    # Forge a signed archive whose internal binary payload embeds "../escape.txt".
    evil_path = "../escape.txt"
    evil_data = b"pwned"
    import hashlib

    sha = hashlib.sha512(evil_data).hexdigest()
    tree_sha = hashlib.sha512(f"{evil_path}\x00{len(evil_data)}\x00{sha}\n".encode("utf-8")).hexdigest()
    manifest_bytes = json.dumps(
        {
            "schema_version": 1,
            "pack_id": "evil",
            "created_at": "2026-12-01T00:00:00+00:00",
            "expires_at": "",
            "generator": "test",
            "entries": {evil_path: {"size": len(evil_data), "sha512": sha}},
            "tree_sha512": tree_sha,
            "metadata": {},
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    raw_archive = (
        TAUPACK_MAGIC
        + struct.pack(">I", len(manifest_bytes))
        + manifest_bytes
        + struct.pack(">H", len(evil_path.encode("utf-8")))
        + evil_path.encode("utf-8")
        + struct.pack(">I", len(evil_data))
        + evil_data
    )
    forged_pack = tmp_path / "zipslip.taupack"
    forged_pack.write_bytes(
        seal_hybrid_envelope(
            zlib.compress(raw_archive, level=9),
            recipient_x25519_pk=pack_keys["rx_pk"],
            recipient_mlkem1024_pk=pack_keys["mlkem_ek"],
            signing_ed25519_seed=pack_keys["ed_seed"],
            signing_pqc_sk=pack_keys["mldsa_sk"],
            pqc_alg=ALG_ML_DSA_87,
        )
    )

    out_dir = tmp_path / "safe_dest"
    with pytest.raises(TauPackError) as exc:
        pack_import(
            forged_pack,
            out_dir,
            recipient_x25519_sk=pack_keys["rx_sk"],
            recipient_mlkem1024_dk=pack_keys["mlkem_dk"],
            verify_ed25519_pk=pack_keys["ed_pk"],
            verify_pqc_pk=pack_keys["mldsa_pk"],
        )
    assert exc.value.code == "PATH_TRAVERSAL"
    assert not (tmp_path / "escape.txt").exists()

    # Oversized entry exceeding max_file_bytes MUST fail closed with LIMIT_EXCEEDED.
    src = _populate_feed_dir(tmp_path / "lim")
    big_pack = tmp_path / "big.taupack"
    pack_build(
        src,
        big_pack,
        recipient_x25519_pk=pack_keys["rx_pk"],
        recipient_mlkem1024_pk=pack_keys["mlkem_ek"],
        signing_ed25519_seed=pack_keys["ed_seed"],
        signing_pqc_sk=pack_keys["mldsa_sk"],
        pqc_alg=ALG_ML_DSA_87,
    )
    with pytest.raises(TauPackError) as exc_lim:
        pack_import(
            big_pack,
            tmp_path / "lim_out",
            recipient_x25519_sk=pack_keys["rx_sk"],
            recipient_mlkem1024_dk=pack_keys["mlkem_dk"],
            verify_ed25519_pk=pack_keys["ed_pk"],
            verify_pqc_pk=pack_keys["mldsa_pk"],
            max_file_bytes=8,
        )
    assert exc_lim.value.code == "LIMIT_EXCEEDED"


def test_taupack_local_symmetric_mode_via_env_and_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _populate_feed_dir(tmp_path)
    key = os.urandom(32)
    key_file = tmp_path / "local_pack.key"
    key_file.write_text(key.hex(), encoding="ascii")

    pack_path = tmp_path / "local.taupack"
    built = pack_build_local(src, pack_path, local_key=key_file)

    monkeypatch.setenv("TAUHAULITY_PACK_KEY", key.hex())
    verified = pack_verify_local(pack_path)
    assert verified == built


def test_undo_store_encrypted_circ_snapshot_roundtrip_and_tamper_rejection(
    tmp_path: Path,
) -> None:
    root = tmp_path / "project"
    root.mkdir()
    secret_file = root / "secrets.env"
    secret_bytes = b"API_KEY=super-secret-token-value-1234567890\n" * 64
    secret_file.write_bytes(secret_bytes)

    key = os.urandom(32)
    wrong_key = os.urandom(32)

    # 1. Direct seal_undo_payload / open_undo_payload roundtrip and tamper rejection.
    sealed_direct = seal_undo_payload(secret_bytes, key)
    assert sealed_direct[:4] == b"CIRC"
    assert b"super-secret-token" not in sealed_direct
    assert open_undo_payload(sealed_direct, key) == secret_bytes
    with pytest.raises(AeadAuthenticationError):
        open_undo_payload(sealed_direct, wrong_key)
    tampered_direct = bytearray(sealed_direct)
    tampered_direct[-1] ^= 0x01
    with pytest.raises(AeadAuthenticationError):
        open_undo_payload(bytes(tampered_direct), key)

    # 2. Invalid key length rejected on UndoStore construction.
    with pytest.raises(UndoStoreError, match="32 bytes"):
        UndoStore(root, ring_mb=8, encrypt_key=b"too-short")

    # 3. Encrypted UndoStore capture writes CIRC blobs with zero plaintext leakage on disk.
    store = UndoStore(root, ring_mb=8, encrypt_key=key)
    entries = store.capture([secret_file])
    assert len(entries) == 1
    blobs = list((entries[0].journal_path / "data").iterdir())
    assert len(blobs) == 1
    assert blobs[0].name.endswith(".circ")
    on_disk = blobs[0].read_bytes()
    assert on_disk[:4] == b"CIRC"
    assert b"super-secret-token" not in on_disk

    # 4. Wrong key fails closed on restore without overwriting/deleting entry.
    secret_file.unlink()
    wrong_store = UndoStore(root, ring_mb=8, encrypt_key=wrong_key)
    bad_res = wrong_store.restore(entries[0].entry_id)
    assert bad_res.restored == 0
    assert not secret_file.exists()

    # 5. Correct key restores byte-exact original file.
    ok_res = store.restore(entries[0].entry_id)
    assert ok_res.restored == 1
    assert secret_file.read_bytes() == secret_bytes
    store.close()
    wrong_store.close()
