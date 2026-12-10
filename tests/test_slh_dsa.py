# ruff: noqa: S101
"""FIPS 205 SLH-DSA-SHA2-128s verification, dossier dual-stamp PQC, and Rust parity tests."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

import pytest

from tauhaulity.circuit._native_abi import (
    SLHDSA_SHA2_128S_PK_SIZE,
    SLHDSA_SHA2_128S_SIG_SIZE,
    SLHDSA_SHA2_128S_SK_SIZE,
    has_native_symbol,
    slhdsa_sha2_128s_keygen,
    slhdsa_sha2_128s_keygen_python,
    slhdsa_sha2_128s_sign,
    slhdsa_sha2_128s_sign_internal_python,
    slhdsa_sha2_128s_sign_python,
    slhdsa_sha2_128s_verify,
    slhdsa_sha2_128s_verify_internal_python,
    slhdsa_sha2_128s_verify_python,
)
from tauhaulity.dossier.integrity import (
    build_file_stamp,
    parse_file_stamp,
    split_file_stamp,
    verify_file_stamp,
)
from tauhaulity.dossier.verify import verify_dossier_file

_SK_SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
_SK_PRF = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
_PK_SEED = bytes.fromhex("202122232425262728292a2b2c2d2e2f")
_SIGNING_KEY = bytes(range(32))


@pytest.fixture(scope="module")
def slh_keypair() -> tuple[bytes, bytes]:
    """Generate one deterministic FIPS 205 SLH-DSA-SHA2-128s keypair for the module."""

    return slhdsa_sha2_128s_keygen_python(_SK_SEED, _SK_PRF, _PK_SEED)


def _flip_bit(data: bytes, index: int, bit: int = 0) -> bytes:
    buf = bytearray(data)
    buf[index] ^= 1 << bit
    return bytes(buf)


def test_slh_dsa_keygen_sign_verify_determinism_and_sizes(
    slh_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_keypair
    assert len(pk) == SLHDSA_SHA2_128S_PK_SIZE == 32
    assert len(sk) == SLHDSA_SHA2_128S_SK_SIZE == 64
    assert pk[:16] == _PK_SEED
    assert sk[:48] == _SK_SEED + _SK_PRF + _PK_SEED
    assert sk[48:] == pk[16:]

    # Keygen is strictly deterministic from the three 16-byte seeds.
    pk2, sk2 = slhdsa_sha2_128s_keygen_python(_SK_SEED, _SK_PRF, _PK_SEED)
    assert pk2 == pk
    assert sk2 == sk

    msg = b"TAUHAULITY FIPS 205 SLH-DSA-SHA2-128s deterministic message"
    sig1 = slhdsa_sha2_128s_sign_python(sk, msg)
    assert len(sig1) == SLHDSA_SHA2_128S_SIG_SIZE == 7856
    assert slhdsa_sha2_128s_verify_python(pk, msg, sig1) is True

    # Deterministic re-signing with default opt_rand (= PK.seed) reproduces identical bytes.
    sig2 = slhdsa_sha2_128s_sign_python(sk, msg, opt_rand=_PK_SEED)
    assert sig2 == sig1

    # Pure SLH-DSA domain prefix (0x00 || 0x00 || msg) matches slh_sign_internal directly.
    sig_internal = slhdsa_sha2_128s_sign_internal_python(sk, b"\x00\x00" + msg, opt_rand=_PK_SEED)
    assert sig_internal == sig1
    assert slhdsa_sha2_128s_verify_internal_python(pk, b"\x00\x00" + msg, sig1) is True
    assert slhdsa_sha2_128s_verify_internal_python(pk, msg, sig1) is False

    # Randomized/hedged signing with distinct opt_rand produces a different valid signature.
    sig_hedged = slhdsa_sha2_128s_sign_python(sk, msg, opt_rand=b"\xff" * 16)
    assert sig_hedged != sig1
    assert slhdsa_sha2_128s_verify_python(pk, msg, sig_hedged) is True


def test_slh_dsa_single_bit_tamper_rejected_in_pk_msg_and_sig(
    slh_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_keypair
    msg = b"immutable forensic evidence payload"
    sig = slhdsa_sha2_128s_sign_python(sk, msg)
    assert slhdsa_sha2_128s_verify_python(pk, msg, sig) is True

    # 1. Single-bit flip in public key (both PK.seed and PK.root halves).
    assert slhdsa_sha2_128s_verify_python(_flip_bit(pk, 0), msg, sig) is False
    assert slhdsa_sha2_128s_verify_python(_flip_bit(pk, 31, 7), msg, sig) is False

    # 2. Single-bit flip in message.
    assert slhdsa_sha2_128s_verify_python(pk, _flip_bit(msg, 0), sig) is False
    assert slhdsa_sha2_128s_verify_python(pk, _flip_bit(msg, len(msg) - 1, 3), sig) is False

    # 3. Single-bit flips across signature regions: R (0..16), FORS (16..2928), HT (2928..7856).
    for sig_offset in (0, 15, 16, 1500, 2928, 5000, SLHDSA_SHA2_128S_SIG_SIZE - 1):
        assert slhdsa_sha2_128s_verify_python(pk, msg, _flip_bit(sig, sig_offset)) is False


def test_dossier_dual_stamp_and_pqc_sig_end_to_end(
    slh_keypair: tuple[bytes, bytes],
    tmp_path: Path,
) -> None:
    pk, sk = slh_keypair
    body = "# TAUHAULITY Forensic Dossier\nverdict=SAFE\n"

    # 1. Dual-stamp without PQC signature emits sha256 + hmac + sha512 + hmac512.
    stamped_dual = build_file_stamp(body, _SIGNING_KEY)
    parsed_dual = parse_file_stamp(stamped_dual.encode("utf-8"))
    assert parsed_dual.sha256_hex == hashlib.sha256(parsed_dual.payload).hexdigest()
    assert parsed_dual.sha512_hex == hashlib.sha512(parsed_dual.payload).hexdigest()
    assert parsed_dual.hmac_hex == hmac.new(_SIGNING_KEY, parsed_dual.payload, hashlib.sha256).hexdigest()
    assert parsed_dual.hmac512_hex == hmac.new(_SIGNING_KEY, parsed_dual.payload, hashlib.sha512).hexdigest()
    assert parsed_dual.pqc_sig_hex == ""

    ok_dual, _reason_dual, _ = verify_file_stamp(stamped_dual.encode("utf-8"), _SIGNING_KEY)
    assert ok_dual is True

    # Requiring slh_dsa_pk on a dossier without pqc_sig MUST fail closed.
    ok_missing_pqc, reason_missing, _ = verify_file_stamp(
        stamped_dual.encode("utf-8"),
        _SIGNING_KEY,
        slh_dsa_pk=pk,
    )
    assert ok_missing_pqc is False
    assert "pqc_sig missing" in reason_missing

    # Tampering only sha512 or hmac512 in the trailer MUST fail closed even if sha256+hmac match.
    bad_sha512 = stamped_dual.replace(
        f"sha512={parsed_dual.sha512_hex}",
        f"sha512={('0' if parsed_dual.sha512_hex[0] != '0' else '1') + parsed_dual.sha512_hex[1:]}",
    )
    ok_bad512, reason_bad512, _ = verify_file_stamp(bad_sha512.encode("utf-8"), _SIGNING_KEY)
    assert ok_bad512 is False
    assert "sha512 mismatch" in reason_bad512

    bad_hmac512 = stamped_dual.replace(
        f"hmac512={parsed_dual.hmac512_hex}",
        f"hmac512={('0' if parsed_dual.hmac512_hex[0] != '0' else '1') + parsed_dual.hmac512_hex[1:]}",
    )
    ok_bad_h512, reason_bad_h512, _ = verify_file_stamp(bad_hmac512.encode("utf-8"), _SIGNING_KEY)
    assert ok_bad_h512 is False
    assert "hmac512 mismatch" in reason_bad_h512

    # 2. Legacy v0.5 trailer (sha256 + hmac only) remains accepted for backwards compatibility.
    legacy_line = f"INTEGRITY: sha256={parsed_dual.sha256_hex} hmac={parsed_dual.hmac_hex}\n"
    legacy_raw = parsed_dual.payload + legacy_line.encode("ascii")
    legacy_stamp = split_file_stamp(legacy_raw)
    assert legacy_stamp.sha512_hex == ""
    assert legacy_stamp.hmac512_hex == ""
    assert verify_file_stamp(legacy_raw, _SIGNING_KEY)[0] is True

    # 3. Full v0.6 dual-stamp + FIPS 205 SLH-DSA-SHA2-128s pqc_sig end-to-end on disk.
    stamped_pqc = build_file_stamp(body, _SIGNING_KEY, slh_dsa_sk=sk)
    parsed_pqc = parse_file_stamp(stamped_pqc.encode("utf-8"))
    assert len(parsed_pqc.pqc_sig_hex) == SLHDSA_SHA2_128S_SIG_SIZE * 2

    dossier_path = tmp_path / "pqc_dossier.md"
    dossier_path.write_bytes(stamped_pqc.encode("utf-8"))

    res_ok = verify_dossier_file(dossier_path, key=_SIGNING_KEY, slh_dsa_pk=pk)
    assert res_ok.valid is True, res_ok.reason

    # Wrong SLH-DSA public key MUST fail closed.
    wrong_pk = _flip_bit(pk, 31)
    res_wrong_pk = verify_dossier_file(dossier_path, key=_SIGNING_KEY, slh_dsa_pk=wrong_pk)
    assert res_wrong_pk.valid is False
    assert "pqc_sig mismatch" in res_wrong_pk.reason

    # 1-hex-char tamper in pqc_sig MUST fail closed.
    flipped_hex = ("0" if parsed_pqc.pqc_sig_hex[0] != "0" else "1") + parsed_pqc.pqc_sig_hex[1:]
    tampered_pqc_path = tmp_path / "tampered_pqc.md"
    tampered_pqc_path.write_bytes(
        stamped_pqc.replace(parsed_pqc.pqc_sig_hex, flipped_hex).encode("utf-8")
    )
    res_tampered_sig = verify_dossier_file(tampered_pqc_path, key=_SIGNING_KEY, slh_dsa_pk=pk)
    assert res_tampered_sig.valid is False
    assert "pqc_sig mismatch" in res_tampered_sig.reason


def test_slh_dsa_rust_vs_python_parity() -> None:
    """Verify Rust native SLH-DSA-SHA2-128s exports match Python byte-for-byte when built."""

    if not (
        has_native_symbol("tauhaulity_slhdsa_sha2_128s_keygen")
        and has_native_symbol("tauhaulity_slhdsa_sha2_128s_sign")
        and has_native_symbol("tauhaulity_slhdsa_sha2_128s_verify")
    ):
        pytest.skip("Rust native SLH-DSA-SHA2-128s symbols are not exported in loaded cdylib")

    pk_nat, sk_nat = slhdsa_sha2_128s_keygen(_SK_SEED, _SK_PRF, _PK_SEED)
    pk_py, sk_py = slhdsa_sha2_128s_keygen_python(_SK_SEED, _SK_PRF, _PK_SEED)
    assert pk_nat == pk_py
    assert sk_nat == sk_py

    msg = b"rust-python-slhdsa-parity-check"
    sig_nat = slhdsa_sha2_128s_sign(sk_nat, msg, opt_rand=_PK_SEED)
    assert slhdsa_sha2_128s_verify(pk_py, msg, sig_nat) is True
    assert slhdsa_sha2_128s_verify_python(pk_py, msg, sig_nat) is True
