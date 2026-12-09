# ruff: noqa: S101
"""Phase 1 verification suite for tauhaulity.circuit contracts, KATs, and fail-closed gates."""

from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from tauhaulity.circuit import (
    CURRENT_VERSION,
    HEADER_SIZE,
    MAGIC,
    CircuitFlag,
    CircuitHeader,
    CircuitPolicy,
    CircuitPolicyError,
    CircuitSuiteId,
    DerivedCircuitKeys,
    DowngradeError,
    combine_hybrid_secrets,
    derive_chunk_nonce,
    header_aad_bytes,
    hkdf_sha512_expand,
    hkdf_sha512_extract,
    parse_circuit_header,
    serialize_circuit_header,
)


def _sample_header(
    *,
    magic: bytes = MAGIC,
    version: int = CURRENT_VERSION,
    suite_id: int = int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
    flags: int = int(CircuitFlag.CHUNKED),
) -> CircuitHeader:
    return CircuitHeader(
        magic=magic,
        version=version,
        suite_id=suite_id,
        flags=flags,
        salt=bytes(range(32)),
        classical_ct=bytes((idx + 0x20) & 0xFF for idx in range(32)),
        pqc_ct=bytes((idx * 7 + 3) & 0xFF for idx in range(1568)),
    )


def _flip_bit(data: bytes, byte_index: int, bit_index: int = 0) -> bytes:
    mutable = bytearray(data)
    mutable[byte_index] ^= 1 << bit_index
    return bytes(mutable)


@pytest.mark.parametrize(
    ("ikm", "salt", "info", "length", "expected_prk_hex", "expected_okm_hex"),
    [
        # RFC 5869 Appendix A Test Case 1 inputs evaluated with HMAC-SHA-512
        (
            bytes.fromhex("0b" * 22),
            bytes(range(0x00, 0x0D)),
            bytes(range(0xF0, 0xFA)),
            42,
            "665799823737ded04a88e47e54a5890bb2c3d247c7a4254a8e61350723590a26"
            "c36238127d8661b88cf80ef802d57e2f7cebcf1e00e083848be19929c61b4237",
            "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c14815793"
            "38da362cb8d9f925d7cb",
        ),
        # RFC 5869 Appendix A Test Case 2 inputs (longer than one block) with HMAC-SHA-512
        (
            bytes(range(0x00, 0x50)),
            bytes(range(0x60, 0xB0)),
            bytes(range(0xB0, 0x100)),
            82,
            "35672542907d4e142c00e84499e74e1de08be86535f924e022804ad775dde27e"
            "c86cd1e5b7d178c74489bdbeb30712beb82d4f97416c5a94ea81ebdf3e629e4a",
            "ce6c97192805b346e6161e821ed165673b84f400a2b514b2fe23d84cd189ddf1"
            "b695b48cbd1c8388441137b3ce28f16aa64ba33ba466b24df6cfcb021ecff235"
            "f6a2056ce3af1de44d572097a8505d9e7a93",
        ),
        # RFC 5869 Appendix A Test Case 3 inputs (zero-length salt & info) with HMAC-SHA-512
        (
            bytes.fromhex("0b" * 22),
            b"",
            b"",
            42,
            "fd200c4987ac491313bd4a2a13287121247239e11c9ef82802044b66ef357e5b"
            "194498d0682611382348572a7b1611de54764094286320578a863f36562b0df6",
            "f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90f"
            "ff22d04836d0e2343bac",
        ),
    ],
)
def test_hkdf_sha512_rfc5869_kat_vectors(
    ikm: bytes,
    salt: bytes,
    info: bytes,
    length: int,
    expected_prk_hex: str,
    expected_okm_hex: str,
) -> None:
    prk = hkdf_sha512_extract(salt, ikm)
    assert prk == bytes.fromhex(expected_prk_hex)
    okm = hkdf_sha512_expand(prk, info, length)
    assert okm == bytes.fromhex(expected_okm_hex)
    assert len(okm) == length


def test_hkdf_sha512_expand_boundary_checks() -> None:
    prk = hkdf_sha512_extract(b"\x01" * 32, b"\x02" * 32)
    assert hkdf_sha512_expand(prk, b"ctx", 0) == b""
    with pytest.raises(ValueError, match="prk"):
        hkdf_sha512_expand(b"", b"ctx", 32)
    with pytest.raises(ValueError, match="length"):
        hkdf_sha512_expand(prk, b"ctx", -1)
    with pytest.raises(ValueError, match="length"):
        hkdf_sha512_expand(prk, b"ctx", 255 * 64 + 1)


def test_circuit_header_roundtrip_and_aad_immutability() -> None:
    assert HEADER_SIZE == 1641
    header = _sample_header(
        suite_id=int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM),
        flags=int(CircuitFlag.CHUNKED | CircuitFlag.DUAL_SIGNATURE),
    )
    serialized = serialize_circuit_header(header)
    assert len(serialized) == 1641

    trailing_payload = b"encrypted-chunk-payload"
    parsed, payload_view = parse_circuit_header(serialized + trailing_payload)
    assert parsed == header
    assert isinstance(payload_view, memoryview)
    assert bytes(payload_view) == trailing_payload

    aad = header_aad_bytes(parsed)
    assert aad == serialized
    assert len(aad) == 1641

    with pytest.raises(FrozenInstanceError):
        parsed.suite_id = 0x0001  # type: ignore[misc]


def test_circuit_header_rejects_invalid_magic_and_truncation() -> None:
    bad_magic_header = _sample_header(magic=b"NOPE")
    with pytest.raises(CircuitPolicyError, match="magic"):
        serialize_circuit_header(bad_magic_header)
    with pytest.raises(CircuitPolicyError, match="magic"):
        header_aad_bytes(bad_magic_header)

    valid_bytes = serialize_circuit_header(_sample_header())
    corrupted_magic = b"BAD!" + valid_bytes[4:]
    with pytest.raises(CircuitPolicyError, match="magic"):
        parse_circuit_header(corrupted_magic)

    with pytest.raises(CircuitPolicyError, match="Truncated"):
        parse_circuit_header(valid_bytes[: HEADER_SIZE - 1])


@pytest.mark.parametrize("bad_suite_id", [0x0000, 0x00FF, 0x9999])
def test_disallowed_suite_id_raises_downgrade_error(bad_suite_id: int) -> None:
    header = _sample_header(suite_id=bad_suite_id)
    with pytest.raises(DowngradeError, match="suite"):
        serialize_circuit_header(header)

    raw = bytearray(serialize_circuit_header(_sample_header()))
    raw[6:8] = bad_suite_id.to_bytes(2, "big")
    with pytest.raises(DowngradeError, match="suite"):
        parse_circuit_header(bytes(raw))


def test_version_downgrade_and_policy_flag_gates() -> None:
    downgraded = _sample_header(version=0x0000)
    with pytest.raises(DowngradeError, match="version"):
        serialize_circuit_header(downgraded)

    raw = bytearray(serialize_circuit_header(_sample_header()))
    raw[4:6] = (0x0000).to_bytes(2, "big")
    with pytest.raises(DowngradeError, match="version"):
        parse_circuit_header(bytes(raw))

    strict_policy = CircuitPolicy(
        min_version=0x0001,
        allowed_suites=frozenset({int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20)}),
        require_dual_signature=True,
    )
    missing_sig_raw = serialize_circuit_header(_sample_header(flags=int(CircuitFlag.CHUNKED)))
    with pytest.raises(DowngradeError, match="DUAL_SIGNATURE"):
        parse_circuit_header(missing_sig_raw, policy=strict_policy)

    aes_raw = serialize_circuit_header(
        _sample_header(
            suite_id=int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM),
            flags=int(CircuitFlag.CHUNKED | CircuitFlag.DUAL_SIGNATURE),
        )
    )
    with pytest.raises(DowngradeError, match="suite"):
        parse_circuit_header(aes_raw, policy=strict_policy)

    unknown_flag_raw = bytearray(serialize_circuit_header(_sample_header()))
    unknown_flag_raw[8] = 0x80
    with pytest.raises(CircuitPolicyError, match="flag"):
        parse_circuit_header(bytes(unknown_flag_raw))


def test_combine_hybrid_secrets_domain_separation() -> None:
    salt = bytes(range(32))
    ss_cl = bytes((idx + 0x10) & 0xFF for idx in range(32))
    ss_pqc = bytes((idx + 0x30) & 0xFF for idx in range(32))
    ct_cl = bytes((idx + 0x50) & 0xFF for idx in range(32))
    ct_pqc = bytes((idx * 11 + 5) & 0xFF for idx in range(1568))
    suite_id = int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20)

    baseline = combine_hybrid_secrets(salt, ss_cl, ss_pqc, ct_cl, ct_pqc, suite_id)
    assert isinstance(baseline, DerivedCircuitKeys)
    assert len(baseline.fek) == 32
    assert len(baseline.base_nonce) == 32
    assert baseline.fek != baseline.base_nonce

    mutations = [
        ("salt", _flip_bit(salt, 0), ss_cl, ss_pqc, ct_cl, ct_pqc, suite_id),
        ("ss_cl", salt, _flip_bit(ss_cl, 15), ss_pqc, ct_cl, ct_pqc, suite_id),
        ("ss_pqc", salt, ss_cl, _flip_bit(ss_pqc, 31), ct_cl, ct_pqc, suite_id),
        ("ct_cl", salt, ss_cl, ss_pqc, _flip_bit(ct_cl, 7), ct_pqc, suite_id),
        ("ct_pqc", salt, ss_cl, ss_pqc, ct_cl, _flip_bit(ct_pqc, 1567, 7), suite_id),
        (
            "suite_id",
            salt,
            ss_cl,
            ss_pqc,
            ct_cl,
            ct_pqc,
            int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM),
        ),
    ]
    for label, m_salt, m_ss_cl, m_ss_pqc, m_ct_cl, m_ct_pqc, m_suite in mutations:
        mutated = combine_hybrid_secrets(m_salt, m_ss_cl, m_ss_pqc, m_ct_cl, m_ct_pqc, m_suite)
        assert mutated.fek != baseline.fek, f"{label} mutation did not change fek"
        assert mutated.base_nonce != baseline.base_nonce, f"{label} mutation did not change nonce"

    with pytest.raises(ValueError, match="pqc_ct|ct_pqc"):
        combine_hybrid_secrets(salt, ss_cl, ss_pqc, ct_cl, ct_pqc[:-1], suite_id)
    with pytest.raises(ValueError, match="salt"):
        combine_hybrid_secrets(b"", ss_cl, ss_pqc, ct_cl, ct_pqc, suite_id)


def test_derive_chunk_nonce_uniqueness_and_bounds() -> None:
    base_nonce = bytes(range(32))

    seen_24: set[bytes] = set()
    for idx in (0, 1, 2, 1024, (1 << 64) - 1):
        for is_final in (False, True):
            nonce = derive_chunk_nonce(base_nonce, idx, is_final, nonce_len=24)
            assert len(nonce) == 24
            assert nonce not in seen_24
            seen_24.add(nonce)

    seen_12: set[bytes] = set()
    for idx in (0, 1, 2, (1 << 64) - 1):
        for is_final in (False, True):
            nonce = derive_chunk_nonce(base_nonce, idx, is_final, nonce_len=12)
            assert len(nonce) == 12
            assert nonce not in seen_12
            seen_12.add(nonce)

    with pytest.raises(ValueError, match="chunk_index"):
        derive_chunk_nonce(base_nonce, -1, False)
    with pytest.raises(ValueError, match="chunk_index"):
        derive_chunk_nonce(base_nonce, 1 << 64, False)
    with pytest.raises(ValueError, match="nonce_len"):
        derive_chunk_nonce(base_nonce, 0, False, nonce_len=8)


def test_policy_max_version_enforcement() -> None:
    future_header = _sample_header(version=0x0002)
    with pytest.raises(CircuitPolicyError, match="maximum") as exc_info:
        serialize_circuit_header(future_header)
    assert not isinstance(exc_info.value, DowngradeError)

    raw = bytearray(serialize_circuit_header(_sample_header()))
    raw[4:6] = (0x0002).to_bytes(2, "big")
    with pytest.raises(CircuitPolicyError, match="maximum") as parse_exc:
        parse_circuit_header(bytes(raw))
    assert not isinstance(parse_exc.value, DowngradeError)

    with pytest.raises(CircuitPolicyError, match="min_version"):
        CircuitPolicy(min_version=0x0002, max_version=0x0001)

    upgraded_policy = CircuitPolicy(min_version=0x0001, max_version=0x0002)
    parsed, _ = parse_circuit_header(bytes(raw), policy=upgraded_policy)
    assert parsed.version == 0x0002


def test_parse_circuit_header_rejects_non_contiguous_memoryview() -> None:
    valid_bytes = serialize_circuit_header(_sample_header())
    # Interleave zero bytes so stride-2 slice matches header length but is non-C-contiguous.
    interleaved = bytearray(len(valid_bytes) * 2)
    interleaved[0::2] = valid_bytes
    strided_view = memoryview(interleaved)[::2]
    assert not strided_view.c_contiguous
    assert len(strided_view) == HEADER_SIZE

    with pytest.raises(CircuitPolicyError, match="C-contiguous"):
        parse_circuit_header(strided_view)


@pytest.mark.parametrize("short_len", [0, 1, 32, 63])
def test_hkdf_sha512_expand_rejects_short_prk(short_len: int) -> None:
    with pytest.raises(ValueError, match="at least 64 bytes"):
        hkdf_sha512_expand(b"\xaa" * short_len, b"ctx", 32)


@pytest.mark.parametrize("bad_suite_id", [0x0000, 0x00FF, 0x9999])
def test_combine_hybrid_secrets_rejects_invalid_suite_id(bad_suite_id: int) -> None:
    salt = bytes(range(32))
    ss_cl = bytes((idx + 0x10) & 0xFF for idx in range(32))
    ss_pqc = bytes((idx + 0x30) & 0xFF for idx in range(32))
    ct_cl = bytes((idx + 0x50) & 0xFF for idx in range(32))
    ct_pqc = bytes((idx * 11 + 5) & 0xFF for idx in range(1568))

    with pytest.raises(DowngradeError, match="suite"):
        combine_hybrid_secrets(salt, ss_cl, ss_pqc, ct_cl, ct_pqc, bad_suite_id)

    with pytest.raises(CircuitPolicyError, match="suite_id"):
        combine_hybrid_secrets(salt, ss_cl, ss_pqc, ct_cl, ct_pqc, -1)
    with pytest.raises(TypeError, match="suite_id"):
        combine_hybrid_secrets(salt, ss_cl, ss_pqc, ct_cl, ct_pqc, True)  # type: ignore[arg-type]

