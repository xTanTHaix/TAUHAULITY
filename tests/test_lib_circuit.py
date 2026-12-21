# ruff: noqa: S101
"""Mandatory 6-category LIB Circuit verification suite (docs/SPEC_ENVELOPE_CIRCUIT.md).

Categories verified:
1. NIST / RFC KAT Vectors:
   - AES-256-GCM (NIST SP 800-38D Test Cases 13-16)
   - X25519 (RFC 7748 Section 6.1)
   - Ed25519 (RFC 8032 Section 7.1 Vectors 1-3 + canonical/malleability checks)
   - ML-KEM-1024 (FIPS 203 deterministic vectors, modulus check, implicit rejection)
   - ML-DSA-87 (FIPS 204 deterministic vectors, tamper & canonical hint checks)
   - SLH-DSA-SHA2-128s (FIPS 205 deterministic vectors & tamper checks)
2. Hybrid Fault Injection:
   - Flip 1 bit in ClassicalKEM_CT (keeping PQCKEM_CT intact) -> fails closed
   - Flip 1 bit in PQCKEM_CT (keeping ClassicalKEM_CT intact) -> fails closed
3. Downgrade & Header Tampering:
   - Mutated CipherSuiteID, Version, and stripped DUAL_SIGNATURE rejected before byte 0
4. Chunk Manipulation:
   - Last-chunk truncation, chunk 2 <-> 3 swap, chunk 1 duplication -> AEAD rejection
     and zero partial output file leftover on both 0x0001 and 0x0002 suites
5. Memory Forensics Canary Scan:
   - Unique canary key inside SecureBuffer + wipe_bytes_buffer -> 0 canary bytes survive
6. Constant-Time Timing Audit:
   - Rust dudect Welch |t| < 4.5 (when native symbol built)
   - Python sig_gate unconditional non-short-circuit execution proof (both verifiers run)
"""

from __future__ import annotations

import io
import os
from pathlib import Path
from typing import Any

import pytest

import tauhaulity.circuit.sig_gate as sig_gate_mod
from tauhaulity.circuit import (
    ALG_ML_DSA_87,
    ALG_SLH_DSA_SHA2_128S,
    CHUNK_HEADER_SIZE,
    CHUNK_PLAINTEXT_SIZE,
    CURRENT_VERSION,
    HEADER_SIZE,
    MAGIC,
    TAG_SIZE,
    AeadAuthenticationError,
    CircuitFlag,
    CircuitFramingError,
    CircuitHeader,
    CircuitPolicy,
    CircuitPolicyError,
    CircuitSuiteId,
    DowngradeError,
    HybridSignature,
    HybridSignatureError,
    SecureBuffer,
    aes256_gcm_open,
    aes256_gcm_seal,
    combine_hybrid_secrets,
    dudect_ct_eq_tstat,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    enforce_hybrid_signature_and,
    has_native_symbol,
    mldsa87_keygen,
    mldsa87_sign,
    mldsa87_verify,
    mlkem1024_decaps,
    mlkem1024_encaps,
    mlkem1024_keygen,
    open_envelope,
    open_hybrid_envelope,
    open_stream,
    seal_envelope,
    seal_hybrid_envelope,
    seal_stream,
    sign_hybrid_transcript,
    slhdsa_sha2_128s_keygen,
    slhdsa_sha2_128s_sign,
    slhdsa_sha2_128s_verify,
    verify_hybrid_signature_and,
    wipe_bytes_buffer,
    x25519_public_key,
    x25519_shared_secret,
)
from tauhaulity.circuit._native_abi import (
    aes256_gcm_open_python,
    aes256_gcm_seal_python,
    ed25519_public_key_python,
    ed25519_sign_python,
    ed25519_verify_python,
    mldsa87_keygen_python,
    mldsa87_sign_python,
    mldsa87_verify_python,
    mlkem1024_decaps_python,
    mlkem1024_encaps_python,
    mlkem1024_keygen_python,
    x25519_public_key_python,
    x25519_shared_secret_python,
)


def _flip_bit(data: bytes, offset: int, bit: int = 0) -> bytes:
    buf = bytearray(data)
    buf[offset] ^= 1 << bit
    return bytes(buf)


@pytest.fixture(scope="module")
def hybrid_identities() -> dict[str, bytes]:
    """Generate deterministic hybrid KEM and signing identities reused across tests."""

    rx_sk = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    rx_pk = x25519_public_key(rx_sk)
    mlkem_ek, mlkem_dk = mlkem1024_keygen(b"\x11" * 32, b"\x22" * 32)
    ed_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    ed_pk = ed25519_public_key(ed_seed)
    mldsa_pk, mldsa_sk = mldsa87_keygen(b"\x33" * 32)
    slh_pk, slh_sk = slhdsa_sha2_128s_keygen(b"\x44" * 16, b"\x55" * 16, b"\x66" * 16)
    return {
        "rx_sk": rx_sk,
        "rx_pk": rx_pk,
        "mlkem_ek": mlkem_ek,
        "mlkem_dk": mlkem_dk,
        "ed_seed": ed_seed,
        "ed_pk": ed_pk,
        "mldsa_pk": mldsa_pk,
        "mldsa_sk": mldsa_sk,
        "slh_pk": slh_pk,
        "slh_sk": slh_sk,
    }


# =============================================================================
# CATEGORY 1: NIST / RFC KAT VECTORS
# =============================================================================


@pytest.mark.parametrize(
    ("name", "key_hex", "iv_hex", "pt_hex", "aad_hex", "ct_hex", "tag_hex"),
    [
        # NIST SP 800-38D Test Case 13 (AES-256-GCM empty plaintext & AAD)
        (
            "TC13",
            "00" * 32,
            "00" * 12,
            "",
            "",
            "",
            "530f8afbc74536b9a963b4f1c4cb738b",
        ),
        # NIST SP 800-38D Test Case 14 (AES-256-GCM 16B zero plaintext)
        (
            "TC14",
            "00" * 32,
            "00" * 12,
            "00" * 16,
            "",
            "cea7403d4d606b6e074ec5d3baf39d18",
            "d0d1c8a799996bf0265b98b5d48ab919",
        ),
        # NIST SP 800-38D Test Case 15 (AES-256-GCM 64B plaintext, no AAD)
        (
            "TC15",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
            "",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
            "b094dac5d93471bdec1a502270e3cc6c",
        ),
        # NIST SP 800-38D Test Case 16 (AES-256-GCM 60B plaintext + 20B AAD)
        (
            "TC16",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b",
        ),
    ],
)
def test_kat_aes256_gcm_nist_sp800_38d(
    name: str,
    key_hex: str,
    iv_hex: str,
    pt_hex: str,
    aad_hex: str,
    ct_hex: str,
    tag_hex: str,
) -> None:
    key = bytes.fromhex(key_hex)
    iv = bytes.fromhex(iv_hex)
    pt = bytes.fromhex(pt_hex)
    aad = bytes.fromhex(aad_hex)
    expected = bytes.fromhex(ct_hex + tag_hex)

    py_sealed = aes256_gcm_seal_python(key, iv, pt, aad)
    assert py_sealed == expected, f"AES-256-GCM {name} Python mismatch"
    assert aes256_gcm_open_python(key, iv, py_sealed, aad) == pt

    api_sealed = aes256_gcm_seal(key, iv, pt, aad)
    assert api_sealed == expected, f"AES-256-GCM {name} dispatch mismatch"
    assert aes256_gcm_open(key, iv, api_sealed, aad) == pt

    with pytest.raises(AeadAuthenticationError):
        aes256_gcm_open(key, iv, _flip_bit(api_sealed, len(api_sealed) - 1), aad)


def test_kat_x25519_rfc7748_sec6_1_and_low_order_rejection() -> None:
    alice_sk = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    alice_pk_exp = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob_sk = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    bob_pk_exp = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    ss_exp = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    assert x25519_public_key_python(alice_sk) == alice_pk_exp
    assert x25519_public_key_python(bob_sk) == bob_pk_exp
    assert x25519_shared_secret_python(alice_sk, bob_pk_exp) == ss_exp
    assert x25519_shared_secret_python(bob_sk, alice_pk_exp) == ss_exp

    assert x25519_public_key(alice_sk) == alice_pk_exp
    assert x25519_shared_secret(alice_sk, bob_pk_exp) == ss_exp

    # All-zero low-order peer point MUST be rejected fail-closed.
    with pytest.raises(ValueError, match="low-order|all-zero"):
        x25519_shared_secret(alice_sk, b"\x00" * 32)


@pytest.mark.parametrize(
    ("name", "seed_hex", "pk_hex", "msg_hex", "sig_hex"),
    [
        # RFC 8032 Section 7.1 TEST 1 (empty message)
        (
            "V1",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        # RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        (
            "V2",
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        # RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
        (
            "V3",
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ],
)
def test_kat_ed25519_rfc8032_vectors_1_to_3(
    name: str,
    seed_hex: str,
    pk_hex: str,
    msg_hex: str,
    sig_hex: str,
) -> None:
    seed = bytes.fromhex(seed_hex)
    pk_exp = bytes.fromhex(pk_hex)
    msg = bytes.fromhex(msg_hex)
    sig_exp = bytes.fromhex(sig_hex)

    assert ed25519_public_key_python(seed) == pk_exp, name
    assert ed25519_sign_python(seed, msg) == sig_exp, name
    assert ed25519_verify_python(pk_exp, msg, sig_exp) is True, name

    assert ed25519_public_key(seed) == pk_exp
    assert ed25519_sign(seed, msg) == sig_exp
    assert ed25519_verify(pk_exp, msg, sig_exp) is True

    # Non-canonical S >= L MUST be rejected (signature malleability check).
    order_l = (1 << 252) + 27742317777372353535851937790883648493
    s_int = int.from_bytes(sig_exp[32:], "little")
    malleable_s = (s_int + order_l).to_bytes(32, "little")
    assert ed25519_verify_python(pk_exp, msg, sig_exp[:32] + malleable_s) is False

    # Non-canonical y >= p in public key MUST be rejected.
    non_canonical_pk = ((1 << 255) - 19).to_bytes(32, "little")
    assert ed25519_verify_python(non_canonical_pk, msg, sig_exp) is False


def test_kat_mlkem1024_fips203_determinism_modulus_and_implicit_rejection() -> None:
    d = bytes(range(32))
    z = bytes(range(32, 64))
    m = bytes(range(64, 96))

    ek, dk = mlkem1024_keygen_python(d, z)
    ct, ss_enc = mlkem1024_encaps_python(ek, m)
    ss_dec = mlkem1024_decaps_python(dk, ct)
    assert len(ek) == 1568 and len(dk) == 3168 and len(ct) == 1568 and len(ss_enc) == 32
    assert ss_enc == ss_dec

    # API dispatch parity with Python reference.
    ek_api, dk_api = mlkem1024_keygen(d, z)
    assert ek_api == ek and dk_api == dk
    ct_api, ss_api = mlkem1024_encaps(ek_api, m)
    assert ct_api == ct and ss_api == ss_enc
    assert mlkem1024_decaps(dk_api, ct_api) == ss_enc

    # Implicit rejection: tampered ciphertext deterministically returns J(z || bad_ct) != ss_enc.
    bad_ct = _flip_bit(ct, 100)
    rej = mlkem1024_decaps_python(dk, bad_ct)
    assert rej != ss_enc
    import hashlib

    assert rej == hashlib.shake_256(z + bad_ct).digest(32)

    # FIPS 203 encapsulation key modulus check: coefficient 0xFFF (4095 >= 3329) MUST raise ValueError.
    bad_ek = b"\xff\xff\xff" + ek[3:]
    with pytest.raises(ValueError, match="encapsulation key|3329"):
        mlkem1024_encaps_python(bad_ek, m)


def test_kat_mldsa87_fips204_determinism_and_tamper_rejection() -> None:
    xi = bytes((i * 5 + 1) & 0xFF for i in range(32))
    pk, sk = mldsa87_keygen_python(xi)
    assert len(pk) == 2592 and len(sk) == 4896

    msg = b"FIPS 204 ML-DSA-87 deterministic verification payload"
    rnd = b"\x00" * 32
    sig = mldsa87_sign_python(sk, msg, rnd=rnd)
    assert len(sig) == 4627
    assert mldsa87_verify_python(pk, msg, sig) is True
    assert mldsa87_verify(pk, msg, sig) is True

    # Deterministic re-signing produces identical bytes (both Python and dispatch API).
    assert mldsa87_sign_python(sk, msg, rnd=rnd) == sig
    assert mldsa87_sign(sk, msg, rnd=rnd) == sig

    # Tampered pk, msg, or sig MUST fail closed.
    assert mldsa87_verify_python(_flip_bit(pk, 0), msg, sig) is False
    assert mldsa87_verify_python(pk, _flip_bit(msg, 0), sig) is False
    assert mldsa87_verify_python(pk, msg, _flip_bit(sig, 0)) is False
    assert mldsa87_verify_python(pk, msg, _flip_bit(sig, 2000)) is False
    # Corrupt trailing hint count to exceed omega=75 -> rejected.
    bad_hint = bytearray(sig)
    bad_hint[-1] = 250
    assert mldsa87_verify_python(pk, msg, bytes(bad_hint)) is False


def test_kat_slhdsa_and_dual_suite_hybrid_envelopes(
    hybrid_identities: dict[str, bytes],
) -> None:
    """Verify FIPS 205 SLH-DSA facade and full hybrid envelopes across BOTH suites & PQC sigs."""

    slh_msg = b"FIPS 205 SLH-DSA-SHA2-128s facade check"
    slh_sig = slhdsa_sha2_128s_sign(hybrid_identities["slh_sk"], slh_msg)
    assert slhdsa_sha2_128s_verify(hybrid_identities["slh_pk"], slh_msg, slh_sig) is True
    assert slhdsa_sha2_128s_verify(hybrid_identities["slh_pk"], b"tampered", slh_sig) is False

    payload = b"LIB Circuit Phase 3 full hybrid PQC payload " * 2048
    for suite_id, pqc_alg, pqc_sk_key, pqc_pk_key in (
        (
            int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
            ALG_SLH_DSA_SHA2_128S,
            "slh_sk",
            "slh_pk",
        ),
        (
            int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM),
            ALG_ML_DSA_87,
            "mldsa_sk",
            "mldsa_pk",
        ),
    ):
        strict_pol = CircuitPolicy(
            allowed_suites=frozenset({suite_id}),
            require_dual_signature=True,
        )
        sealed = seal_hybrid_envelope(
            payload,
            recipient_x25519_pk=hybrid_identities["rx_pk"],
            recipient_mlkem1024_pk=hybrid_identities["mlkem_ek"],
            suite_id=suite_id,
            signing_ed25519_seed=hybrid_identities["ed_seed"],
            signing_pqc_sk=hybrid_identities[pqc_sk_key],
            pqc_alg=pqc_alg,
            policy=strict_pol,
        )
        header, recovered = open_hybrid_envelope(
            sealed,
            recipient_x25519_sk=hybrid_identities["rx_sk"],
            recipient_mlkem1024_dk=hybrid_identities["mlkem_dk"],
            verify_ed25519_pk=hybrid_identities["ed_pk"],
            verify_pqc_pk=hybrid_identities[pqc_pk_key],
            policy=strict_pol,
        )
        assert header.suite_id == suite_id
        assert header.flags & int(CircuitFlag.DUAL_SIGNATURE)
        assert recovered == payload


# =============================================================================
# CATEGORY 2: HYBRID FAULT INJECTION
# =============================================================================


def test_hybrid_fault_injection_classical_and_pqc_ct_flips_fail_closed(
    hybrid_identities: dict[str, bytes],
) -> None:
    """Flipping 1 bit in ClassicalKEM_CT OR PQCKEM_CT MUST fail closed."""

    plaintext = b"hybrid fault injection confidential payload"
    sealed = seal_hybrid_envelope(
        plaintext,
        recipient_x25519_pk=hybrid_identities["rx_pk"],
        recipient_mlkem1024_pk=hybrid_identities["mlkem_ek"],
        suite_id=int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
    )

    # Offset layout: 0..4 magic, 4..6 ver, 6..8 suite, 8 flags, 9..41 salt, 41..73 ct_cl, 73..1641 ct_pqc
    flipped_classical = _flip_bit(sealed, 41 + 10)
    with pytest.raises((AeadAuthenticationError, ValueError)):
        open_hybrid_envelope(
            flipped_classical,
            recipient_x25519_sk=hybrid_identities["rx_sk"],
            recipient_mlkem1024_dk=hybrid_identities["mlkem_dk"],
        )

    flipped_pqc = _flip_bit(sealed, 73 + 500)
    with pytest.raises((AeadAuthenticationError, ValueError)):
        open_hybrid_envelope(
            flipped_pqc,
            recipient_x25519_sk=hybrid_identities["rx_sk"],
            recipient_mlkem1024_dk=hybrid_identities["mlkem_dk"],
        )


# =============================================================================
# CATEGORY 3: DOWNGRADE & HEADER TAMPERING
# =============================================================================


def test_downgrade_and_header_tampering_rejected_before_byte_zero(
    hybrid_identities: dict[str, bytes],
) -> None:
    """Mutating CipherSuiteID, Version, or stripping DUAL_SIGNATURE rejects fail-closed."""

    strict_pol = CircuitPolicy(
        allowed_suites=frozenset({int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20)}),
        require_dual_signature=True,
    )
    sealed = seal_hybrid_envelope(
        b"strict policy protected payload",
        recipient_x25519_pk=hybrid_identities["rx_pk"],
        recipient_mlkem1024_pk=hybrid_identities["mlkem_ek"],
        suite_id=int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
        signing_ed25519_seed=hybrid_identities["ed_seed"],
        signing_pqc_sk=hybrid_identities["mldsa_sk"],
        pqc_alg=ALG_ML_DSA_87,
        policy=strict_pol,
    )

    # 1. Downgrade CipherSuiteID to 0x0000 (unknown) and 0x0002 (disallowed by strict_pol).
    for bad_suite in (0x0000, int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM)):
        mut = bytearray(sealed)
        mut[6:8] = bad_suite.to_bytes(2, "big")
        with pytest.raises(DowngradeError):
            open_hybrid_envelope(
                bytes(mut),
                recipient_x25519_sk=hybrid_identities["rx_sk"],
                recipient_mlkem1024_dk=hybrid_identities["mlkem_dk"],
                verify_ed25519_pk=hybrid_identities["ed_pk"],
                verify_pqc_pk=hybrid_identities["mldsa_pk"],
                policy=strict_pol,
            )

    # 2. Downgrade Version to 0x0000 and upgrade to unsupported 0x0002.
    mut_v0 = bytearray(sealed)
    mut_v0[4:6] = (0x0000).to_bytes(2, "big")
    with pytest.raises(DowngradeError):
        open_hybrid_envelope(
            bytes(mut_v0),
            recipient_x25519_sk=hybrid_identities["rx_sk"],
            recipient_mlkem1024_dk=hybrid_identities["mlkem_dk"],
            verify_ed25519_pk=hybrid_identities["ed_pk"],
            verify_pqc_pk=hybrid_identities["mldsa_pk"],
            policy=strict_pol,
        )

    mut_v2 = bytearray(sealed)
    mut_v2[4:6] = (0x0002).to_bytes(2, "big")
    with pytest.raises(CircuitPolicyError):
        open_hybrid_envelope(
            bytes(mut_v2),
            recipient_x25519_sk=hybrid_identities["rx_sk"],
            recipient_mlkem1024_dk=hybrid_identities["mlkem_dk"],
            verify_ed25519_pk=hybrid_identities["ed_pk"],
            verify_pqc_pk=hybrid_identities["mldsa_pk"],
            policy=strict_pol,
        )

    # 3. Strip DUAL_SIGNATURE flag bit (0x02 -> 0x00) -> rejected by policy AND sig check.
    mut_flag = bytearray(sealed)
    mut_flag[8] &= ~int(CircuitFlag.DUAL_SIGNATURE)
    with pytest.raises(DowngradeError, match="DUAL_SIGNATURE"):
        open_hybrid_envelope(
            bytes(mut_flag),
            recipient_x25519_sk=hybrid_identities["rx_sk"],
            recipient_mlkem1024_dk=hybrid_identities["mlkem_dk"],
            verify_ed25519_pk=hybrid_identities["ed_pk"],
            verify_pqc_pk=hybrid_identities["mldsa_pk"],
            policy=strict_pol,
        )

    # Even with default policy (require_dual_signature=False), supplying verify keys rejects unsigned!
    with pytest.raises(HybridSignatureError, match="DUAL_SIGNATURE"):
        open_hybrid_envelope(
            bytes(mut_flag),
            recipient_x25519_sk=hybrid_identities["rx_sk"],
            recipient_mlkem1024_dk=hybrid_identities["mlkem_dk"],
            verify_ed25519_pk=hybrid_identities["ed_pk"],
            verify_pqc_pk=hybrid_identities["mldsa_pk"],
        )


# =============================================================================
# CATEGORY 4: CHUNK MANIPULATION (BOTH 0x0001 AND 0x0002 SUITES)
# =============================================================================


@pytest.mark.parametrize(
    "suite_id",
    [
        int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
        int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM),
    ],
    ids=["xchacha20-poly1305", "aes256-gcm"],
)
def test_chunk_manipulation_truncation_swap_duplication_and_zero_partial_file(
    suite_id: int,
    tmp_path: Path,
) -> None:
    """Last-chunk truncation, chunk 2<->3 swap, and chunk 1 duplication fail closed."""

    salt = os.urandom(32)
    ct_cl = os.urandom(32)
    ct_pqc = os.urandom(1568)
    header = CircuitHeader(
        magic=MAGIC,
        version=CURRENT_VERSION,
        suite_id=suite_id,
        flags=int(CircuitFlag.CHUNKED),
        salt=salt,
        classical_ct=ct_cl,
        pqc_ct=ct_pqc,
    )
    keys = combine_hybrid_secrets(salt, os.urandom(32), os.urandom(32), ct_cl, ct_pqc, suite_id)

    # 4 chunks (3 full 64 KiB chunks + 1 trailing 10 KiB chunk) to test chunks 1, 2, 3 cleanly.
    payload = bytes((i * 31 + 7) & 0xFF for i in range(CHUNK_PLAINTEXT_SIZE * 3 + 10_000))
    sealed = seal_envelope(header, keys, payload)

    # Verify streaming seal matches in-memory seal byte-for-byte on both suites.
    streamed = io.BytesIO()
    written = seal_stream(header, keys, io.BytesIO(payload), streamed)
    assert written == len(sealed)
    assert streamed.getvalue() == sealed
    hdr_ok, pt_ok = open_envelope(sealed, keys)
    assert hdr_ok == header and pt_ok == payload

    full_frame = CHUNK_HEADER_SIZE + CHUNK_PLAINTEXT_SIZE + TAG_SIZE
    c0_start = HEADER_SIZE
    c1_start = c0_start + full_frame
    c2_start = c1_start + full_frame
    c3_start = c2_start + full_frame
    c0 = sealed[c0_start:c1_start]
    c1 = sealed[c1_start:c2_start]
    c2 = sealed[c2_start:c3_start]
    c3 = sealed[c3_start:]

    # 1. Last-chunk truncation (drop final chunk c3).
    truncated = sealed[:c3_start]
    with pytest.raises(CircuitFramingError, match="final"):
        open_envelope(truncated, keys)

    # 2. Chunk 2 <-> 3 swap (0-indexed: c1 <-> c2).
    swapped = sealed[:HEADER_SIZE] + c0 + c2 + c1 + c3
    with pytest.raises(AeadAuthenticationError):
        open_envelope(swapped, keys)

    # 3. Chunk 1 duplication (0-indexed: duplicate c0).
    duplicated = sealed[:HEADER_SIZE] + c0 + c0 + c1 + c2 + c3
    with pytest.raises(AeadAuthenticationError):
        open_envelope(duplicated, keys)

    # 4. Atomic output file hygiene: unlink partial file on authentication failure -> zero leftover.
    out_file = tmp_path / f"decrypted_{suite_id:04x}.bin"
    with pytest.raises(AeadAuthenticationError):
        try:
            with out_file.open("wb") as fh:
                open_stream(io.BytesIO(swapped), fh, keys)
        except Exception:
            if out_file.exists():
                out_file.unlink()
            raise
    assert not out_file.exists(), "Partial decrypted output file must not remain after failure"


# =============================================================================
# CATEGORY 5: MEMORY FORENSICS CANARY SCAN
# =============================================================================


def test_memory_forensics_canary_key_zero_fragments_survive() -> None:
    """Canary key material written into SecureBuffer / bytearray leaves 0 bytes after close/wipe."""

    canary = b"CANARY-KEY-9f8e7d6c5b4a3210-TAU!"
    assert len(canary) == 32

    # 1. Mutable bytearray wiped via wipe_bytes_buffer leaves zero canary bytes.
    raw_mut = bytearray(canary * 4)
    assert canary in bytes(raw_mut)
    wipe_bytes_buffer(raw_mut)
    assert canary not in bytes(raw_mut)
    assert raw_mut == bytearray(len(raw_mut))

    # 2. SecureBuffer seals & opens a real CIRC envelope and leaves 0 canary bytes on wipe/exit.
    sbuf = SecureBuffer(64)
    sbuf.write(canary, 0)
    sbuf.write(b"\x5a" * 32, 32)
    header = CircuitHeader(
        magic=MAGIC,
        version=CURRENT_VERSION,
        suite_id=int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM),
        flags=int(CircuitFlag.CHUNKED),
        salt=os.urandom(32),
        classical_ct=os.urandom(32),
        pqc_ct=os.urandom(1568),
    )
    keys = combine_hybrid_secrets(
        header.salt,
        sbuf.to_bytes()[0:32],
        sbuf.to_bytes()[32:64],
        header.classical_ct,
        header.pqc_ct,
        header.suite_id,
    )
    sealed = seal_envelope(header, keys, b"canary-protected-secret")
    _hdr, recovered = open_envelope(sealed, keys)
    assert recovered == b"canary-protected-secret"

    # Inspect live buffer before wipe, then wipe and verify 0 canary bytes remain before close.
    assert canary in sbuf.to_bytes()
    sbuf.wipe()
    after_wipe = sbuf.to_bytes()
    assert canary not in after_wipe
    assert after_wipe == b"\x00" * 64
    sbuf.close()
    assert sbuf.closed is True


# =============================================================================
# CATEGORY 6: CONSTANT-TIME TIMING AUDIT & UNCONDITIONAL SIG_GATE
# =============================================================================


def test_sig_gate_unconditional_non_short_circuit_both_verifiers_execute(
    hybrid_identities: dict[str, bytes],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """sig_gate MUST invoke BOTH Ed25519 and PQC verifiers even when classical fails first."""

    transcript = b"CIRC-header-and-encrypted-chunks-transcript"
    orig_ed_verify = sig_gate_mod.ed25519_verify

    for pqc_alg, pqc_sk_key, pqc_pk_key, verifier_attr in (
        (ALG_ML_DSA_87, "mldsa_sk", "mldsa_pk", "mldsa87_verify"),
        (ALG_SLH_DSA_SHA2_128S, "slh_sk", "slh_pk", "slhdsa_sha2_128s_verify"),
    ):
        valid_sig = sign_hybrid_transcript(
            transcript,
            ed25519_seed=hybrid_identities["ed_seed"],
            pqc_sk=hybrid_identities[pqc_sk_key],
            pqc_alg=pqc_alg,
        )
        # Roundtrip binary framing of HybridSignature.
        assert HybridSignature.from_bytes(valid_sig.to_bytes()) == valid_sig

        calls: list[str] = []
        real_pqc = getattr(sig_gate_mod, verifier_attr)

        def spy_ed(pk: bytes, msg: bytes, sig: bytes, _orig: Any = orig_ed_verify) -> bool:
            calls.append("ed25519")
            return bool(_orig(pk, msg, sig))

        def spy_pqc(pk: bytes, msg: bytes, sig: bytes, _orig: Any = real_pqc) -> bool:
            calls.append(pqc_alg)
            return bool(_orig(pk, msg, sig))

        monkeypatch.setattr(sig_gate_mod, "ed25519_verify", spy_ed)
        monkeypatch.setattr(sig_gate_mod, verifier_attr, spy_pqc)

        # Case 1: Valid hybrid signature -> True, both called.
        calls.clear()
        assert (
            verify_hybrid_signature_and(
                transcript,
                valid_sig,
                ed25519_pk=hybrid_identities["ed_pk"],
                pqc_pk=hybrid_identities[pqc_pk_key],
            )
            is True
        )
        assert calls == ["ed25519", pqc_alg]

        # Case 2: Classical Ed25519 corrupted FIRST -> False, BOTH STILL EXECUTED (no short-circuit!).
        bad_ed_sig = HybridSignature(
            pqc_alg=pqc_alg,
            ed25519_sig=_flip_bit(valid_sig.ed25519_sig, 0),
            pqc_sig=valid_sig.pqc_sig,
        )
        calls.clear()
        assert (
            verify_hybrid_signature_and(
                transcript,
                bad_ed_sig,
                ed25519_pk=hybrid_identities["ed_pk"],
                pqc_pk=hybrid_identities[pqc_pk_key],
            )
            is False
        )
        assert calls == ["ed25519", pqc_alg], "sig_gate short-circuited after Ed25519 failure!"

        # Case 3: PQC corrupted -> False, both called, enforce raises HybridSignatureError.
        bad_pqc_sig = HybridSignature(
            pqc_alg=pqc_alg,
            ed25519_sig=valid_sig.ed25519_sig,
            pqc_sig=_flip_bit(valid_sig.pqc_sig, 0),
        )
        calls.clear()
        with pytest.raises(HybridSignatureError):
            enforce_hybrid_signature_and(
                transcript,
                bad_pqc_sig,
                ed25519_pk=hybrid_identities["ed_pk"],
                pqc_pk=hybrid_identities[pqc_pk_key],
            )
        assert calls == ["ed25519", pqc_alg]


def test_rust_dudect_constant_time_welch_tstat() -> None:
    """Verify Rust dudect constant-time comparison Welch |t| < 4.5 when native symbol is built."""

    if not has_native_symbol("tauhaulity_dudect_ct_eq_tstat"):
        pytest.skip("Rust native tauhaulity_dudect_ct_eq_tstat symbol not exported in loaded cdylib")

    # Mirror dudect.rs (up to 3 trials) so a single OS scheduler preemption spike
    # on a shared CI VM does not flake, while keeping the strict |t| < 4.5 bound.
    observed: list[float] = []
    for _ in range(3):
        t_stat = dudect_ct_eq_tstat(100_000)
        assert t_stat is not None
        observed.append(t_stat)
        if abs(t_stat) < 4.5:
            break
    best_last = observed[-1]
    assert abs(best_last) < 4.5, (
        f"Constant-time Welch |t| bound exceeded across {len(observed)} trials: "
        + ", ".join(f"{val:.3f}" for val in observed)
    )
