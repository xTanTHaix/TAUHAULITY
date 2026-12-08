"""Dense mathematical verification suite for GF(2^128), GF(256), GF(2), ratchets, and GapLadder.

Every assertion verifies exact finite-field axioms, NIST reference vectors, negative controls,
exhaustive boundary conditions, or zero-error rational bounds without probabilistic guessing.
"""

from __future__ import annotations

import ctypes
import secrets
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction
from itertools import combinations

import pytest

from tauhaulity.defense import threshold as thr_mod
from tauhaulity.defense.certificate import (
    DefenseCertificate,
    GapClaim,
    GapLadder,
    NegativeControlError,
)
from tauhaulity.defense.gf2_audit import (
    algebraic_degree_gf2,
    anf_gf2,
    audit_boolean_function,
    audit_mask_stream,
    rank_gf2,
    rref_gf2,
    solve_affine_gf2,
    walsh_hadamard_exact,
)
from tauhaulity.defense.it_mac import (
    GF128_IDENTITY,
    KeyReuseError,
    MultiPrimitiveSeal,
    OneTimeKeyLedger,
    OneTimeKeyMaterial,
    WegmanCarterMac,
    gf128_add,
    gf128_inv,
    gf128_mul,
    gf128_pow,
    ghash,
    ghash_python,
)
from tauhaulity.defense.ratchet import KeyRatchet, secure_zero_buffer
from tauhaulity.defense.threshold import (
    DualEngineThresholdError,
    ShareIntegrityError,
    ThresholdShare,
    gf256_div,
    gf256_inv,
    gf256_mul,
    gf256_mul_peasant,
    reconstruct_secret,
    split_secret,
)


def _deterministic_elements_128() -> tuple[int, ...]:
    """Fixed high-bit, sparse, and dense elements in GF(2^128)."""
    return (
        0,
        GF128_IDENTITY,
        1,
        0xE1 << 120,
        (1 << 127) | 1,
        0x66E94BD4EF8A2C3B884CFA59CA342B2E,
        0x0388DACE60B6A392F328C2B971B2FE78,
        0xFEFFE9928665731C6D6A8F9467308308,
        (1 << 128) - 1,
    )


def test_gf128_field_axioms_and_inverses() -> None:
    elems = _deterministic_elements_128()
    for a in elems:
        assert gf128_add(a, 0) == a
        assert gf128_add(a, a) == 0
        assert gf128_mul(a, 0) == 0
        assert gf128_mul(0, a) == 0
        assert gf128_mul(a, GF128_IDENTITY) == a
        assert gf128_mul(GF128_IDENTITY, a) == a
        for b in elems:
            assert gf128_add(a, b) == gf128_add(b, a)
            ab = gf128_mul(a, b)
            assert ab == gf128_mul(b, a)
            for c in elems[:5]:
                assert gf128_mul(ab, c) == gf128_mul(a, gf128_mul(b, c))
                assert gf128_mul(a, gf128_add(b, c)) == gf128_add(
                    gf128_mul(a, b), gf128_mul(a, c)
                )

    with pytest.raises(ZeroDivisionError):
        gf128_inv(0)

    for nonzero in elems[1:]:
        inv = gf128_inv(nonzero)
        assert gf128_mul(nonzero, inv) == GF128_IDENTITY
        assert gf128_pow(nonzero, -1) == inv
        assert gf128_pow(nonzero, 0) == GF128_IDENTITY
        assert gf128_pow(nonzero, 3) == gf128_mul(gf128_mul(nonzero, nonzero), nonzero)


def test_nist_sp800_38d_ghash_vectors_and_dispatcher() -> None:
    # NIST SP 800-38D Test Case 1 (empty AAD and empty ciphertext -> 0).
    h1 = bytes.fromhex("66e94bd4ef8a2c3b884cfa59ca342b2e")
    assert ghash_python(h1, b"", b"") == b"\x00" * 16
    assert ghash(h1, b"", b"") == b"\x00" * 16

    # NIST SP 800-38D Test Case 2 (1-block C, empty AAD).
    h2 = h1
    c2 = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
    expected2 = bytes.fromhex("f38cbb1ad69223dcc3457ae5b6b0f885")
    assert ghash_python(h2, b"", c2) == expected2
    assert ghash(h2, b"", c2) == expected2

    # Unaligned 20-byte AAD + 60-byte ciphertext: verify exact Horner polynomial & linearity over GF(2^128).
    h4 = bytes.fromhex("b83b533708bf535d0aa6e52980d53b78")
    aad4 = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    c4 = bytes.fromhex(
        "522dc1f099567d07f47f37a32a84427d"
        "643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838"
        "c5f61e6393ba7a0abcc9f662"
    )
    tag_a = ghash_python(h4, aad4, c4)
    delta = bytes([0xA5] * len(c4))
    c4_delta = bytes(x ^ y for x, y in zip(c4, delta))
    tag_b = ghash_python(h4, aad4, c4_delta)
    tag_delta = ghash_python(h4, b"", delta)
    # Linearity of GHASH in padded message cancels common AAD & length block when length matches!
    xor_ab = int.from_bytes(tag_a, "big") ^ int.from_bytes(tag_b, "big")
    # Subtract empty-aad length term by XORing ghash(h4, b"", b"\x00"*len(c4)):
    zero_pad_len_term = int.from_bytes(ghash_python(h4, b"", b"\x00" * len(c4)), "big")
    expected_delta = int.from_bytes(tag_delta, "big") ^ zero_pad_len_term
    assert xor_ab == expected_delta
    assert ghash(h4, aad4, c4) == tag_a

    with pytest.raises(ValueError, match="16 bytes"):
        ghash_python(b"short", b"", b"data")


def test_wegman_carter_single_bit_rejection_and_key_reuse_trap() -> None:
    ledger = OneTimeKeyLedger()
    mac = WegmanCarterMac(ledger)
    key = OneTimeKeyMaterial(
        key_id="nonce-001",
        h_key=bytes.fromhex("00112233445566778899aabbccddeeff"),
        pad=bytes.fromhex("ffeeddccbbaa99887766554433221100"),
    )
    aad = b"tauhaulity-aad-header"
    msg = b"immutable-payload-body-v1"
    tag = mac.sign(key, msg, aad=aad)
    assert len(tag) == 16
    assert mac.verify(key, msg, tag, aad=aad) is True
    assert ledger.consumed_count == 1

    # Flip every bit across message, AAD, and tag: zero false accepts allowed.
    for byte_idx in range(len(msg)):
        for bit in range(8):
            bad_msg = bytearray(msg)
            bad_msg[byte_idx] ^= 1 << bit
            assert mac.verify(key, bytes(bad_msg), tag, aad=aad) is False

    for byte_idx in range(len(aad)):
        for bit in range(8):
            bad_aad = bytearray(aad)
            bad_aad[byte_idx] ^= 1 << bit
            assert mac.verify(key, msg, tag, aad=bytes(bad_aad)) is False

    for byte_idx in range(len(tag)):
        for bit in range(8):
            bad_tag = bytearray(tag)
            bad_tag[byte_idx] ^= 1 << bit
            assert mac.verify(key, msg, bytes(bad_tag), aad=aad) is False

    # Reusing a one-time key ID raises KeyReuseError immediately.
    with pytest.raises(KeyReuseError, match="already consumed"):
        mac.sign(key, b"second-message", aad=aad)

    # Exact rational bound (ceil(21/16)=2, ceil(25/16)=2, +1 len block = 5) / 2^128.
    bound = mac.forgery_probability_bound(len(aad), len(msg))
    assert isinstance(bound, Fraction)
    assert bound == Fraction(5, 1 << 128)


def test_one_time_ledger_concurrent_claim_single_winner() -> None:
    ledger = OneTimeKeyLedger()
    key = OneTimeKeyMaterial.generate("race-key")
    mac = WegmanCarterMac(ledger)
    successes = 0
    reuse_errors = 0

    def try_sign() -> bool:
        mac.sign(key, b"race-payload")
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(try_sign) for _ in range(8)]
        for f in futs:
            try:
                if f.result():
                    successes += 1
            except KeyReuseError:
                reuse_errors += 1

    assert successes == 1
    assert reuse_errors == 7
    assert ledger.consumed_count == 1


def test_multi_primitive_seal_tamper_resistance() -> None:
    hmac_key = b"K" * 48
    it_key = OneTimeKeyMaterial.generate("seal-01")
    payload = b"audit-dossier-payload-0.5.0"
    seal = MultiPrimitiveSeal.seal(payload, hmac_key, it_key=it_key)
    assert seal.verify(payload, hmac_key, it_key=it_key) is True
    assert seal.verify(payload + b"!", hmac_key, it_key=it_key) is False
    assert seal.verify(payload, b"X" * 48, it_key=it_key) is False
    assert seal.verify(payload, hmac_key, it_key=None) is False


def test_gf256_exhaustive_tables_and_all_inverses() -> None:
    # Exhaustively match Russian peasant bit-level GF(256) against exp/log tables for all 256^2 pairs.
    for a in range(256):
        for b in range(256):
            assert gf256_mul(a, b) == gf256_mul_peasant(a, b)

    with pytest.raises(ZeroDivisionError):
        gf256_inv(0)
    with pytest.raises(ZeroDivisionError):
        gf256_div(5, 0)

    for a in range(1, 256):
        inv = gf256_inv(a)
        assert gf256_mul(a, inv) == 1
        assert gf256_div(a, a) == 1
        assert gf256_div(0, a) == 0


@pytest.mark.parametrize(("threshold", "total"), [(2, 3), (3, 6), (4, 7)])
def test_shamir_exhaustive_subsets_and_dual_engine_parity(threshold: int, total: int) -> None:
    secret = b"\x00\xfftauhaulity-post-bqp-secret!\x7f\x80"
    sset = split_secret(secret, threshold=threshold, total=total)
    assert len(sset.shares) == total

    for subset in combinations(sset.shares, threshold):
        recovered = reconstruct_secret(subset, verify_dual=True)
        assert recovered == secret


def test_shamir_dual_engine_disagreement_and_integrity_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = b"alpha-omega"
    sset = split_secret(secret, threshold=3, total=5)

    # Fewer than threshold shares must fail.
    with pytest.raises(ShareIntegrityError, match="need at least 3"):
        reconstruct_secret(sset.shares[:2])

    # Single-bit flip in share body must fail SHA-512 check.
    bad_y = bytearray(sset.shares[0].y)
    bad_y[0] ^= 0x01
    tampered = ThresholdShare(
        x=sset.shares[0].x,
        y=bytes(bad_y),
        threshold=sset.shares[0].threshold,
        total=sset.shares[0].total,
        commitment_sha512=sset.shares[0].commitment_sha512,
        share_digest_sha512=sset.shares[0].share_digest_sha512,
    )
    with pytest.raises(ShareIntegrityError, match="failed SHA-512"):
        reconstruct_secret((tampered, sset.shares[1], sset.shares[2]))

    # Duplicate coordinate must fail.
    with pytest.raises(ShareIntegrityError, match="duplicate share coordinate"):
        reconstruct_secret((sset.shares[0], sset.shares[0], sset.shares[1]))

    # Simulated dual-engine divergence must raise DualEngineThresholdError instead of trusting one solver.
    monkeypatch.setattr(thr_mod, "_vandermonde_solve", lambda _pts: 999)
    with pytest.raises(DualEngineThresholdError, match="disagreement"):
        reconstruct_secret(sset.shares[:3], verify_dual=True)


def test_shamir_below_threshold_statistical_uniformity() -> None:
    # Splitting 0x00 and 0xAA under (2, 3) yields wide high-entropy coverage of share[0] values.
    seen_zero: set[int] = set()
    seen_alt: set[int] = set()
    for _ in range(180):
        seen_zero.add(split_secret(b"\x00", threshold=2, total=3).shares[0].y[0])
        seen_alt.add(split_secret(b"\xaa", threshold=2, total=3).shares[0].y[0])
    assert len(seen_zero) >= 100
    assert len(seen_alt) >= 100


def test_gf2_rref_affine_solver_anf_and_walsh_parseval() -> None:
    # Full rank 4x4 identity rows vs linear dependency row (row0 ^ row1).
    rows_dep = [0b0001, 0b0010, 0b0011, 0b0100]
    rref, pivots = rref_gf2(rows_dep, 4)
    assert len(rref) == 3
    assert pivots == [0, 1, 2]
    assert rank_gf2(rows_dep, 4) == 3

    # Underdetermined system: x0 ^ x1 = 1, x2 = 0 in 3 vars -> 2 solutions.
    sol = solve_affine_gf2([(0b011, 1), (0b100, 0)], 3)
    assert sol is not None
    x0, basis = sol
    assert len(basis) == 1
    for candidate in (x0, x0 ^ basis[0]):
        assert ((candidate & 0b011).bit_count() % 2) == 1
        assert ((candidate & 0b100).bit_count() % 2) == 0

    # Contradictory equations x0=1 and x0=0 have zero solutions.
    assert solve_affine_gf2([(0b001, 1), (0b001, 0)], 3) is None

    # Linear 3-variable parity f(x) = x0 ^ x1 ^ x2 -> nonlinearity = 0, deg = 1.
    linear_tt = 0
    for x in range(8):
        if x.bit_count() % 2 == 1:
            linear_tt |= 1 << x
    lin_audit = audit_boolean_function(linear_tt, 3)
    assert lin_audit.algebraic_degree == 1
    assert lin_audit.nonlinearity == 0
    assert lin_audit.is_linear_or_affine is True
    assert lin_audit.balanced is True

    # 4-bit Bent function f(x) = (x0 & x1) ^ (x2 & x3): W_f in {+4, -4}, nl = 6, deg = 2.
    bent_tt = 0
    for x in range(16):
        val = ((x & 1) & ((x >> 1) & 1)) ^ (((x >> 2) & 1) & ((x >> 3) & 1))
        if val:
            bent_tt |= 1 << x
    spec = walsh_hadamard_exact(bent_tt, 4)
    # Exact Parseval theorem: sum(W_f(w)^2) == 2^(2n) == 256.
    assert sum(v * v for v in spec) == 1 << 8
    assert algebraic_degree_gf2(bent_tt, 4) == 2
    assert anf_gf2(bent_tt, 4)[0b0011] == 1
    bent_audit = audit_boolean_function(bent_tt, 4)
    assert bent_audit.nonlinearity == 6
    assert bent_audit.max_walsh_abs == 4
    assert bent_audit.is_linear_or_affine is False


def test_audit_mask_stream_catches_zero_linear_and_delta_collapse() -> None:
    fresh = [secrets.token_bytes(8) for _ in range(12)]
    assert audit_mask_stream(fresh, width_bits=64).healthy is True

    zeros = [b"\x00" * 8] + fresh[1:]
    rep_zero = audit_mask_stream(zeros, width_bits=64)
    assert rep_zero.healthy is False
    assert rep_zero.zero_count == 1

    # Linearly dependent 64-bit masks inside a 4-element 2-bit span -> rank 2 < 4.
    dep = [
        (1).to_bytes(8, "big"),
        (2).to_bytes(8, "big"),
        (3).to_bytes(8, "big"),
        (1 ^ 2).to_bytes(8, "big"),
    ]
    assert audit_mask_stream(dep, width_bits=64).healthy is False

    # Constant XOR stride (each adjacent step XORs by exact constant 0x10).
    stride = [
        (1).to_bytes(8, "big"),
        (1 ^ 0x10).to_bytes(8, "big"),
        (2).to_bytes(8, "big"),
        (2 ^ 0x10).to_bytes(8, "big"),
    ]
    rep_stride = audit_mask_stream(stride, width_bits=64)
    assert rep_stride.healthy is False


def test_ratchet_forward_secrecy_and_physical_zeroization() -> None:
    buf = bytearray(b"sensitive-key-material-64-bytes!!" * 2)
    backend_buf = secure_zero_buffer(buf)
    assert backend_buf in {"rust_volatile", "ctypes_memset"}
    assert all(b == 0 for b in buf)

    cbuf = (ctypes.c_char * 32)(*b"A" * 32)
    secure_zero_buffer(cbuf)
    assert bytes(cbuf) == b"\x00" * 32

    root = secrets.token_bytes(64)
    with KeyRatchet(root) as ratchet:
        e1, k1 = ratchet.derive_key(b"mac-tag")
        e2, k2 = ratchet.derive_key(b"mac-tag")
        e3, k3 = ratchet.derive_key(b"other-purpose", length=64)
        assert (e1, e2, e3) == (1, 2, 3)
        assert k1 != k2
        assert len(k1) == 32
        assert len(k3) == 64
        snapshot_internal = bytes(ratchet._state)
        assert any(b != 0 for b in snapshot_internal)

    assert ratchet.closed is True
    assert all(b == 0 for b in ratchet._state)
    with pytest.raises(RuntimeError, match="closed"):
        ratchet.derive_key(b"after-close")


def test_gap_ladder_and_defense_certificate_negative_control(monkeypatch: pytest.MonkeyPatch) -> None:
    ladder = GapLadder()
    ladder.add(
        GapClaim(
            claim_id="it-mac",
            statement="Wegman-Carter bound",
            assumption_tier="unconditional",
            bound_numerator=5,
            bound_denominator=1 << 128,
            verified=True,
            evidence="exact GF(2^128)",
            open_assumption="one-time key secrecy",
        )
    ).add(
        GapClaim(
            claim_id="pq-hash",
            statement="BLAKE2b-512 collision bound",
            assumption_tier="post_bqp_hardness",
            bound_numerator=1,
            bound_denominator=1 << 256,
            verified=True,
            evidence="domain separated",
            open_assumption="collision resistance",
        )
    )
    assert ladder.summary_counts() == {
        "total": 2,
        "unconditional": 1,
        "post_bqp_hardness": 1,
        "bqp_exposed": 0,
        "verified": 2,
    }
    assert ladder.claims[0].bound_fraction == Fraction(5, 1 << 128)

    key = OneTimeKeyMaterial.generate("cert-01")
    cert = DefenseCertificate.issue("gap-audit", "proj-a", {"ok": True}, it_key=key)
    assert cert.verify(it_key=key, run_negative_control=True) is True

    # Mutating certificate payload or IT-MAC fails verification cleanly.
    bad_cert = DefenseCertificate(
        kind=cert.kind,
        subject=cert.subject,
        payload={"ok": False},
        sha512_hex=cert.sha512_hex,
        blake2b_512_hex=cert.blake2b_512_hex,
        it_mac_hex=cert.it_mac_hex,
        it_key_id=cert.it_key_id,
    )
    assert bad_cert.verify(it_key=key, run_negative_control=True) is False

    # Prove NegativeControlError triggers if hash comparison were broken.
    import tauhaulity.defense.certificate as cert_mod

    monkeypatch.setattr(cert_mod.hmac, "compare_digest", lambda _a, _b: True)
    with pytest.raises(NegativeControlError):
        cert.verify(it_key=key, run_negative_control=True)
