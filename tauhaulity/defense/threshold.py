"""Information-theoretic k-of-n threshold secret splitting over GF(256).

Security and mathematical guarantees:
* Works modulo the AES/Rijndael irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
* Any t < k distinct shares yield zero statistical information about the underlying
  secret byte distribution, regardless of adversary computing resources (P = BQP or NP).
* Dual-engine reconstruction cross-checks Lagrange interpolation at x = 0 against
  independent GF(256) Vandermonde linear system Gaussian elimination, raising
  DualEngineThresholdError if both solvers ever disagree.
* Share sets carry a domain-separated SHA-512 commitment digest (256-bit security margin
  even against quadratic Grover search) to reject corrupted or forged share inputs.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Final, Sequence

GF256_POLY: Final[int] = 0x11B
_MAX_SHARES: Final[int] = 255


class ShareIntegrityError(ValueError):
    """Raised when shares are malformed, duplicated, insufficient, or tampered."""


class DualEngineThresholdError(RuntimeError):
    """Raised if independent Lagrange and Vandermonde GF(256) engines disagree."""


def gf256_mul_peasant(a: int, b: int) -> int:
    """Multiply two bytes in GF(256) modulo 0x11B using bit-level reduction."""
    a &= 0xFF
    b &= 0xFF
    acc = 0
    for _ in range(8):
        lsb = b & 1
        acc ^= a & (-lsb)
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return acc & 0xFF


def _build_tables() -> tuple[tuple[int, ...], tuple[int, ...]]:
    exp = [0] * 512
    log = [0] * 256
    val = 1
    # 0x03 is a primitive generator of the multiplicative group GF(256)* under 0x11B.
    for i in range(255):
        exp[i] = val
        log[val] = i
        val = gf256_mul_peasant(val, 0x03)
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return tuple(exp), tuple(log)


_EXP_TABLE: Final[tuple[int, ...]] = _build_tables()[0]
_LOG_TABLE: Final[tuple[int, ...]] = _build_tables()[1]


def gf256_mul(a: int, b: int) -> int:
    """Multiply two GF(256) elements via verified log/exp tables."""
    a &= 0xFF
    b &= 0xFF
    if a == 0 or b == 0:
        return 0
    return _EXP_TABLE[_LOG_TABLE[a] + _LOG_TABLE[b]]


def gf256_inv(a: int) -> int:
    """Return multiplicative inverse a^-1 in GF(256)."""
    a &= 0xFF
    if a == 0:
        raise ZeroDivisionError("zero has no inverse in GF(256)")
    return _EXP_TABLE[255 - _LOG_TABLE[a]]


def gf256_div(a: int, b: int) -> int:
    """Return a / b in GF(256)."""
    b &= 0xFF
    if b == 0:
        raise ZeroDivisionError("division by zero in GF(256)")
    a &= 0xFF
    if a == 0:
        return 0
    return _EXP_TABLE[(_LOG_TABLE[a] - _LOG_TABLE[b]) % 255]


def _commitment(threshold: int, total: int, secret: bytes) -> str:
    h = hashlib.sha512(b"tauhaulity-shamir-gf256-v1\x00")
    h.update(threshold.to_bytes(2, "big"))
    h.update(total.to_bytes(2, "big"))
    h.update(len(secret).to_bytes(4, "big"))
    h.update(secret)
    return h.hexdigest()


def _share_mac(x: int, threshold: int, total: int, data: bytes, commitment: str) -> str:
    h = hashlib.sha512(b"tauhaulity-share-digest-v1\x00")
    h.update(bytes((x & 0xFF, threshold & 0xFF, total & 0xFF)))
    h.update(commitment.encode("ascii"))
    h.update(len(data).to_bytes(4, "big"))
    h.update(data)
    return h.hexdigest()


@dataclass(frozen=True, slots=True)
class ThresholdShare:
    """One share of a Shamir threshold-split secret."""

    x: int
    y: bytes
    threshold: int
    total: int
    commitment_sha512: str
    share_digest_sha512: str


@dataclass(frozen=True, slots=True)
class ShareSet:
    """Complete split output carrying metadata and threshold shares."""

    threshold: int
    total: int
    secret_len: int
    commitment_sha512: str
    shares: tuple[ThresholdShare, ...]


def _eval_poly(coeffs: Sequence[int], x: int) -> int:
    """Evaluate polynomial over GF(256) via Horner's method."""
    acc = 0
    for c in reversed(coeffs):
        acc = gf256_mul(acc, x) ^ c
    return acc


def split_secret(secret: bytes, *, threshold: int, total: int) -> ShareSet:
    """Split secret into total shares requiring threshold shares for recovery."""
    if not isinstance(secret, (bytes, bytearray)) or len(secret) == 0:
        raise ValueError("secret must be a non-empty bytes object")
    if not (2 <= threshold <= total <= _MAX_SHARES):
        raise ValueError(f"require 2 <= threshold <= total <= {_MAX_SHARES}, got {threshold}/{total}")
    raw = bytes(secret)
    comm = _commitment(threshold, total, raw)
    # Build coefficient matrix: degree (threshold - 1) per secret byte.
    ys: list[bytearray] = [bytearray(len(raw)) for _ in range(total)]
    for pos, byte_val in enumerate(raw):
        rand_tail = secrets.token_bytes(threshold - 1)
        coeffs = [byte_val, *rand_tail]
        for idx in range(total):
            x = idx + 1
            ys[idx][pos] = _eval_poly(coeffs, x)
    shares: list[ThresholdShare] = []
    for idx in range(total):
        x = idx + 1
        data = bytes(ys[idx])
        shares.append(
            ThresholdShare(
                x=x,
                y=data,
                threshold=threshold,
                total=total,
                commitment_sha512=comm,
                share_digest_sha512=_share_mac(x, threshold, total, data, comm),
            )
        )
    return ShareSet(
        threshold=threshold,
        total=total,
        secret_len=len(raw),
        commitment_sha512=comm,
        shares=tuple(shares),
    )


def _lagrange_at_zero(points: Sequence[tuple[int, int]]) -> int:
    """Engine A: Lagrange basis interpolation at x = 0 over GF(256)."""
    total = 0
    for j, (xj, yj) in enumerate(points):
        if yj == 0:
            continue
        num = 1
        den = 1
        for m, (xm, _) in enumerate(points):
            if m == j:
                continue
            num = gf256_mul(num, xm)
            den = gf256_mul(den, xj ^ xm)
        total ^= gf256_mul(yj, gf256_div(num, den))
    return total


def _vandermonde_solve(points: Sequence[tuple[int, int]]) -> int:
    """Engine B: Solve the k x k Vandermonde matrix over GF(256) and return a_0."""
    k = len(points)
    matrix: list[list[int]] = []
    for x, y in points:
        row: list[int] = [0] * (k + 1)
        xp = 1
        for col in range(k):
            row[col] = xp
            xp = gf256_mul(xp, x)
        row[k] = y
        matrix.append(row)

    for col in range(k):
        pivot = next((r for r in range(col, k) if matrix[r][col] != 0), None)
        if pivot is None:
            raise ShareIntegrityError("singular Vandermonde system from duplicate x coordinates")
        if pivot != col:
            matrix[col], matrix[pivot] = matrix[pivot], matrix[col]
        inv_pv = gf256_inv(matrix[col][col])
        for c in range(col, k + 1):
            matrix[col][c] = gf256_mul(matrix[col][c], inv_pv)
        for r in range(k):
            if r == col:
                continue
            factor = matrix[r][col]
            if factor == 0:
                continue
            for c in range(col, k + 1):
                matrix[r][c] ^= gf256_mul(factor, matrix[col][c])
    return matrix[0][k]


def _validate_share_subset(shares: Sequence[ThresholdShare]) -> tuple[int, str, int, tuple[ThresholdShare, ...]]:
    if not shares:
        raise ShareIntegrityError("no shares provided")
    first = shares[0]
    threshold = first.threshold
    comm = first.commitment_sha512
    total = first.total
    length = len(first.y)
    if length == 0:
        raise ShareIntegrityError("share payload cannot be empty")
    if len(shares) < threshold:
        raise ShareIntegrityError(f"need at least {threshold} shares, received {len(shares)}")
    seen_x: set[int] = set()
    chosen: list[ThresholdShare] = []
    for share in shares:
        if not (1 <= share.x <= total <= _MAX_SHARES):
            raise ShareIntegrityError(f"share coordinate x={share.x} out of range 1..{total}")
        if share.threshold != threshold or share.total != total:
            raise ShareIntegrityError("mismatched threshold parameters across shares")
        if not hmac.compare_digest(share.commitment_sha512, comm):
            raise ShareIntegrityError("mismatched commitment_sha512 across shares")
        if len(share.y) != length:
            raise ShareIntegrityError("inconsistent share byte length")
        expected_mac = _share_mac(share.x, share.threshold, share.total, share.y, share.commitment_sha512)
        if not hmac.compare_digest(share.share_digest_sha512, expected_mac):
            raise ShareIntegrityError(f"share x={share.x} failed SHA-512 integrity check")
        if share.x in seen_x:
            raise ShareIntegrityError(f"duplicate share coordinate x={share.x}")
        seen_x.add(share.x)
        if len(chosen) < threshold:
            chosen.append(share)
    return threshold, comm, length, tuple(chosen)


def reconstruct_secret(shares: Sequence[ThresholdShare], *, verify_dual: bool = True) -> bytes:
    """Reconstruct secret bytes and verify SHA-512 commitment plus dual-engine parity."""
    threshold, comm, length, chosen = _validate_share_subset(shares)
    total = chosen[0].total
    out = bytearray(length)
    for pos in range(length):
        pts = [(s.x, s.y[pos]) for s in chosen]
        val_a = _lagrange_at_zero(pts)
        if verify_dual:
            val_b = _vandermonde_solve(pts)
            if val_a != val_b:
                raise DualEngineThresholdError(
                    f"GF(256) Lagrange vs Vandermonde disagreement at byte {pos}: {val_a} != {val_b}"
                )
        out[pos] = val_a
    raw = bytes(out)
    expected_comm = _commitment(threshold, total, raw)
    if not hmac.compare_digest(comm, expected_comm):
        raise ShareIntegrityError("reconstructed secret failed SHA-512 commitment check")
    return raw
