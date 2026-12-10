"""Strict constant-time AND hybrid signature gate for LIB Circuit envelopes.

Every signed CIRC envelope binds its full header and chunked ciphertext stream
through a domain-separated SHA-512 transcript digest signed under BOTH:

1. Classical Ed25519 (RFC 8032), and
2. Post-quantum SLH-DSA-SHA2-128s (FIPS 205) or ML-DSA-87 (FIPS 204).

Verification unconditionally executes BOTH signature verifiers (never
short-circuiting via boolean ``and``) and combines their results via bitwise
conjunction ``bool(int(ed_ok) & int(pqc_ok))`` before releasing any plaintext.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Final

from tauhaulity.circuit._native_abi import (
    ED25519_PK_SIZE,
    ED25519_SEED_SIZE,
    ED25519_SIG_SIZE,
    MLDSA87_PK_SIZE,
    MLDSA87_SIG_SIZE,
    MLDSA87_SK_SIZE,
    SLHDSA_SHA2_128S_PK_SIZE,
    SLHDSA_SHA2_128S_SIG_SIZE,
    SLHDSA_SHA2_128S_SK_SIZE,
    ed25519_sign,
    ed25519_verify,
    mldsa87_sign,
    mldsa87_verify,
    slhdsa_sha2_128s_sign,
    slhdsa_sha2_128s_verify,
)

ALG_SLH_DSA_SHA2_128S: Final[str] = "SLH-DSA-SHA2-128s"
ALG_ML_DSA_87: Final[str] = "ML-DSA-87"
SUPPORTED_PQC_ALGORITHMS: Final[frozenset[str]] = frozenset(
    {ALG_SLH_DSA_SHA2_128S, ALG_ML_DSA_87}
)

TRANSCRIPT_DOMAIN: Final[bytes] = b"LIB-CIRCUIT-SIG-V1\x00"
SIG_WIRE_MAGIC: Final[bytes] = b"CSIG"
SIG_WIRE_VERSION: Final[int] = 1
_ALG_TO_ID: Final[dict[str, int]] = {
    ALG_SLH_DSA_SHA2_128S: 1,
    ALG_ML_DSA_87: 2,
}
_ID_TO_ALG: Final[dict[int, str]] = {
    1: ALG_SLH_DSA_SHA2_128S,
    2: ALG_ML_DSA_87,
}
_ALG_SIG_SIZES: Final[dict[str, int]] = {
    ALG_SLH_DSA_SHA2_128S: SLHDSA_SHA2_128S_SIG_SIZE,
    ALG_ML_DSA_87: MLDSA87_SIG_SIZE,
}
_ALG_PK_SIZES: Final[dict[str, int]] = {
    ALG_SLH_DSA_SHA2_128S: SLHDSA_SHA2_128S_PK_SIZE,
    ALG_ML_DSA_87: MLDSA87_PK_SIZE,
}
_ALG_SK_SIZES: Final[dict[str, int]] = {
    ALG_SLH_DSA_SHA2_128S: SLHDSA_SHA2_128S_SK_SIZE,
    ALG_ML_DSA_87: MLDSA87_SK_SIZE,
}
# Wire header: magic(4B) | version(1B) | alg_id(1B) | ed25519_sig(64B) | pqc_sig_len(uint32 BE)
_SIG_HEADER_STRUCT: Final[struct.Struct] = struct.Struct(">4sBB64sI")
_SIG_HEADER_SIZE: Final[int] = _SIG_HEADER_STRUCT.size  # 74 bytes


class HybridSignatureError(ValueError):
    """Raised when hybrid Ed25519 + PQC signature framing or verification fails."""


def _require_bytes(name: str, value: object, *, expected_len: int | None = None) -> bytes:
    """Validate that ``value`` is exact ``bytes`` with optional exact length."""

    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes, got {type(value).__name__}")
    if expected_len is not None and len(value) != expected_len:
        raise HybridSignatureError(f"{name} must be {expected_len} bytes, got {len(value)}")
    return value


@dataclass(frozen=True, slots=True)
class HybridSignature:
    """Dual classical (Ed25519) + post-quantum (SLH-DSA-SHA2-128s or ML-DSA-87) signature.

    Attributes:
        pqc_alg: Approved PQC signature algorithm identifier.
        ed25519_sig: 64-byte RFC 8032 Ed25519 signature over the transcript digest.
        pqc_sig: 7,856-byte SLH-DSA-SHA2-128s or 4,627-byte ML-DSA-87 signature.
    """

    pqc_alg: str
    ed25519_sig: bytes
    pqc_sig: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.pqc_alg, str) or self.pqc_alg not in SUPPORTED_PQC_ALGORITHMS:
            raise HybridSignatureError(f"Unsupported PQC signature algorithm: {self.pqc_alg!r}")
        _require_bytes("ed25519_sig", self.ed25519_sig, expected_len=ED25519_SIG_SIZE)
        expected_pqc_len = _ALG_SIG_SIZES[self.pqc_alg]
        _require_bytes("pqc_sig", self.pqc_sig, expected_len=expected_pqc_len)

    def to_bytes(self) -> bytes:
        """Serialize this hybrid signature into deterministic binary wire framing."""

        alg_id = _ALG_TO_ID[self.pqc_alg]
        header = _SIG_HEADER_STRUCT.pack(
            SIG_WIRE_MAGIC,
            SIG_WIRE_VERSION,
            alg_id,
            self.ed25519_sig,
            len(self.pqc_sig),
        )
        return header + self.pqc_sig

    @classmethod
    def from_bytes(cls, raw: bytes | bytearray | memoryview) -> HybridSignature:
        """Parse and fail-closed validate a serialized ``HybridSignature``."""

        if not isinstance(raw, (bytes, bytearray, memoryview)):
            raise TypeError(f"raw must be bytes-like, got {type(raw).__name__}")
        buf = bytes(raw)
        if len(buf) < _SIG_HEADER_SIZE:
            raise HybridSignatureError(
                f"Truncated hybrid signature header: expected at least {_SIG_HEADER_SIZE} bytes, "
                f"got {len(buf)}"
            )
        magic, version, alg_id, ed_sig, pqc_len = _SIG_HEADER_STRUCT.unpack_from(buf, 0)
        if magic != SIG_WIRE_MAGIC:
            raise HybridSignatureError(f"Invalid hybrid signature magic: {magic!r}")
        if version != SIG_WIRE_VERSION:
            raise HybridSignatureError(f"Unsupported hybrid signature version: {version}")
        pqc_alg = _ID_TO_ALG.get(alg_id)
        if pqc_alg is None:
            raise HybridSignatureError(f"Unknown hybrid signature PQC algorithm id: {alg_id}")
        expected_pqc_len = _ALG_SIG_SIZES[pqc_alg]
        if pqc_len != expected_pqc_len:
            raise HybridSignatureError(
                f"Invalid PQC signature length {pqc_len} for {pqc_alg}; expected {expected_pqc_len}"
            )
        if len(buf) != _SIG_HEADER_SIZE + pqc_len:
            raise HybridSignatureError(
                f"Hybrid signature size mismatch: expected {_SIG_HEADER_SIZE + pqc_len} bytes, "
                f"got {len(buf)}"
            )
        pqc_sig = buf[_SIG_HEADER_SIZE:]
        return cls(pqc_alg=pqc_alg, ed25519_sig=ed_sig, pqc_sig=pqc_sig)


def compute_transcript_digest(header_and_chunks: bytes) -> bytes:
    """Compute domain-separated ``SHA-512(b'LIB-CIRCUIT-SIG-V1\\x00' || header_and_chunks)``."""

    checked = _require_bytes("header_and_chunks", header_and_chunks)
    return hashlib.sha512(TRANSCRIPT_DOMAIN + checked).digest()


def sign_hybrid_transcript(
    transcript: bytes,
    *,
    ed25519_seed: bytes,
    pqc_sk: bytes,
    pqc_alg: str = ALG_SLH_DSA_SHA2_128S,
) -> HybridSignature:
    """Sign ``transcript`` under BOTH Ed25519 and the selected PQC algorithm.

    Args:
        transcript: Serialized CIRC header + chunked ciphertext bytes.
        ed25519_seed: 32-byte RFC 8032 Ed25519 private seed.
        pqc_sk: 64-byte SLH-DSA-SHA2-128s or 4,896-byte ML-DSA-87 secret key.
        pqc_alg: Either ``'SLH-DSA-SHA2-128s'`` (default) or ``'ML-DSA-87'``.

    Returns:
        Frozen ``HybridSignature`` containing both classical and PQC signatures.
    """

    if not isinstance(pqc_alg, str) or pqc_alg not in SUPPORTED_PQC_ALGORITHMS:
        raise HybridSignatureError(f"Unsupported PQC signature algorithm: {pqc_alg!r}")
    checked_seed = _require_bytes("ed25519_seed", ed25519_seed, expected_len=ED25519_SEED_SIZE)
    checked_pqc_sk = _require_bytes("pqc_sk", pqc_sk, expected_len=_ALG_SK_SIZES[pqc_alg])
    digest = compute_transcript_digest(transcript)

    ed_sig = ed25519_sign(checked_seed, digest)
    if pqc_alg == ALG_SLH_DSA_SHA2_128S:
        pqc_sig = slhdsa_sha2_128s_sign(checked_pqc_sk, digest)
    else:
        pqc_sig = mldsa87_sign(checked_pqc_sk, digest)

    return HybridSignature(pqc_alg=pqc_alg, ed25519_sig=ed_sig, pqc_sig=pqc_sig)


def verify_hybrid_signature_and(
    transcript: bytes,
    signature: HybridSignature,
    *,
    ed25519_pk: bytes,
    pqc_pk: bytes,
) -> bool:
    """Verify classical Ed25519 AND PQC signatures unconditionally without short-circuiting.

    Both verification routines are ALWAYS invoked regardless of whether the first
    returns ``False``, eliminating branch-timing leakage about which half failed.

    Returns:
        ``True`` if and only if BOTH Ed25519 and PQC signatures verify cleanly.
    """

    if not isinstance(signature, HybridSignature):
        raise TypeError(f"signature must be HybridSignature, got {type(signature).__name__}")
    checked_ed_pk = _require_bytes("ed25519_pk", ed25519_pk, expected_len=ED25519_PK_SIZE)
    checked_pqc_pk = _require_bytes(
        "pqc_pk", pqc_pk, expected_len=_ALG_PK_SIZES[signature.pqc_alg]
    )
    digest = compute_transcript_digest(transcript)

    ed_ok = bool(ed25519_verify(checked_ed_pk, digest, signature.ed25519_sig))
    if signature.pqc_alg == ALG_SLH_DSA_SHA2_128S:
        pqc_ok = bool(slhdsa_sha2_128s_verify(checked_pqc_pk, digest, signature.pqc_sig))
    else:
        pqc_ok = bool(mldsa87_verify(checked_pqc_pk, digest, signature.pqc_sig))

    return bool(int(ed_ok) & int(pqc_ok))


def enforce_hybrid_signature_and(
    transcript: bytes,
    signature: HybridSignature,
    *,
    ed25519_pk: bytes,
    pqc_pk: bytes,
) -> None:
    """Enforce strict AND hybrid signature verification, raising ``HybridSignatureError`` on failure."""

    ok = verify_hybrid_signature_and(
        transcript,
        signature,
        ed25519_pk=ed25519_pk,
        pqc_pk=pqc_pk,
    )
    if not ok:
        raise HybridSignatureError(
            f"Hybrid AND signature verification failed for Ed25519 + {signature.pqc_alg}"
        )


__all__ = [
    "ALG_ML_DSA_87",
    "ALG_SLH_DSA_SHA2_128S",
    "SIG_WIRE_MAGIC",
    "SIG_WIRE_VERSION",
    "SUPPORTED_PQC_ALGORITHMS",
    "TRANSCRIPT_DOMAIN",
    "HybridSignature",
    "HybridSignatureError",
    "compute_transcript_digest",
    "enforce_hybrid_signature_and",
    "sign_hybrid_transcript",
    "verify_hybrid_signature_and",
]
