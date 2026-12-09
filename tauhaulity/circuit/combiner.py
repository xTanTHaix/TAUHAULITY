"""Stdlib RFC 5869 HKDF-SHA-512 Dual-PRF combiner and chunk nonce derivation."""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass

from tauhaulity.circuit.policy import CircuitPolicyError, CircuitSuiteId, DowngradeError

SHA512_DIGEST_SIZE: int = 64
_KNOWN_SUITE_IDS: frozenset[int] = frozenset(int(item) for item in CircuitSuiteId)
MAX_HKDF_EXPAND_LENGTH: int = 255 * SHA512_DIGEST_SIZE
SALT_SIZE: int = 32
CLASSICAL_SS_SIZE: int = 32
PQC_SS_SIZE: int = 32
CLASSICAL_CT_SIZE: int = 32
PQC_CT_SIZE: int = 1568
FEK_SIZE: int = 32
BASE_NONCE_SIZE: int = 32
DEFAULT_COMBINER_LABEL: bytes = b"LIB-CIRCUIT-V1"


def _require_bytes(name: str, value: object, *, expected_len: int | None = None) -> bytes:
    """Validate that value is an exact bytes object with optional length constraint."""

    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes, got {type(value).__name__}")
    if expected_len is not None and len(value) != expected_len:
        raise ValueError(f"{name} must be {expected_len} bytes, got {len(value)}")
    return value


def _require_uint(name: str, value: object, *, max_value: int) -> int:
    """Validate that value is a non-bool integer within [0, max_value]."""

    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be int, got {type(value).__name__}")
    if value < 0 or value > max_value:
        raise ValueError(f"{name} must be in [0, {max_value}], got {value}")
    return value


@dataclass(frozen=True, slots=True)
class DerivedCircuitKeys:
    """Session keys produced by the LIB Circuit Dual-PRF KEM combiner.

    Attributes:
        fek: 32-byte (256-bit) File Encryption Key.
        base_nonce: 32-byte (256-bit) base nonce seed for per-chunk derivation.
    """

    fek: bytes
    base_nonce: bytes

    def __post_init__(self) -> None:
        _require_bytes("fek", self.fek, expected_len=FEK_SIZE)
        _require_bytes("base_nonce", self.base_nonce, expected_len=BASE_NONCE_SIZE)


def hkdf_sha512_extract(salt: bytes, ikm: bytes) -> bytes:
    """Execute RFC 5869 Section 2.2 HKDF-Extract using HMAC-SHA-512.

    Args:
        salt: Optional salt bytes; empty bytes expands to 64 zero bytes per RFC 5869.
        ikm: Input keying material bytes.

    Returns:
        A 64-byte pseudorandom key (PRK).

    Raises:
        TypeError: If salt or ikm is not bytes.
    """

    checked_salt = _require_bytes("salt", salt)
    checked_ikm = _require_bytes("ikm", ikm)
    actual_salt = checked_salt if checked_salt else (b"\x00" * SHA512_DIGEST_SIZE)
    return hmac.new(actual_salt, checked_ikm, hashlib.sha512).digest()


def hkdf_sha512_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """Execute RFC 5869 Section 2.3 HKDF-Expand using HMAC-SHA-512.

    Args:
        prk: Pseudorandom key bytes of length >= 64 (SHA-512 HashLen per RFC 5869 Section 2.3).
        info: Context and application-specific info bytes.
        length: Output keying material byte count in [0, 255 * 64].

    Returns:
        Output keying material of exact length ``length``.

    Raises:
        TypeError: If arguments have invalid types.
        ValueError: If len(prk) < 64 or length is outside [0, 16320].
    """

    checked_prk = _require_bytes("prk", prk)
    if len(checked_prk) < SHA512_DIGEST_SIZE:
        raise ValueError(
            f"prk must be at least {SHA512_DIGEST_SIZE} bytes per RFC 5869 Section 2.3, "
            f"got {len(checked_prk)}"
        )
    checked_info = _require_bytes("info", info)
    checked_len = _require_uint("length", length, max_value=MAX_HKDF_EXPAND_LENGTH)

    if checked_len == 0:
        return b""

    blocks_needed = (checked_len + SHA512_DIGEST_SIZE - 1) // SHA512_DIGEST_SIZE
    previous_block = b""
    okm_parts: list[bytes] = []
    for counter in range(1, blocks_needed + 1):
        previous_block = hmac.new(
            checked_prk,
            previous_block + checked_info + bytes((counter,)),
            hashlib.sha512,
        ).digest()
        okm_parts.append(previous_block)
    return b"".join(okm_parts)[:checked_len]


def combine_hybrid_secrets(
    salt: bytes,
    ss_cl: bytes,
    ss_pqc: bytes,
    ct_cl: bytes,
    ct_pqc: bytes,
    suite_id: int,
    label: bytes = DEFAULT_COMBINER_LABEL,
) -> DerivedCircuitKeys:
    """Bind classical and PQC KEM transcripts via Dual-PRF HKDF-SHA-512.

    Constructs:
        IKM = ss_cl || ss_pqc || ct_cl || ct_pqc || uint16_be(suite_id) || label
        PRK = HKDF-SHA512-Extract(salt, IKM)
        OKM = HKDF-SHA512-Expand(PRK, label, 64)

    Args:
        salt: 32-byte envelope context salt.
        ss_cl: 32-byte classical shared secret (X25519).
        ss_pqc: 32-byte PQC shared secret (ML-KEM-1024).
        ct_cl: 32-byte classical ephemeral public key / ciphertext.
        ct_pqc: 1,568-byte ML-KEM-1024 ciphertext.
        suite_id: Approved uint16 cipher suite identifier.
        label: Non-empty domain separator bytes (default: b"LIB-CIRCUIT-V1").

    Returns:
        DerivedCircuitKeys containing 32-byte ``fek`` and 32-byte ``base_nonce``.

    Raises:
        TypeError: If inputs have incorrect types.
        ValueError: If any input violates exact byte lengths or numeric bounds.
        CircuitPolicyError: If suite_id is out of uint16 range.
        DowngradeError: If suite_id is not a recognized CircuitSuiteId.
    """

    checked_salt = _require_bytes("salt", salt, expected_len=SALT_SIZE)
    checked_ss_cl = _require_bytes("ss_cl", ss_cl, expected_len=CLASSICAL_SS_SIZE)
    checked_ss_pqc = _require_bytes("ss_pqc", ss_pqc, expected_len=PQC_SS_SIZE)
    checked_ct_cl = _require_bytes("ct_cl", ct_cl, expected_len=CLASSICAL_CT_SIZE)
    checked_ct_pqc = _require_bytes("ct_pqc", ct_pqc, expected_len=PQC_CT_SIZE)
    if not isinstance(suite_id, int) or isinstance(suite_id, bool):
        raise TypeError(f"suite_id must be int, got {type(suite_id).__name__}")
    if suite_id < 0 or suite_id > 0xFFFF:
        raise CircuitPolicyError(f"suite_id must be in [0, 65535], got {suite_id}")
    if int(suite_id) not in _KNOWN_SUITE_IDS:
        raise DowngradeError(f"Unsupported or disallowed cipher suite id: 0x{suite_id:04x}")
    checked_suite = int(suite_id)
    checked_label = _require_bytes("label", label)
    if not checked_label:
        raise ValueError("label must not be empty")

    ikm = b"".join(
        (
            checked_ss_cl,
            checked_ss_pqc,
            checked_ct_cl,
            checked_ct_pqc,
            struct.pack(">H", checked_suite),
            checked_label,
        )
    )
    prk = hkdf_sha512_extract(checked_salt, ikm)
    okm = hkdf_sha512_expand(prk, checked_label, FEK_SIZE + BASE_NONCE_SIZE)
    return DerivedCircuitKeys(fek=okm[:FEK_SIZE], base_nonce=okm[FEK_SIZE:])


def derive_chunk_nonce(
    base_nonce: bytes,
    chunk_index: int,
    is_final: bool,
    *,
    nonce_len: int = 24,
) -> bytes:
    """Derive a collision-free per-chunk AEAD nonce with final-chunk domain tagging.

    Encodes ``(is_final_byte || uint64_be(chunk_index))`` in the trailing 9 bytes
    of a zero-padded mask of length ``nonce_len``, then XORs with ``base_nonce[:nonce_len]``.

    Args:
        base_nonce: Base nonce bytes of length >= ``nonce_len`` (32 bytes standard).
        chunk_index: Zero-based 64-bit unsigned chunk counter.
        is_final: True exclusively for the terminal chunk in the stream.
        nonce_len: Target AEAD nonce length in bytes (24 for XChaCha20, 12 for AES-GCM).

    Returns:
        Per-chunk nonce bytes of exact length ``nonce_len``.

    Raises:
        TypeError: If argument types are invalid.
        ValueError: If nonce_len < 9, base_nonce is too short, or chunk_index overflows uint64.
    """

    checked_base = _require_bytes("base_nonce", base_nonce)
    checked_nonce_len = _require_uint("nonce_len", nonce_len, max_value=BASE_NONCE_SIZE)
    if checked_nonce_len < 9:
        raise ValueError(f"nonce_len must be at least 9 bytes, got {checked_nonce_len}")
    if len(checked_base) < checked_nonce_len:
        raise ValueError(
            f"base_nonce length ({len(checked_base)}) must be >= nonce_len ({checked_nonce_len})"
        )
    checked_index = _require_uint("chunk_index", chunk_index, max_value=(1 << 64) - 1)
    if not isinstance(is_final, bool):
        raise TypeError(f"is_final must be bool, got {type(is_final).__name__}")

    final_tag = bytes((0x01 if is_final else 0x00,))
    mask = (b"\x00" * (checked_nonce_len - 9)) + final_tag + struct.pack(">Q", checked_index)
    return bytes(b ^ m for b, m in zip(checked_base[:checked_nonce_len], mask, strict=True))
