"""Native Rust C-ABI bridge and verified pure-Python stdlib PQC/AEAD primitives.

Provides zero-third-party-dependency implementations of every Phase 3 LIB Circuit
cryptographic primitive compliant with NIST and IETF standards:

* AES-256-GCM (FIPS 197 + NIST SP 800-38D)
* X25519 (RFC 7748)
* Ed25519 (RFC 8032, strict canonical encoding & S < L check)
* ML-KEM-1024 (FIPS 203, with modulus check and implicit rejection)
* ML-DSA-87 (FIPS 204, pure ML-DSA + internal ACVP entrypoints)
* SLH-DSA-SHA2-128s (FIPS 205, pure SLH-DSA + internal ACVP entrypoints)

When the verified ``tauhaulity_silicon_shield`` native cdylib is loaded and
exports the corresponding Phase 3 C-ABI symbol (and passes load-time/first-use
parity checks), calls automatically dispatch to the Rust implementation;
otherwise they transparently execute the pure-Python stdlib implementation.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import math
import os
import struct
import threading
import weakref
from typing import Any, Final

from tauhaulity.circuit.aead import AeadAuthenticationError
from tauhaulity.primitives.loader import MAX_FFI_BUFFER_BYTES, get_native_cdylib

# =============================================================================
# Public size constants
# =============================================================================

AES256_GCM_KEY_SIZE: Final[int] = 32
AES256_GCM_NONCE_SIZE: Final[int] = 12
AES256_GCM_TAG_SIZE: Final[int] = 16

X25519_KEY_SIZE: Final[int] = 32
ED25519_SEED_SIZE: Final[int] = 32
ED25519_PK_SIZE: Final[int] = 32
ED25519_SIG_SIZE: Final[int] = 64

MLKEM1024_SEED_SIZE: Final[int] = 32
MLKEM1024_EK_SIZE: Final[int] = 1568
MLKEM1024_DK_SIZE: Final[int] = 3168
MLKEM1024_CT_SIZE: Final[int] = 1568
MLKEM1024_SS_SIZE: Final[int] = 32

MLDSA87_SEED_SIZE: Final[int] = 32
MLDSA87_RND_SIZE: Final[int] = 32
MLDSA87_PK_SIZE: Final[int] = 2592
MLDSA87_SK_SIZE: Final[int] = 4896
MLDSA87_SIG_SIZE: Final[int] = 4627

SLHDSA_SHA2_128S_N: Final[int] = 16
SLHDSA_SHA2_128S_PK_SIZE: Final[int] = 32
SLHDSA_SHA2_128S_SK_SIZE: Final[int] = 64
SLHDSA_SHA2_128S_SIG_SIZE: Final[int] = 7856

_CONFIGURED_LIBS: weakref.WeakSet[Any] = weakref.WeakSet()
_CONFIG_LOCK: Final[threading.Lock] = threading.Lock()
_PARITY_CACHE: weakref.WeakKeyDictionary[Any, dict[str, bool]] = weakref.WeakKeyDictionary()


def _get_parity_cache(lib: ctypes.CDLL, algo: str) -> bool | None:
    """Read cached native parity status for ``(lib, algo)`` without ``id()`` reuse hazards."""

    with _CONFIG_LOCK:
        per_lib = _PARITY_CACHE.get(lib)
        return None if per_lib is None else per_lib.get(algo)


def _set_parity_cache(lib: ctypes.CDLL, algo: str, ok: bool) -> None:
    """Record native parity status keyed weakly by ``lib`` so GC'd CDLLs auto-evict."""

    with _CONFIG_LOCK:
        per_lib = _PARITY_CACHE.get(lib)
        if per_lib is None:
            per_lib = {}
            _PARITY_CACHE[lib] = per_lib
        per_lib[algo] = ok


def _require_bytes(name: str, value: object, *, expected_len: int | None = None) -> bytes:
    """Validate that ``value`` is exact ``bytes`` with optional exact length."""

    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes, got {type(value).__name__}")
    if expected_len is not None and len(value) != expected_len:
        raise ValueError(f"{name} must be {expected_len} bytes, got {len(value)}")
    return value


# =============================================================================
# ctypes C-ABI symbol configuration for Phase 3 Rust exports
# =============================================================================


def _configure_phase3_symbols(lib: ctypes.CDLL) -> None:
    """Configure explicit ctypes prototypes for any Phase 3 symbols present on ``lib``."""

    with _CONFIG_LOCK:
        if lib in _CONFIGURED_LIBS:
            return
        specs: tuple[tuple[str, list[Any], Any], ...] = (
            (
                "tauhaulity_aes256_gcm_seal",
                [
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_void_p,
                    ctypes.c_size_t,
                    ctypes.POINTER(ctypes.c_size_t),
                ],
                ctypes.c_int,
            ),
            (
                "tauhaulity_aes256_gcm_open",
                [
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_void_p,
                    ctypes.c_size_t,
                    ctypes.POINTER(ctypes.c_size_t),
                ],
                ctypes.c_int,
            ),
            (
                "tauhaulity_x25519_public_key",
                [ctypes.c_char_p, ctypes.c_void_p],
                ctypes.c_int,
            ),
            (
                "tauhaulity_x25519_shared_secret",
                [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p],
                ctypes.c_int,
            ),
            (
                "tauhaulity_ed25519_public_key",
                [ctypes.c_char_p, ctypes.c_void_p],
                ctypes.c_int,
            ),
            (
                "tauhaulity_ed25519_sign",
                [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p],
                ctypes.c_int,
            ),
            (
                "tauhaulity_ed25519_verify",
                [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p],
                ctypes.c_int,
            ),
            (
                "tauhaulity_mlkem1024_keygen",
                [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p],
                ctypes.c_int,
            ),
            (
                "tauhaulity_mlkem1024_encaps",
                [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p],
                ctypes.c_int,
            ),
            (
                "tauhaulity_mlkem1024_decaps",
                [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p],
                ctypes.c_int,
            ),
            (
                "tauhaulity_mldsa87_keygen",
                [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p],
                ctypes.c_int,
            ),
            (
                "tauhaulity_mldsa87_sign",
                [
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_char_p,
                    ctypes.c_void_p,
                ],
                ctypes.c_int,
            ),
            (
                "tauhaulity_mldsa87_verify",
                [
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_char_p,
                ],
                ctypes.c_int,
            ),
            (
                "tauhaulity_slhdsa_sha2_128s_keygen",
                [
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                ],
                ctypes.c_int,
            ),
            (
                "tauhaulity_slhdsa_sha2_128s_sign",
                [
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_char_p,
                    ctypes.c_void_p,
                ],
                ctypes.c_int,
            ),
            (
                "tauhaulity_slhdsa_sha2_128s_verify",
                [
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_char_p,
                ],
                ctypes.c_int,
            ),
            (
                "tauhaulity_dudect_ct_eq_tstat",
                [ctypes.c_size_t],
                ctypes.c_double,
            ),
        )
        for name, argtypes, restype in specs:
            sym = getattr(lib, name, None)
            if sym is not None:
                sym.argtypes = argtypes
                sym.restype = restype
        _CONFIGURED_LIBS.add(lib)


def _get_native_symbol(name: str) -> tuple[ctypes.CDLL, Any] | None:
    """Return ``(lib, symbol)`` when the verified Rust cdylib exports ``name``."""

    lib = get_native_cdylib()
    if lib is None:
        return None
    _configure_phase3_symbols(lib)
    sym = getattr(lib, name, None)
    if sym is None:
        return None
    return lib, sym


def has_native_symbol(name: str) -> bool:
    """Return True when the verified Rust cdylib is loaded and exports ``name``."""

    return _get_native_symbol(name) is not None


# =============================================================================
# 1. Pure-Python AES-256-GCM (FIPS 197 + NIST SP 800-38D)
# =============================================================================

_AES_SBOX: Final[tuple[int, ...]] = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_RCON: Final[tuple[int, ...]] = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80)
_BE_U32X4: Final[struct.Struct] = struct.Struct(">4I")
_BE_U32X8: Final[struct.Struct] = struct.Struct(">8I")


def _build_aes_tables() -> tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...], tuple[int, ...]]:
    te0: list[int] = []
    te1: list[int] = []
    te2: list[int] = []
    te3: list[int] = []
    for s in _AES_SBOX:
        s2 = ((s << 1) ^ 0x1B) & 0xFF if (s & 0x80) else (s << 1) & 0xFF
        s3 = s2 ^ s
        te0.append((s2 << 24) | (s << 16) | (s << 8) | s3)
        te1.append((s3 << 24) | (s2 << 16) | (s << 8) | s)
        te2.append((s << 24) | (s3 << 16) | (s2 << 8) | s)
        te3.append((s << 24) | (s << 16) | (s3 << 8) | s2)
    return tuple(te0), tuple(te1), tuple(te2), tuple(te3)


_AES_TE0, _AES_TE1, _AES_TE2, _AES_TE3 = _build_aes_tables()


def _aes256_expand_key(key: bytes) -> tuple[int, ...]:
    """Expand a 32-byte AES-256 key into 60 big-endian 32-bit round key words."""

    sbox = _AES_SBOX
    rcon = _AES_RCON
    w = list(_BE_U32X8.unpack(key))
    for idx in range(8, 60):
        temp = w[idx - 1]
        rem = idx & 7
        if rem == 0:
            temp = (
                (sbox[(temp >> 16) & 0xFF] << 24)
                | (sbox[(temp >> 8) & 0xFF] << 16)
                | (sbox[temp & 0xFF] << 8)
                | sbox[(temp >> 24) & 0xFF]
            ) ^ (rcon[idx >> 3] << 24)
        elif rem == 4:
            temp = (
                (sbox[(temp >> 24) & 0xFF] << 24)
                | (sbox[(temp >> 16) & 0xFF] << 16)
                | (sbox[(temp >> 8) & 0xFF] << 8)
                | sbox[temp & 0xFF]
            )
        w.append(w[idx - 8] ^ temp)
    return tuple(w)


def _aes256_encrypt_block(rk: tuple[int, ...], block: bytes) -> bytes:
    """Encrypt one 16-byte block with pre-expanded AES-256 round keys (FIPS 197)."""

    te0 = _AES_TE0
    te1 = _AES_TE1
    te2 = _AES_TE2
    te3 = _AES_TE3
    sbox = _AES_SBOX

    b0, b1, b2, b3 = _BE_U32X4.unpack(block)
    t0 = b0 ^ rk[0]
    t1 = b1 ^ rk[1]
    t2 = b2 ^ rk[2]
    t3 = b3 ^ rk[3]

    for r_off in range(4, 56, 4):
        s0 = te0[(t0 >> 24) & 0xFF] ^ te1[(t1 >> 16) & 0xFF] ^ te2[(t2 >> 8) & 0xFF] ^ te3[t3 & 0xFF] ^ rk[r_off]
        s1 = te0[(t1 >> 24) & 0xFF] ^ te1[(t2 >> 16) & 0xFF] ^ te2[(t3 >> 8) & 0xFF] ^ te3[t0 & 0xFF] ^ rk[r_off + 1]
        s2 = te0[(t2 >> 24) & 0xFF] ^ te1[(t3 >> 16) & 0xFF] ^ te2[(t0 >> 8) & 0xFF] ^ te3[t1 & 0xFF] ^ rk[r_off + 2]
        s3 = te0[(t3 >> 24) & 0xFF] ^ te1[(t0 >> 16) & 0xFF] ^ te2[(t1 >> 8) & 0xFF] ^ te3[t2 & 0xFF] ^ rk[r_off + 3]
        t0, t1, t2, t3 = s0, s1, s2, s3

    o0 = (
        (sbox[(t0 >> 24) & 0xFF] << 24)
        | (sbox[(t1 >> 16) & 0xFF] << 16)
        | (sbox[(t2 >> 8) & 0xFF] << 8)
        | sbox[t3 & 0xFF]
    ) ^ rk[56]
    o1 = (
        (sbox[(t1 >> 24) & 0xFF] << 24)
        | (sbox[(t2 >> 16) & 0xFF] << 16)
        | (sbox[(t3 >> 8) & 0xFF] << 8)
        | sbox[t0 & 0xFF]
    ) ^ rk[57]
    o2 = (
        (sbox[(t2 >> 24) & 0xFF] << 24)
        | (sbox[(t3 >> 16) & 0xFF] << 16)
        | (sbox[(t0 >> 8) & 0xFF] << 8)
        | sbox[t1 & 0xFF]
    ) ^ rk[58]
    o3 = (
        (sbox[(t3 >> 24) & 0xFF] << 24)
        | (sbox[(t0 >> 16) & 0xFF] << 16)
        | (sbox[(t1 >> 8) & 0xFF] << 8)
        | sbox[t2 & 0xFF]
    ) ^ rk[59]
    return _BE_U32X4.pack(o0, o1, o2, o3)


def _gcm_gctr(rk: tuple[int, ...], icb_prefix: bytes, start_counter: int, data: bytes) -> bytes:
    """Apply NIST SP 800-38D GCTR starting at ``icb_prefix || uint32_be(start_counter)``."""

    if not data:
        return b""
    out = bytearray(len(data))
    ctr = start_counter & 0xFFFFFFFF
    for offset in range(0, len(data), 16):
        ks = _aes256_encrypt_block(rk, icb_prefix + ctr.to_bytes(4, "big"))
        chunk = data[offset : offset + 16]
        for idx, b_val in enumerate(chunk):
            out[offset + idx] = b_val ^ ks[idx]
        ctr = (ctr + 1) & 0xFFFFFFFF
    return bytes(out)


def _ghash_128(h_bytes: bytes, aad: bytes, ct: bytes) -> bytes:
    """Compute NIST SP 800-38D GHASH using verified Rust GF(2^128) or pure-Python fallback."""

    from tauhaulity.defense.it_mac import ghash as _defense_ghash

    return _defense_ghash(h_bytes, aad, ct)


def aes256_gcm_seal_python(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Pure-Python FIPS 197 + NIST SP 800-38D AES-256-GCM seal."""

    checked_key = _require_bytes("key", key, expected_len=AES256_GCM_KEY_SIZE)
    checked_nonce = _require_bytes("nonce", nonce, expected_len=AES256_GCM_NONCE_SIZE)
    checked_pt = _require_bytes("plaintext", plaintext)
    checked_aad = _require_bytes("aad", aad)

    rk = _aes256_expand_key(checked_key)
    h_subkey = _aes256_encrypt_block(rk, b"\x00" * 16)
    j0 = checked_nonce + b"\x00\x00\x00\x01"
    ciphertext = _gcm_gctr(rk, checked_nonce, 2, checked_pt)
    s_hash = _ghash_128(h_subkey, checked_aad, ciphertext)
    e_j0 = _aes256_encrypt_block(rk, j0)
    tag = bytes(a ^ b for a, b in zip(s_hash, e_j0, strict=True))
    return ciphertext + tag


def aes256_gcm_open_python(
    key: bytes,
    nonce: bytes,
    ciphertext_and_tag: bytes,
    aad: bytes = b"",
) -> bytes:
    """Pure-Python FIPS 197 + NIST SP 800-38D AES-256-GCM authenticated decryption."""

    checked_key = _require_bytes("key", key, expected_len=AES256_GCM_KEY_SIZE)
    checked_nonce = _require_bytes("nonce", nonce, expected_len=AES256_GCM_NONCE_SIZE)
    checked_ct_tag = _require_bytes("ciphertext_and_tag", ciphertext_and_tag)
    checked_aad = _require_bytes("aad", aad)

    if len(checked_ct_tag) < AES256_GCM_TAG_SIZE:
        raise AeadAuthenticationError(
            f"Ciphertext shorter than {AES256_GCM_TAG_SIZE}-byte GCM tag: got {len(checked_ct_tag)} bytes"
        )

    ciphertext = checked_ct_tag[:-AES256_GCM_TAG_SIZE]
    provided_tag = checked_ct_tag[-AES256_GCM_TAG_SIZE:]

    rk = _aes256_expand_key(checked_key)
    h_subkey = _aes256_encrypt_block(rk, b"\x00" * 16)
    j0 = checked_nonce + b"\x00\x00\x00\x01"
    s_hash = _ghash_128(h_subkey, checked_aad, ciphertext)
    e_j0 = _aes256_encrypt_block(rk, j0)
    expected_tag = bytes(a ^ b for a, b in zip(s_hash, e_j0, strict=True))
    if not hmac.compare_digest(expected_tag, provided_tag):
        raise AeadAuthenticationError("AES-256-GCM authentication tag mismatch")
    return _gcm_gctr(rk, checked_nonce, 2, ciphertext)


def aes256_gcm_seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Seal ``plaintext`` and ``aad`` under AES-256-GCM using Rust native core or Python stdlib."""

    checked_key = _require_bytes("key", key, expected_len=AES256_GCM_KEY_SIZE)
    checked_nonce = _require_bytes("nonce", nonce, expected_len=AES256_GCM_NONCE_SIZE)
    checked_pt = _require_bytes("plaintext", plaintext)
    checked_aad = _require_bytes("aad", aad)

    needed = len(checked_pt) + AES256_GCM_TAG_SIZE
    native = _get_native_symbol("tauhaulity_aes256_gcm_seal")
    if (
        native is not None
        and needed <= MAX_FFI_BUFFER_BYTES
        and len(checked_aad) <= MAX_FFI_BUFFER_BYTES
    ):
        _lib, sym = native
        out = ctypes.create_string_buffer(needed)
        out_len = ctypes.c_size_t(0)
        status = int(
            sym(
                checked_key,
                checked_nonce,
                checked_pt,
                len(checked_pt),
                checked_aad,
                len(checked_aad),
                ctypes.cast(out, ctypes.c_void_p),
                needed,
                ctypes.byref(out_len),
            )
        )
        if status == 0 and int(out_len.value) == needed:
            return out.raw
    return aes256_gcm_seal_python(checked_key, checked_nonce, checked_pt, checked_aad)


def aes256_gcm_open(
    key: bytes,
    nonce: bytes,
    ciphertext_and_tag: bytes,
    aad: bytes = b"",
) -> bytes:
    """Authenticate and decrypt AES-256-GCM ciphertext + 16-byte tag."""

    checked_key = _require_bytes("key", key, expected_len=AES256_GCM_KEY_SIZE)
    checked_nonce = _require_bytes("nonce", nonce, expected_len=AES256_GCM_NONCE_SIZE)
    checked_ct_tag = _require_bytes("ciphertext_and_tag", ciphertext_and_tag)
    checked_aad = _require_bytes("aad", aad)

    if len(checked_ct_tag) < AES256_GCM_TAG_SIZE:
        raise AeadAuthenticationError(
            f"Ciphertext shorter than {AES256_GCM_TAG_SIZE}-byte GCM tag: got {len(checked_ct_tag)} bytes"
        )

    pt_len = len(checked_ct_tag) - AES256_GCM_TAG_SIZE
    native = _get_native_symbol("tauhaulity_aes256_gcm_open")
    if (
        native is not None
        and len(checked_ct_tag) <= MAX_FFI_BUFFER_BYTES
        and len(checked_aad) <= MAX_FFI_BUFFER_BYTES
    ):
        _lib, sym = native
        out = ctypes.create_string_buffer(max(pt_len, 1))
        out_len = ctypes.c_size_t(0)
        status = int(
            sym(
                checked_key,
                checked_nonce,
                checked_ct_tag,
                len(checked_ct_tag),
                checked_aad,
                len(checked_aad),
                ctypes.cast(out, ctypes.c_void_p),
                pt_len,
                ctypes.byref(out_len),
            )
        )
        if status == 0 and int(out_len.value) == pt_len:
            return out.raw[:pt_len]
        if status == -5:
            raise AeadAuthenticationError("AES-256-GCM authentication tag mismatch")
    return aes256_gcm_open_python(checked_key, checked_nonce, checked_ct_tag, checked_aad)


# =============================================================================
# 2. Pure-Python X25519 (RFC 7748)
# =============================================================================

_CURVE25519_P: Final[int] = (1 << 255) - 19
_X25519_A24: Final[int] = 121665
_X25519_BASEPOINT: Final[bytes] = b"\x09" + b"\x00" * 31


def _x25519_scalarmult_python(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    """RFC 7748 Section 5 X25519 Montgomery ladder in GF(2^255 - 19)."""

    p = _CURVE25519_P
    k_arr = bytearray(scalar_bytes)
    k_arr[0] &= 248
    k_arr[31] &= 127
    k_arr[31] |= 64
    k = int.from_bytes(k_arr, "little")

    u_arr = bytearray(u_bytes)
    u_arr[31] &= 127
    u = int.from_bytes(u_arr, "little") % p

    x_1 = u
    x_2 = 1
    z_2 = 0
    x_3 = u
    z_3 = 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t

        a = (x_2 + z_2) % p
        aa = (a * a) % p
        b = (x_2 - z_2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x_3 + z_3) % p
        d = (x_3 - z_3) % p
        da = (d * a) % p
        cb = (c * b) % p
        x_3 = pow((da + cb) % p, 2, p)
        z_3 = (x_1 * pow((da - cb) % p, 2, p)) % p
        x_2 = (aa * bb) % p
        z_2 = (e * (aa + _X25519_A24 * e)) % p

    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2

    result = (x_2 * pow(z_2, p - 2, p)) % p
    return result.to_bytes(32, "little")


def x25519_public_key_python(secret_key: bytes) -> bytes:
    """Derive 32-byte X25519 public key from 32-byte secret scalar."""

    checked_sk = _require_bytes("secret_key", secret_key, expected_len=X25519_KEY_SIZE)
    return _x25519_scalarmult_python(checked_sk, _X25519_BASEPOINT)


def x25519_shared_secret_python(secret_key: bytes, peer_public_key: bytes) -> bytes:
    """Compute 32-byte X25519 shared secret, rejecting all-zero low-order outputs."""

    checked_sk = _require_bytes("secret_key", secret_key, expected_len=X25519_KEY_SIZE)
    checked_peer = _require_bytes("peer_public_key", peer_public_key, expected_len=X25519_KEY_SIZE)
    ss = _x25519_scalarmult_python(checked_sk, checked_peer)
    if hmac.compare_digest(ss, b"\x00" * 32):
        raise ValueError("X25519 low-order peer point produced all-zero shared secret")
    return ss


def x25519_public_key(secret_key: bytes) -> bytes:
    """Derive 32-byte X25519 public key via Rust native core or Python stdlib."""

    checked_sk = _require_bytes("secret_key", secret_key, expected_len=X25519_KEY_SIZE)
    native = _get_native_symbol("tauhaulity_x25519_public_key")
    if native is not None:
        _lib, sym = native
        out = ctypes.create_string_buffer(X25519_KEY_SIZE)
        if int(sym(checked_sk, ctypes.cast(out, ctypes.c_void_p))) == 0:
            return out.raw
    return x25519_public_key_python(checked_sk)


def x25519_shared_secret(secret_key: bytes, peer_public_key: bytes) -> bytes:
    """Compute 32-byte X25519 shared secret via Rust native core or Python stdlib."""

    checked_sk = _require_bytes("secret_key", secret_key, expected_len=X25519_KEY_SIZE)
    checked_peer = _require_bytes("peer_public_key", peer_public_key, expected_len=X25519_KEY_SIZE)
    native = _get_native_symbol("tauhaulity_x25519_shared_secret")
    if native is not None:
        _lib, sym = native
        out = ctypes.create_string_buffer(X25519_KEY_SIZE)
        rc = int(sym(checked_sk, checked_peer, ctypes.cast(out, ctypes.c_void_p)))
        if rc == 0:
            if hmac.compare_digest(out.raw, b"\x00" * 32):
                raise ValueError("X25519 low-order peer point produced all-zero shared secret")
            return out.raw
        if rc == -3:
            raise ValueError("X25519 low-order peer point produced all-zero shared secret")
    return x25519_shared_secret_python(checked_sk, checked_peer)


# =============================================================================
# 3. Pure-Python Ed25519 (RFC 8032)
# =============================================================================

_ED_P: Final[int] = _CURVE25519_P
_ED_L: Final[int] = (1 << 252) + 27742317777372353535851937790883648493
_ED_D: Final[int] = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_D2: Final[int] = (2 * _ED_D) % _ED_P
_ED_SQRT_M1: Final[int] = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int, sign: int) -> int | None:
    """Recover canonical x coordinate from y and sign bit per RFC 8032 Section 5.1.3."""

    p = _ED_P
    if y >= p:
        return None
    y2 = (y * y) % p
    u = (y2 - 1) % p
    v = (_ED_D * y2 + 1) % p
    v3 = (v * v * v) % p
    v7 = (v3 * v3 * v) % p
    x = (u * v3 * pow((u * v7) % p, (p - 5) // 8, p)) % p
    vx2 = (v * x * x) % p
    if vx2 != u:
        if vx2 == (-u) % p:
            x = (x * _ED_SQRT_M1) % p
        else:
            return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


_ED_BY: Final[int] = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX_OPT = _ed_recover_x(_ED_BY, 0)
if _ED_BX_OPT is None:
    raise RuntimeError("Ed25519 basepoint initialization failed")
_ED_BX: Final[int] = _ED_BX_OPT
_ED_BASE: Final[tuple[int, int, int, int]] = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_IDENTITY: Final[tuple[int, int, int, int]] = (0, 1, 1, 0)


def _ed_point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    """Unified extended twisted Edwards point addition."""

    p = _ED_P
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % p
    b = ((y1 + x1) * (y2 + x2)) % p
    c = (t1 * _ED_D2 * t2) % p
    d = (2 * z1 * z2) % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_point_double(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """Extended twisted Edwards point doubling."""

    p = _ED_P
    x1, y1, z1, _t1 = pt
    a = (x1 * x1) % p
    b = (y1 * y1) % p
    c = (2 * z1 * z1) % p
    h = (a + b) % p
    e = (h - pow((x1 + y1) % p, 2, p)) % p
    g = (a - b) % p
    f = (c + g) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_scalar_mul(scalar: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """Scalar multiplication on Ed25519."""

    q = _ED_IDENTITY
    p_cur = pt
    k = scalar
    while k > 0:
        if k & 1:
            q = _ed_point_add(q, p_cur)
        p_cur = _ed_point_double(p_cur)
        k >>= 1
    return q


def _ed_encode_point(pt: tuple[int, int, int, int]) -> bytes:
    """Encode extended point to 32-byte canonical RFC 8032 form."""

    p = _ED_P
    x, y, z, _t = pt
    z_inv = pow(z, p - 2, p)
    ax = (x * z_inv) % p
    ay = (y * z_inv) % p
    encoded = bytearray(ay.to_bytes(32, "little"))
    encoded[31] |= (ax & 1) << 7
    return bytes(encoded)


def _ed_decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    """Strictly decode a 32-byte RFC 8032 point (rejects non-canonical y >= p)."""

    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = (raw[31] >> 7) & 1
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED_P)


def _ed_expand_seed(seed: bytes) -> tuple[int, bytes]:
    """Expand 32-byte Ed25519 seed via SHA-512 into clamped scalar and signing prefix."""

    h = hashlib.sha512(seed).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    return int.from_bytes(a_bytes, "little"), h[32:]


def ed25519_public_key_python(seed: bytes) -> bytes:
    """Derive 32-byte Ed25519 public key from 32-byte seed per RFC 8032."""

    checked_seed = _require_bytes("seed", seed, expected_len=ED25519_SEED_SIZE)
    scalar, _prefix = _ed_expand_seed(checked_seed)
    return _ed_encode_point(_ed_scalar_mul(scalar, _ED_BASE))


def ed25519_sign_python(seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` with 32-byte Ed25519 seed per RFC 8032 Section 5.1.6."""

    checked_seed = _require_bytes("seed", seed, expected_len=ED25519_SEED_SIZE)
    checked_msg = _require_bytes("message", message)
    scalar, prefix = _ed_expand_seed(checked_seed)
    pk = _ed_encode_point(_ed_scalar_mul(scalar, _ED_BASE))
    r = int.from_bytes(hashlib.sha512(prefix + checked_msg).digest(), "little") % _ED_L
    r_enc = _ed_encode_point(_ed_scalar_mul(r, _ED_BASE))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + checked_msg).digest(), "little") % _ED_L
    s = (r + k * scalar) % _ED_L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify_python(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify 64-byte Ed25519 signature strictly per RFC 8032 (canonical y < p, S < L)."""

    checked_pk = _require_bytes("public_key", public_key, expected_len=ED25519_PK_SIZE)
    checked_msg = _require_bytes("message", message)
    checked_sig = _require_bytes("signature", signature, expected_len=ED25519_SIG_SIZE)

    a_pt = _ed_decode_point(checked_pk)
    r_pt = _ed_decode_point(checked_sig[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(checked_sig[32:], "little")
    if s >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(checked_sig[:32] + checked_pk + checked_msg).digest(), "little") % _ED_L
    lhs = _ed_scalar_mul(s, _ED_BASE)
    rhs = _ed_point_add(r_pt, _ed_scalar_mul(k, a_pt))
    return hmac.compare_digest(_ed_encode_point(lhs), _ed_encode_point(rhs))


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive 32-byte Ed25519 public key via Rust native core or Python stdlib."""

    checked_seed = _require_bytes("seed", seed, expected_len=ED25519_SEED_SIZE)
    native = _get_native_symbol("tauhaulity_ed25519_public_key")
    if native is not None:
        _lib, sym = native
        out = ctypes.create_string_buffer(ED25519_PK_SIZE)
        if int(sym(checked_seed, ctypes.cast(out, ctypes.c_void_p))) == 0:
            return out.raw
    return ed25519_public_key_python(checked_seed)


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` with Ed25519 via Rust native core or Python stdlib."""

    checked_seed = _require_bytes("seed", seed, expected_len=ED25519_SEED_SIZE)
    checked_msg = _require_bytes("message", message)
    native = _get_native_symbol("tauhaulity_ed25519_sign")
    if native is not None and len(checked_msg) <= MAX_FFI_BUFFER_BYTES:
        _lib, sym = native
        out = ctypes.create_string_buffer(ED25519_SIG_SIZE)
        if int(sym(checked_seed, checked_msg, len(checked_msg), ctypes.cast(out, ctypes.c_void_p))) == 0:
            return out.raw
    return ed25519_sign_python(checked_seed, checked_msg)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify Ed25519 signature via Rust native core or Python stdlib."""

    checked_pk = _require_bytes("public_key", public_key, expected_len=ED25519_PK_SIZE)
    checked_msg = _require_bytes("message", message)
    checked_sig = _require_bytes("signature", signature, expected_len=ED25519_SIG_SIZE)
    native = _get_native_symbol("tauhaulity_ed25519_verify")
    if native is not None and len(checked_msg) <= MAX_FFI_BUFFER_BYTES:
        _lib, sym = native
        rc = int(sym(checked_pk, checked_msg, len(checked_msg), checked_sig))
        if rc == 0:
            return True
        if rc in (-5, 1, -3):
            return False
    return ed25519_verify_python(checked_pk, checked_msg, checked_sig)


# =============================================================================
# 4. Pure-Python ML-KEM-1024 (FIPS 203)
# =============================================================================

_KYBER_Q: Final[int] = 3329
_KYBER_K: Final[int] = 4
_KYBER_DU: Final[int] = 11
_KYBER_DV: Final[int] = 5
_KYBER_INV128: Final[int] = 3303


def _bitrev7(x: int) -> int:
    return int(f"{x:07b}"[::-1], 2)


_KYBER_ZETAS: Final[tuple[int, ...]] = tuple(pow(17, _bitrev7(i), _KYBER_Q) for i in range(128))
_KYBER_GAMMAS: Final[tuple[int, ...]] = tuple(pow(17, 2 * _bitrev7(i) + 1, _KYBER_Q) for i in range(128))


def _kyber_ntt(f: list[int]) -> list[int]:
    """FIPS 203 Algorithm 9 NTT over Z_3329[X]/(X^256 + 1)."""

    q = _KYBER_Q
    zetas = _KYBER_ZETAS
    a = f.copy()
    k = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = zetas[k]
            k += 1
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % q
                aj = a[j]
                a[j + length] = (aj - t) % q
                a[j] = (aj + t) % q
        length >>= 1
    return a


def _kyber_inv_ntt(f_hat: list[int]) -> list[int]:
    """FIPS 203 Algorithm 10 inverse NTT over Z_3329[X]/(X^256 + 1)."""

    q = _KYBER_Q
    zetas = _KYBER_ZETAS
    a = f_hat.copy()
    k = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = zetas[k]
            k -= 1
            for j in range(start, start + length):
                t = a[j]
                ajl = a[j + length]
                a[j] = (t + ajl) % q
                a[j + length] = (zeta * (ajl - t)) % q
        length <<= 1
    inv128 = _KYBER_INV128
    return [(x * inv128) % q for x in a]


def _kyber_mul_ntt(f_hat: list[int], g_hat: list[int]) -> list[int]:
    """FIPS 203 Algorithm 11 & 12 MultiplyNTTs + BaseCaseMultiply."""

    q = _KYBER_Q
    gammas = _KYBER_GAMMAS
    h = [0] * 256
    for i in range(128):
        idx = i * 2
        a0, a1 = f_hat[idx], f_hat[idx + 1]
        b0, b1 = g_hat[idx], g_hat[idx + 1]
        h[idx] = (a0 * b0 + a1 * b1 * gammas[i]) % q
        h[idx + 1] = (a0 * b1 + a1 * b0) % q
    return h


def _kyber_poly_add(a: list[int], b: list[int]) -> list[int]:
    q = _KYBER_Q
    return [(x + y) % q for x, y in zip(a, b, strict=True)]


def _kyber_poly_sub(a: list[int], b: list[int]) -> list[int]:
    q = _KYBER_Q
    return [(x - y) % q for x, y in zip(a, b, strict=True)]


def _kyber_sample_ntt(rho: bytes, col_j: int, row_i: int) -> list[int]:
    """FIPS 203 Algorithm 7 SampleNTT(XOF(rho, j, i))."""

    # 840 bytes yields > 560 12-bit candidates, sufficient with overwhelming probability;
    # extend if rejection sampling ever requires more bytes.
    xof = hashlib.shake_128(rho + bytes((col_j, row_i)))
    need = 840
    while True:
        buf = xof.digest(need)
        poly: list[int] = []
        pos = 0
        limit = len(buf) - 2
        while len(poly) < 256 and pos < limit:
            b0 = buf[pos]
            b1 = buf[pos + 1]
            b2 = buf[pos + 2]
            pos += 3
            d1 = b0 | ((b1 & 0x0F) << 8)
            d2 = (b1 >> 4) | (b2 << 4)
            if d1 < _KYBER_Q:
                poly.append(d1)
            if d2 < _KYBER_Q and len(poly) < 256:
                poly.append(d2)
        if len(poly) == 256:
            return poly
        need += 336


def _kyber_sample_cbd2(seed: bytes, nonce_byte: int) -> list[int]:
    """FIPS 203 Algorithm 8 SamplePolyCBD_2(PRF_2(seed, nonce_byte))."""

    buf = hashlib.shake_256(seed + bytes((nonce_byte,))).digest(128)
    q = _KYBER_Q
    poly = [0] * 256
    for i in range(128):
        b = buf[i]
        x0 = (b & 1) + ((b >> 1) & 1)
        y0 = ((b >> 2) & 1) + ((b >> 3) & 1)
        x1 = ((b >> 4) & 1) + ((b >> 5) & 1)
        y1 = ((b >> 6) & 1) + ((b >> 7) & 1)
        poly[2 * i] = (x0 - y0) % q
        poly[2 * i + 1] = (x1 - y1) % q
    return poly


def _kyber_byte_encode(coeffs: list[int], d: int) -> bytes:
    """FIPS 203 Algorithm 5 ByteEncode_d."""

    mask = (1 << d) - 1
    acc = 0
    bits = 0
    out = bytearray(32 * d)
    pos = 0
    for val in coeffs:
        acc |= (val & mask) << bits
        bits += d
        while bits >= 8:
            out[pos] = acc & 0xFF
            pos += 1
            acc >>= 8
            bits -= 8
    return bytes(out)


def _kyber_byte_decode(data: bytes, d: int, *, check_mod_q: bool = False) -> list[int]:
    """FIPS 203 Algorithm 6 ByteDecode_d with optional strict < q check for d=12."""

    mask = (1 << d) - 1
    acc = 0
    bits = 0
    out = [0] * 256
    idx = 0
    for byte_val in data:
        acc |= byte_val << bits
        bits += 8
        while bits >= d and idx < 256:
            c = acc & mask
            if check_mod_q and c >= _KYBER_Q:
                raise ValueError(f"Invalid ML-KEM-1024 encapsulation key coefficient >= {_KYBER_Q}: {c}")
            out[idx] = c % _KYBER_Q if d == 12 else c
            idx += 1
            acc >>= d
            bits -= d
    return out


def _kyber_compress(poly: list[int], d: int) -> list[int]:
    mask = (1 << d) - 1
    return [(((x << d) + 1664) // 3329) & mask for x in poly]


def _kyber_decompress(poly: list[int], d: int) -> list[int]:
    half = 1 << (d - 1)
    return [((y * 3329 + half) >> d) % _KYBER_Q for y in poly]


def _kpke_keygen_1024(d_seed: bytes) -> tuple[bytes, bytes]:
    """FIPS 203 Algorithm 13 K-PKE.KeyGen for ML-KEM-1024 (k=4)."""

    g_out = hashlib.sha3_512(d_seed + bytes((_KYBER_K,))).digest()
    rho, sigma = g_out[:32], g_out[32:]
    a_hat = [[_kyber_sample_ntt(rho, j, i) for j in range(_KYBER_K)] for i in range(_KYBER_K)]
    s_hat = [_kyber_ntt(_kyber_sample_cbd2(sigma, i)) for i in range(_KYBER_K)]
    e_hat = [_kyber_ntt(_kyber_sample_cbd2(sigma, _KYBER_K + i)) for i in range(_KYBER_K)]

    t_hat: list[list[int]] = []
    for i in range(_KYBER_K):
        acc = e_hat[i]
        for j in range(_KYBER_K):
            acc = _kyber_poly_add(acc, _kyber_mul_ntt(a_hat[i][j], s_hat[j]))
        t_hat.append(acc)

    ek_pke = b"".join(_kyber_byte_encode(t_hat[i], 12) for i in range(_KYBER_K)) + rho
    dk_pke = b"".join(_kyber_byte_encode(s_hat[i], 12) for i in range(_KYBER_K))
    return ek_pke, dk_pke


def _kpke_encrypt_1024(ek_pke: bytes, msg32: bytes, r32: bytes) -> bytes:
    """FIPS 203 Algorithm 14 K-PKE.Encrypt for ML-KEM-1024."""

    t_hat = [
        _kyber_byte_decode(ek_pke[i * 384 : (i + 1) * 384], 12, check_mod_q=True)
        for i in range(_KYBER_K)
    ]
    rho = ek_pke[384 * _KYBER_K :]
    a_hat = [[_kyber_sample_ntt(rho, j, i) for j in range(_KYBER_K)] for i in range(_KYBER_K)]

    y_hat = [_kyber_ntt(_kyber_sample_cbd2(r32, i)) for i in range(_KYBER_K)]
    e1 = [_kyber_sample_cbd2(r32, _KYBER_K + i) for i in range(_KYBER_K)]
    e2 = _kyber_sample_cbd2(r32, 2 * _KYBER_K)

    u_polys: list[list[int]] = []
    for i in range(_KYBER_K):
        acc = [0] * 256
        for j in range(_KYBER_K):
            acc = _kyber_poly_add(acc, _kyber_mul_ntt(a_hat[j][i], y_hat[j]))
        u_polys.append(_kyber_poly_add(_kyber_inv_ntt(acc), e1[i]))

    mu = _kyber_decompress(_kyber_byte_decode(msg32, 1), 1)
    v_acc = [0] * 256
    for i in range(_KYBER_K):
        v_acc = _kyber_poly_add(v_acc, _kyber_mul_ntt(t_hat[i], y_hat[i]))
    v_poly = _kyber_poly_add(_kyber_poly_add(_kyber_inv_ntt(v_acc), e2), mu)

    c1 = b"".join(_kyber_byte_encode(_kyber_compress(u_polys[i], _KYBER_DU), _KYBER_DU) for i in range(_KYBER_K))
    c2 = _kyber_byte_encode(_kyber_compress(v_poly, _KYBER_DV), _KYBER_DV)
    return c1 + c2


def _kpke_decrypt_1024(dk_pke: bytes, ct: bytes) -> bytes:
    """FIPS 203 Algorithm 15 K-PKE.Decrypt for ML-KEM-1024."""

    u_bytes = 32 * _KYBER_DU
    u_polys = [
        _kyber_decompress(_kyber_byte_decode(ct[i * u_bytes : (i + 1) * u_bytes], _KYBER_DU), _KYBER_DU)
        for i in range(_KYBER_K)
    ]
    v_poly = _kyber_decompress(_kyber_byte_decode(ct[_KYBER_K * u_bytes :], _KYBER_DV), _KYBER_DV)
    s_hat = [_kyber_byte_decode(dk_pke[i * 384 : (i + 1) * 384], 12) for i in range(_KYBER_K)]

    acc = [0] * 256
    for i in range(_KYBER_K):
        acc = _kyber_poly_add(acc, _kyber_mul_ntt(s_hat[i], _kyber_ntt(u_polys[i])))
    w = _kyber_poly_sub(v_poly, _kyber_inv_ntt(acc))
    return _kyber_byte_encode(_kyber_compress(w, 1), 1)


def mlkem1024_keygen_python(d: bytes | None = None, z: bytes | None = None) -> tuple[bytes, bytes]:
    """FIPS 203 ML-KEM-1024 KeyGen returning ``(ek_1568, dk_3168)``."""

    d_seed = os.urandom(32) if d is None else _require_bytes("d", d, expected_len=MLKEM1024_SEED_SIZE)
    z_seed = os.urandom(32) if z is None else _require_bytes("z", z, expected_len=MLKEM1024_SEED_SIZE)
    ek, dk_pke = _kpke_keygen_1024(d_seed)
    h_ek = hashlib.sha3_256(ek).digest()
    dk = dk_pke + ek + h_ek + z_seed
    return ek, dk


def mlkem1024_encaps_python(ek: bytes, m: bytes | None = None) -> tuple[bytes, bytes]:
    """FIPS 203 ML-KEM-1024 Encaps returning ``(ct_1568, ss_32)``."""

    checked_ek = _require_bytes("ek", ek, expected_len=MLKEM1024_EK_SIZE)
    m_seed = os.urandom(32) if m is None else _require_bytes("m", m, expected_len=MLKEM1024_SEED_SIZE)
    # Encapsulation key modulus check runs inside _kpke_encrypt_1024 before emitting ciphertext.
    g_out = hashlib.sha3_512(m_seed + hashlib.sha3_256(checked_ek).digest()).digest()
    ss, r32 = g_out[:32], g_out[32:]
    ct = _kpke_encrypt_1024(checked_ek, m_seed, r32)
    return ct, ss


def mlkem1024_decaps_python(dk: bytes, ct: bytes) -> bytes:
    """FIPS 203 ML-KEM-1024 Decaps with constant-time implicit rejection."""

    checked_dk = _require_bytes("dk", dk, expected_len=MLKEM1024_DK_SIZE)
    checked_ct = _require_bytes("ct", ct, expected_len=MLKEM1024_CT_SIZE)

    dk_pke = checked_dk[:1536]
    ek_pke = checked_dk[1536:3104]
    h_stored = checked_dk[3104:3136]
    z_seed = checked_dk[3136:3168]

    if not hmac.compare_digest(hashlib.sha3_256(ek_pke).digest(), h_stored):
        raise ValueError("Invalid ML-KEM-1024 decapsulation key: H(ek) hash mismatch")

    m_prime = _kpke_decrypt_1024(dk_pke, checked_ct)
    g_out = hashlib.sha3_512(m_prime + h_stored).digest()
    k_prime, r_prime = g_out[:32], g_out[32:]
    k_bar = hashlib.shake_256(z_seed + checked_ct).digest(32)
    c_prime = _kpke_encrypt_1024(ek_pke, m_prime, r_prime)
    eq = hmac.compare_digest(checked_ct, c_prime)
    mask = 0xFF if eq else 0x00
    inv_mask = mask ^ 0xFF
    return bytes((a & mask) | (b & inv_mask) for a, b in zip(k_prime, k_bar, strict=True))


def mlkem1024_keygen(d: bytes | None = None, z: bytes | None = None) -> tuple[bytes, bytes]:
    """FIPS 203 ML-KEM-1024 KeyGen via Rust native core or Python stdlib."""

    d_seed = os.urandom(32) if d is None else _require_bytes("d", d, expected_len=MLKEM1024_SEED_SIZE)
    z_seed = os.urandom(32) if z is None else _require_bytes("z", z, expected_len=MLKEM1024_SEED_SIZE)
    native = _get_native_symbol("tauhaulity_mlkem1024_keygen")
    if native is not None:
        _lib, sym = native
        ek_buf = ctypes.create_string_buffer(MLKEM1024_EK_SIZE)
        dk_buf = ctypes.create_string_buffer(MLKEM1024_DK_SIZE)
        if int(sym(d_seed, z_seed, ctypes.cast(ek_buf, ctypes.c_void_p), ctypes.cast(dk_buf, ctypes.c_void_p))) == 0:
            return ek_buf.raw, dk_buf.raw
    return mlkem1024_keygen_python(d_seed, z_seed)


def mlkem1024_encaps(ek: bytes, m: bytes | None = None) -> tuple[bytes, bytes]:
    """FIPS 203 ML-KEM-1024 Encaps via Rust native core or Python stdlib."""

    checked_ek = _require_bytes("ek", ek, expected_len=MLKEM1024_EK_SIZE)
    m_seed = os.urandom(32) if m is None else _require_bytes("m", m, expected_len=MLKEM1024_SEED_SIZE)
    native = _get_native_symbol("tauhaulity_mlkem1024_encaps")
    if native is not None:
        _lib, sym = native
        ct_buf = ctypes.create_string_buffer(MLKEM1024_CT_SIZE)
        ss_buf = ctypes.create_string_buffer(MLKEM1024_SS_SIZE)
        rc = int(sym(checked_ek, m_seed, ctypes.cast(ct_buf, ctypes.c_void_p), ctypes.cast(ss_buf, ctypes.c_void_p)))
        if rc == 0:
            return ct_buf.raw, ss_buf.raw
        if rc == -3:
            raise ValueError("Invalid ML-KEM-1024 encapsulation key")
    return mlkem1024_encaps_python(checked_ek, m_seed)


def mlkem1024_decaps(dk: bytes, ct: bytes) -> bytes:
    """FIPS 203 ML-KEM-1024 Decaps via Rust native core or Python stdlib."""

    checked_dk = _require_bytes("dk", dk, expected_len=MLKEM1024_DK_SIZE)
    checked_ct = _require_bytes("ct", ct, expected_len=MLKEM1024_CT_SIZE)
    native = _get_native_symbol("tauhaulity_mlkem1024_decaps")
    if native is not None:
        _lib, sym = native
        ss_buf = ctypes.create_string_buffer(MLKEM1024_SS_SIZE)
        rc = int(sym(checked_dk, checked_ct, ctypes.cast(ss_buf, ctypes.c_void_p)))
        if rc == 0:
            return ss_buf.raw
        if rc == -3:
            raise ValueError("Invalid ML-KEM-1024 decapsulation key")
    return mlkem1024_decaps_python(checked_dk, checked_ct)


# =============================================================================
# 5. Pure-Python ML-DSA-87 (FIPS 204)
# =============================================================================

_DIL_Q: Final[int] = 8380417
_DIL_D: Final[int] = 13
_DIL_K: Final[int] = 8
_DIL_L: Final[int] = 7
_DIL_TAU: Final[int] = 60
_DIL_GAMMA1: Final[int] = 1 << 19
_DIL_GAMMA2: Final[int] = (_DIL_Q - 1) // 32  # 261888
_DIL_ETA: Final[int] = 2
_DIL_BETA: Final[int] = _DIL_TAU * _DIL_ETA  # 120
_DIL_OMEGA: Final[int] = 75
_DIL_C_TILDE_BYTES: Final[int] = 64
_DIL_INV256: Final[int] = pow(256, -1, _DIL_Q)  # 8347681


def _bitrev8(x: int) -> int:
    return int(f"{x:08b}"[::-1], 2)


_DIL_ZETAS: Final[tuple[int, ...]] = tuple(pow(1753, _bitrev8(m), _DIL_Q) for m in range(256))


def _dil_ntt(poly: list[int]) -> list[int]:
    """FIPS 204 Algorithm 41 NTT over Z_8380417[X]/(X^256 + 1)."""

    q = _DIL_Q
    zetas = _DIL_ZETAS
    w = [c % q for c in poly]
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            z = zetas[m]
            for j in range(start, start + length):
                t = (z * w[j + length]) % q
                wj = w[j]
                w[j + length] = (wj - t) % q
                w[j] = (wj + t) % q
            start += 2 * length
        length >>= 1
    return w


def _dil_inv_ntt(poly_hat: list[int]) -> list[int]:
    """FIPS 204 Algorithm 42 inverse NTT over Z_8380417[X]/(X^256 + 1)."""

    q = _DIL_Q
    zetas = _DIL_ZETAS
    w = poly_hat.copy()
    m = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = (-zetas[m]) % q
            for j in range(start, start + length):
                t = w[j]
                wjl = w[j + length]
                w[j] = (t + wjl) % q
                w[j + length] = ((t - wjl) * z) % q
            start += 2 * length
        length <<= 1
    inv256 = _DIL_INV256
    return [(x * inv256) % q for x in w]


def _dil_poly_mul_ntt(a: list[int], b: list[int]) -> list[int]:
    q = _DIL_Q
    return [(x * y) % q for x, y in zip(a, b, strict=True)]


def _dil_poly_add(a: list[int], b: list[int]) -> list[int]:
    q = _DIL_Q
    return [(x + y) % q for x, y in zip(a, b, strict=True)]


def _dil_poly_sub(a: list[int], b: list[int]) -> list[int]:
    q = _DIL_Q
    return [(x - y) % q for x, y in zip(a, b, strict=True)]


def _dil_center(val: int) -> int:
    """Return signed representative in (-(q-1)/2, (q-1)/2]."""

    r = val % _DIL_Q
    return r - _DIL_Q if r > (_DIL_Q // 2) else r


def _dil_inf_norm(vec: list[list[int]]) -> int:
    best = 0
    half = _DIL_Q // 2
    q = _DIL_Q
    for poly in vec:
        for val in poly:
            r = val % q
            c = q - r if r > half else r
            if c > best:
                best = c
    return best


def _dil_rej_ntt_poly(rho: bytes, col_s: int, row_r: int) -> list[int]:
    """FIPS 204 Algorithm 30 RejNTTPoly(rho || s || r)."""

    xof = hashlib.shake_128(rho + bytes((col_s, row_r)))
    need = 840
    while True:
        buf = xof.digest(need)
        poly: list[int] = []
        pos = 0
        limit = len(buf) - 2
        while len(poly) < 256 and pos < limit:
            val = buf[pos] | (buf[pos + 1] << 8) | ((buf[pos + 2] & 0x7F) << 16)
            pos += 3
            if val < _DIL_Q:
                poly.append(val)
        if len(poly) == 256:
            return poly
        need += 252


def _dil_rej_bounded_poly_eta2(rho_prime: bytes, counter: int) -> list[int]:
    """FIPS 204 Algorithm 31 RejBoundedPoly for eta=2."""

    xof = hashlib.shake_256(rho_prime + counter.to_bytes(2, "little"))
    need = 272
    while True:
        buf = xof.digest(need)
        poly: list[int] = []
        for b in buf:
            z0 = b & 0x0F
            z1 = b >> 4
            if z0 < 15:
                poly.append(2 - (z0 % 5))
                if len(poly) == 256:
                    return poly
            if z1 < 15:
                poly.append(2 - (z1 % 5))
                if len(poly) == 256:
                    return poly
        need += 136


def _dil_expand_a(rho: bytes) -> list[list[list[int]]]:
    return [
        [_dil_rej_ntt_poly(rho, s, r) for s in range(_DIL_L)]
        for r in range(_DIL_K)
    ]


def _dil_power2round(poly: list[int]) -> tuple[list[int], list[int]]:
    """FIPS 204 Algorithm 35 Power2Round(r) with d=13."""

    t1 = [0] * 256
    t0 = [0] * 256
    for i, val in enumerate(poly):
        r = val % _DIL_Q
        r0 = r & 0x1FFF
        if r0 > 4096:
            r0 -= 8192
        t0[i] = r0
        t1[i] = (r - r0) >> 13
    return t1, t0


def _dil_decompose(r_val: int) -> tuple[int, int]:
    """FIPS 204 Algorithm 36 Decompose(r) for gamma2 = (q-1)/32 = 261888."""

    q = _DIL_Q
    two_g2 = 2 * _DIL_GAMMA2
    r_plus = r_val % q
    r0 = r_plus % two_g2
    if r0 > _DIL_GAMMA2:
        r0 -= two_g2
    if r_plus - r0 == q - 1:
        return 0, r0 - 1
    return (r_plus - r0) // two_g2, r0


def _dil_high_bits(r_val: int) -> int:
    return _dil_decompose(r_val)[0]


def _dil_low_bits(r_val: int) -> int:
    return _dil_decompose(r_val)[1]


def _dil_make_hint(z_val: int, r_val: int) -> int:
    """FIPS 204 Algorithm 39 MakeHint(z, r)."""

    return 1 if _dil_high_bits(r_val) != _dil_high_bits(r_val + z_val) else 0


def _dil_use_hint(h_bit: int, r_val: int) -> int:
    """FIPS 204 Algorithm 40 UseHint(h, r)."""

    r1, r0 = _dil_decompose(r_val)
    if h_bit == 1:
        return (r1 + 1) & 0x0F if r0 > 0 else (r1 - 1) & 0x0F
    return r1


def _dil_pack_bits(values: list[int], width: int) -> bytes:
    """Pack 256 non-negative integers of exact bit width ``width`` little-endian."""

    mask = (1 << width) - 1
    acc = 0
    bits = 0
    out = bytearray(32 * width)
    pos = 0
    for val in values:
        acc |= (val & mask) << bits
        bits += width
        while bits >= 8:
            out[pos] = acc & 0xFF
            pos += 1
            acc >>= 8
            bits -= 8
    return bytes(out)


def _dil_unpack_bits(data: bytes, width: int) -> list[int]:
    """Unpack 256 unsigned integers of exact bit width ``width`` little-endian."""

    mask = (1 << width) - 1
    acc = 0
    bits = 0
    out = [0] * 256
    idx = 0
    for byte_val in data:
        acc |= byte_val << bits
        bits += 8
        while bits >= width and idx < 256:
            out[idx] = acc & mask
            idx += 1
            acc >>= width
            bits -= width
    return out


def _dil_bit_pack(poly: list[int], b_bound: int, width: int) -> bytes:
    return _dil_pack_bits([b_bound - c for c in poly], width)


def _dil_bit_unpack(data: bytes, b_bound: int, width: int) -> list[int]:
    raw_vals = _dil_unpack_bits(data, width)
    if b_bound == _DIL_ETA:
        max_raw = 2 * _DIL_ETA
        for v in raw_vals:
            if v > max_raw:
                raise ValueError("Invalid ML-DSA-87 secret key coefficient")
    return [b_bound - v for v in raw_vals]


def _dil_w1_encode(w1_vec: list[list[int]]) -> bytes:
    return b"".join(_dil_pack_bits(poly, 4) for poly in w1_vec)


def _dil_sample_in_ball(c_tilde: bytes) -> list[int]:
    """FIPS 204 Algorithm 29 SampleInBall(c_tilde) for tau=60."""

    xof = hashlib.shake_256(c_tilde)
    need = 272
    while True:
        buf = xof.digest(need)
        signs = int.from_bytes(buf[:8], "little")
        c = [0] * 256
        pos = 8
        ok = True
        for i in range(256 - _DIL_TAU, 256):
            while pos < len(buf) and buf[pos] > i:
                pos += 1
            if pos >= len(buf):
                ok = False
                break
            j = buf[pos]
            pos += 1
            c[i] = c[j]
            c[j] = 1 - 2 * (signs & 1)
            signs >>= 1
        if ok:
            return c
        need += 136


def _dil_hint_bit_pack(h_vec: list[list[int]]) -> bytes:
    """FIPS 204 Algorithm 20 HintBitPack(h)."""

    y = bytearray(_DIL_OMEGA + _DIL_K)
    idx = 0
    for i in range(_DIL_K):
        for j in range(256):
            if h_vec[i][j] != 0:
                y[idx] = j
                idx += 1
        y[_DIL_OMEGA + i] = idx
    return bytes(y)


def _dil_hint_bit_unpack(raw: bytes) -> list[list[int]] | None:
    """FIPS 204 Algorithm 21 HintBitUnpack(y) with strict canonical checks."""

    if len(raw) != _DIL_OMEGA + _DIL_K:
        return None
    h_vec = [[0] * 256 for _ in range(_DIL_K)]
    idx = 0
    for i in range(_DIL_K):
        limit = raw[_DIL_OMEGA + i]
        if limit < idx or limit > _DIL_OMEGA:
            return None
        first = idx
        while idx < limit:
            if idx > first and raw[idx - 1] >= raw[idx]:
                return None
            h_vec[i][raw[idx]] = 1
            idx += 1
    for pad in range(idx, _DIL_OMEGA):
        if raw[pad] != 0:
            return None
    return h_vec


def mldsa87_keygen_python(xi: bytes | None = None) -> tuple[bytes, bytes]:
    """FIPS 204 Algorithm 6 ML-DSA-87 KeyGen returning ``(pk_2592, sk_4896)``."""

    seed = os.urandom(32) if xi is None else _require_bytes("xi", xi, expected_len=MLDSA87_SEED_SIZE)
    expanded = hashlib.shake_256(seed + bytes((_DIL_K, _DIL_L))).digest(128)
    rho, rho_prime, k_key = expanded[:32], expanded[32:96], expanded[96:128]

    a_hat = _dil_expand_a(rho)
    s1 = [_dil_rej_bounded_poly_eta2(rho_prime, r) for r in range(_DIL_L)]
    s2 = [_dil_rej_bounded_poly_eta2(rho_prime, _DIL_L + r) for r in range(_DIL_K)]

    s1_hat = [_dil_ntt(p) for p in s1]
    t_vec: list[list[int]] = []
    for r in range(_DIL_K):
        acc = [0] * 256
        for s in range(_DIL_L):
            acc = _dil_poly_add(acc, _dil_poly_mul_ntt(a_hat[r][s], s1_hat[s]))
        t_vec.append(_dil_poly_add(_dil_inv_ntt(acc), [c % _DIL_Q for c in s2[r]]))

    t1_vec: list[list[int]] = []
    t0_vec: list[list[int]] = []
    for poly in t_vec:
        p1, p0 = _dil_power2round(poly)
        t1_vec.append(p1)
        t0_vec.append(p0)

    pk = rho + b"".join(_dil_pack_bits(p1, 10) for p1 in t1_vec)
    tr = hashlib.shake_256(pk).digest(64)
    sk = (
        rho
        + k_key
        + tr
        + b"".join(_dil_bit_pack(p, _DIL_ETA, 3) for p in s1)
        + b"".join(_dil_bit_pack(p, _DIL_ETA, 3) for p in s2)
        + b"".join(_dil_bit_pack(p0, 1 << (_DIL_D - 1), _DIL_D) for p0 in t0_vec)
    )
    return pk, sk


def mldsa87_sign_internal_python(sk: bytes, m_prime: bytes, rnd: bytes | None = None) -> bytes:
    """FIPS 204 Algorithm 7 ML-DSA.Sign_internal for ML-DSA-87."""

    checked_sk = _require_bytes("sk", sk, expected_len=MLDSA87_SK_SIZE)
    checked_mp = _require_bytes("m_prime", m_prime)
    checked_rnd = b"\x00" * 32 if rnd is None else _require_bytes("rnd", rnd, expected_len=MLDSA87_RND_SIZE)

    rho = checked_sk[0:32]
    k_key = checked_sk[32:64]
    tr = checked_sk[64:128]
    offset = 128

    s1 = []
    for _ in range(_DIL_L):
        s1.append(_dil_bit_unpack(checked_sk[offset : offset + 96], _DIL_ETA, 3))
        offset += 96
    s2 = []
    for _ in range(_DIL_K):
        s2.append(_dil_bit_unpack(checked_sk[offset : offset + 96], _DIL_ETA, 3))
        offset += 96
    t0 = []
    for _ in range(_DIL_K):
        t0.append(_dil_bit_unpack(checked_sk[offset : offset + 416], 1 << (_DIL_D - 1), _DIL_D))
        offset += 416

    s1_hat = [_dil_ntt(p) for p in s1]
    s2_hat = [_dil_ntt(p) for p in s2]
    t0_hat = [_dil_ntt(p) for p in t0]
    a_hat = _dil_expand_a(rho)

    mu = hashlib.shake_256(tr + checked_mp).digest(64)
    rho_pp = hashlib.shake_256(k_key + checked_rnd + mu).digest(64)

    kappa = 0
    while kappa <= 0xFFFF - _DIL_L:
        y = [
            _dil_bit_unpack(
                hashlib.shake_256(rho_pp + (kappa + r).to_bytes(2, "little")).digest(640),
                _DIL_GAMMA1,
                20,
            )
            for r in range(_DIL_L)
        ]
        y_hat = [_dil_ntt(p) for p in y]
        w_vec: list[list[int]] = []
        for r in range(_DIL_K):
            acc = [0] * 256
            for s in range(_DIL_L):
                acc = _dil_poly_add(acc, _dil_poly_mul_ntt(a_hat[r][s], y_hat[s]))
            w_vec.append(_dil_inv_ntt(acc))

        w1_vec = [[_dil_high_bits(c) for c in poly] for poly in w_vec]
        c_tilde = hashlib.shake_256(mu + _dil_w1_encode(w1_vec)).digest(_DIL_C_TILDE_BYTES)
        c_poly = _dil_sample_in_ball(c_tilde)
        c_hat = _dil_ntt(c_poly)

        cs1 = [_dil_inv_ntt(_dil_poly_mul_ntt(c_hat, p)) for p in s1_hat]
        cs2 = [_dil_inv_ntt(_dil_poly_mul_ntt(c_hat, p)) for p in s2_hat]

        z_vec = [[_dil_center(y[i][j] + cs1[i][j]) for j in range(256)] for i in range(_DIL_L)]
        if _dil_inf_norm(z_vec) >= _DIL_GAMMA1 - _DIL_BETA:
            kappa += _DIL_L
            continue

        w_minus_cs2 = [_dil_poly_sub(w_vec[i], cs2[i]) for i in range(_DIL_K)]
        r0_vec = [[_dil_low_bits(c) for c in poly] for poly in w_minus_cs2]
        if _dil_inf_norm(r0_vec) >= _DIL_GAMMA2 - _DIL_BETA:
            kappa += _DIL_L
            continue

        ct0 = [_dil_inv_ntt(_dil_poly_mul_ntt(c_hat, p)) for p in t0_hat]
        if _dil_inf_norm(ct0) >= _DIL_GAMMA2:
            kappa += _DIL_L
            continue

        h_vec: list[list[int]] = []
        hint_count = 0
        for i in range(_DIL_K):
            h_poly = [0] * 256
            for j in range(256):
                r_plus = (w_minus_cs2[i][j] + ct0[i][j]) % _DIL_Q
                neg_ct0 = (-ct0[i][j]) % _DIL_Q
                h_bit = _dil_make_hint(neg_ct0, r_plus)
                h_poly[j] = h_bit
                hint_count += h_bit
            h_vec.append(h_poly)

        if hint_count > _DIL_OMEGA:
            kappa += _DIL_L
            continue

        z_packed = b"".join(_dil_bit_pack(p, _DIL_GAMMA1, 20) for p in z_vec)
        return c_tilde + z_packed + _dil_hint_bit_pack(h_vec)

    raise ValueError("ML-DSA-87 signing nonce counter exhausted")


def mldsa87_verify_internal_python(pk: bytes, m_prime: bytes, signature: bytes) -> bool:
    """FIPS 204 Algorithm 8 ML-DSA.Verify_internal for ML-DSA-87."""

    checked_pk = _require_bytes("pk", pk, expected_len=MLDSA87_PK_SIZE)
    checked_mp = _require_bytes("m_prime", m_prime)
    checked_sig = _require_bytes("signature", signature, expected_len=MLDSA87_SIG_SIZE)

    rho = checked_pk[:32]
    t1_vec = [
        _dil_unpack_bits(checked_pk[32 + i * 320 : 32 + (i + 1) * 320], 10)
        for i in range(_DIL_K)
    ]

    c_tilde = checked_sig[:_DIL_C_TILDE_BYTES]
    z_offset = _DIL_C_TILDE_BYTES
    z_vec = [
        _dil_bit_unpack(checked_sig[z_offset + i * 640 : z_offset + (i + 1) * 640], _DIL_GAMMA1, 20)
        for i in range(_DIL_L)
    ]
    h_vec = _dil_hint_bit_unpack(checked_sig[z_offset + _DIL_L * 640 :])
    if h_vec is None:
        return False
    if _dil_inf_norm(z_vec) >= _DIL_GAMMA1 - _DIL_BETA:
        return False

    a_hat = _dil_expand_a(rho)
    tr = hashlib.shake_256(checked_pk).digest(64)
    mu = hashlib.shake_256(tr + checked_mp).digest(64)
    c_poly = _dil_sample_in_ball(c_tilde)
    c_hat = _dil_ntt(c_poly)
    z_hat = [_dil_ntt(p) for p in z_vec]

    w1_prime: list[list[int]] = []
    for r in range(_DIL_K):
        acc = [0] * 256
        for s in range(_DIL_L):
            acc = _dil_poly_add(acc, _dil_poly_mul_ntt(a_hat[r][s], z_hat[s]))
        t1_scaled_hat = _dil_ntt([(x << _DIL_D) % _DIL_Q for x in t1_vec[r]])
        w_approx = _dil_inv_ntt(_dil_poly_sub(acc, _dil_poly_mul_ntt(c_hat, t1_scaled_hat)))
        w1_prime.append([_dil_use_hint(h_vec[r][j], w_approx[j]) for j in range(256)])

    c_tilde_prime = hashlib.shake_256(mu + _dil_w1_encode(w1_prime)).digest(_DIL_C_TILDE_BYTES)
    return hmac.compare_digest(c_tilde, c_tilde_prime)


def mldsa87_sign_python(
    sk: bytes,
    message: bytes,
    *,
    rnd: bytes | None = None,
    ctx: bytes = b"",
) -> bytes:
    """FIPS 204 Algorithm 2 pure ML-DSA-87 Sign (default empty context)."""

    checked_msg = _require_bytes("message", message)
    checked_ctx = _require_bytes("ctx", ctx)
    if len(checked_ctx) > 255:
        raise ValueError(f"ML-DSA context must be <= 255 bytes, got {len(checked_ctx)}")
    m_prime = b"\x00" + bytes((len(checked_ctx),)) + checked_ctx + checked_msg
    return mldsa87_sign_internal_python(sk, m_prime, rnd)


def mldsa87_verify_python(
    pk: bytes,
    message: bytes,
    signature: bytes,
    *,
    ctx: bytes = b"",
) -> bool:
    """FIPS 204 Algorithm 3 pure ML-DSA-87 Verify (default empty context)."""

    checked_msg = _require_bytes("message", message)
    checked_ctx = _require_bytes("ctx", ctx)
    if len(checked_ctx) > 255:
        return False
    m_prime = b"\x00" + bytes((len(checked_ctx),)) + checked_ctx + checked_msg
    return mldsa87_verify_internal_python(pk, m_prime, signature)


def _check_native_mldsa87_parity(lib: ctypes.CDLL) -> bool:
    """Verify native ML-DSA-87 matches pure FIPS 204 (empty ctx) before dispatching."""

    cached = _get_parity_cache(lib, "mldsa87")
    if cached is not None:
        return cached
    kg = getattr(lib, "tauhaulity_mldsa87_keygen", None)
    sg = getattr(lib, "tauhaulity_mldsa87_sign", None)
    vf = getattr(lib, "tauhaulity_mldsa87_verify", None)
    if kg is None or sg is None or vf is None:
        _set_parity_cache(lib, "mldsa87", False)
        return False
    xi = b"\x42" * 32
    pk_buf = ctypes.create_string_buffer(MLDSA87_PK_SIZE)
    sk_buf = ctypes.create_string_buffer(MLDSA87_SK_SIZE)
    if int(kg(xi, ctypes.cast(pk_buf, ctypes.c_void_p), ctypes.cast(sk_buf, ctypes.c_void_p))) != 0:
        _set_parity_cache(lib, "mldsa87", False)
        return False
    py_pk, py_sk = mldsa87_keygen_python(xi)
    if pk_buf.raw != py_pk or sk_buf.raw != py_sk:
        _set_parity_cache(lib, "mldsa87", False)
        return False
    probe_msg = b"tauhaulity-mldsa87-parity"
    rnd = b"\x00" * 32
    sig_buf = ctypes.create_string_buffer(MLDSA87_SIG_SIZE)
    if int(sg(py_sk, probe_msg, len(probe_msg), rnd, ctypes.cast(sig_buf, ctypes.c_void_p))) != 0:
        _set_parity_cache(lib, "mldsa87", False)
        return False
    py_sig = mldsa87_sign_python(py_sk, probe_msg, rnd=rnd)
    ok = (
        sig_buf.raw == py_sig
        and int(vf(py_pk, probe_msg, len(probe_msg), py_sig)) == 0
    )
    _set_parity_cache(lib, "mldsa87", ok)
    return ok


def mldsa87_keygen(xi: bytes | None = None) -> tuple[bytes, bytes]:
    """FIPS 204 ML-DSA-87 KeyGen via verified Rust native core or Python stdlib."""

    seed = os.urandom(32) if xi is None else _require_bytes("xi", xi, expected_len=MLDSA87_SEED_SIZE)
    native = _get_native_symbol("tauhaulity_mldsa87_keygen")
    if native is not None:
        lib, sym = native
        if _check_native_mldsa87_parity(lib):
            pk_buf = ctypes.create_string_buffer(MLDSA87_PK_SIZE)
            sk_buf = ctypes.create_string_buffer(MLDSA87_SK_SIZE)
            if int(sym(seed, ctypes.cast(pk_buf, ctypes.c_void_p), ctypes.cast(sk_buf, ctypes.c_void_p))) == 0:
                return pk_buf.raw, sk_buf.raw
    return mldsa87_keygen_python(seed)


def mldsa87_sign(sk: bytes, message: bytes, *, rnd: bytes | None = None) -> bytes:
    """FIPS 204 ML-DSA-87 Sign via verified Rust native core or Python stdlib."""

    checked_sk = _require_bytes("sk", sk, expected_len=MLDSA87_SK_SIZE)
    checked_msg = _require_bytes("message", message)
    checked_rnd = b"\x00" * 32 if rnd is None else _require_bytes("rnd", rnd, expected_len=MLDSA87_RND_SIZE)
    native = _get_native_symbol("tauhaulity_mldsa87_sign")
    if native is not None and len(checked_msg) <= MAX_FFI_BUFFER_BYTES:
        lib, sym = native
        if _check_native_mldsa87_parity(lib):
            sig_buf = ctypes.create_string_buffer(MLDSA87_SIG_SIZE)
            rc = int(
                sym(
                    checked_sk,
                    checked_msg,
                    len(checked_msg),
                    checked_rnd,
                    ctypes.cast(sig_buf, ctypes.c_void_p),
                )
            )
            if rc == 0:
                return sig_buf.raw
            if rc == -3:
                raise ValueError("ML-DSA-87 signing rejected: invalid secret key or parameters")
    return mldsa87_sign_python(checked_sk, checked_msg, rnd=checked_rnd)


def mldsa87_verify(pk: bytes, message: bytes, signature: bytes) -> bool:
    """FIPS 204 ML-DSA-87 Verify via verified Rust native core or Python stdlib."""

    checked_pk = _require_bytes("pk", pk, expected_len=MLDSA87_PK_SIZE)
    checked_msg = _require_bytes("message", message)
    checked_sig = _require_bytes("signature", signature, expected_len=MLDSA87_SIG_SIZE)
    native = _get_native_symbol("tauhaulity_mldsa87_verify")
    if native is not None and len(checked_msg) <= MAX_FFI_BUFFER_BYTES:
        lib, sym = native
        if _check_native_mldsa87_parity(lib):
            return int(sym(checked_pk, checked_msg, len(checked_msg), checked_sig)) == 0
    return mldsa87_verify_python(checked_pk, checked_msg, checked_sig)


# =============================================================================
# 6. Pure-Python SLH-DSA-SHA2-128s (FIPS 205)
# =============================================================================

_SLH_N: Final[int] = 16
_SLH_H: Final[int] = 63
_SLH_D: Final[int] = 7
_SLH_HP: Final[int] = 9  # h' = h / d
_SLH_A: Final[int] = 12
_SLH_K: Final[int] = 14
_SLH_W: Final[int] = 16
_SLH_LEN1: Final[int] = 32
_SLH_LEN2: Final[int] = 3
_SLH_LEN: Final[int] = 35
_SLH_M: Final[int] = 30
_SLH_PAD48: Final[bytes] = b"\x00" * 48

_ADRS_WOTS_HASH: Final[int] = 0
_ADRS_WOTS_PK: Final[int] = 1
_ADRS_TREE: Final[int] = 2
_ADRS_FORS_TREE: Final[int] = 3
_ADRS_FORS_ROOTS: Final[int] = 4
_ADRS_WOTS_PRF: Final[int] = 5
_ADRS_FORS_PRF: Final[int] = 6

# Compressed 22-byte ADRS^c layout for SHA2-128s (FIPS 205 Sec 11.2.1):
# uint8(layer) || uint64_be(tree) || uint8(type) || uint32_be(f1) || uint32_be(f2) || uint32_be(f3)
_ADRSC_PACK: Final[struct.Struct] = struct.Struct(">BQBIII")
_ADRSC_PREFIX14: Final[struct.Struct] = struct.Struct(">BQBI")
_SLH_WOTS_PRF_SUFFIX: Final[tuple[bytes, ...]] = tuple(
    struct.pack(">II", chain_idx, 0) for chain_idx in range(_SLH_LEN)
)
_SLH_WOTS_HASH_SUFFIX: Final[tuple[tuple[bytes, ...], ...]] = tuple(
    tuple(struct.pack(">II", chain_idx, step) for step in range(15))
    for chain_idx in range(_SLH_LEN)
)


def _slh_base_sha256(pk_seed: bytes) -> Any:
    """Pre-absorb ``PK.seed || 0^48`` (one 64-byte SHA-256 block) for reuse across all tweaks."""

    return hashlib.sha256(pk_seed + _SLH_PAD48)


def _slh_tweak(base_hash: Any, adrs_c: bytes, msg: bytes) -> bytes:
    h = base_hash.copy()
    h.update(adrs_c + msg)
    return h.digest()[:16]


def _slh_mgf1_sha256(seed: bytes, out_len: int) -> bytes:
    """FIPS 205 Section 11.2.1 MGF1-SHA-256."""

    out = bytearray()
    counter = 0
    while len(out) < out_len:
        out.extend(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:out_len])


def _slh_h_msg(r_bytes: bytes, pk_seed: bytes, pk_root: bytes, msg: bytes) -> bytes:
    inner = hashlib.sha256(r_bytes + pk_seed + pk_root + msg).digest()
    return _slh_mgf1_sha256(r_bytes + pk_seed + inner, _SLH_M)


def _slh_prf_msg(sk_prf: bytes, opt_rand: bytes, msg: bytes) -> bytes:
    return hmac.new(sk_prf, opt_rand + msg, hashlib.sha256).digest()[:16]


def _slh_wots_msg_nibbles(msg16: bytes) -> list[int]:
    """Expand 16-byte message + 3-nibble checksum into 35 base-16 digits (FIPS 205 Alg 7)."""

    digits: list[int] = []
    csum = 0
    for b in msg16:
        hi = b >> 4
        lo = b & 0x0F
        digits.append(hi)
        digits.append(lo)
        csum += (15 - hi) + (15 - lo)
    digits.append((csum >> 8) & 0x0F)
    digits.append((csum >> 4) & 0x0F)
    digits.append(csum & 0x0F)
    return digits


def _slh_wots_pk_gen(
    sk_seed: bytes,
    base_hash: Any,
    layer: int,
    tree: int,
    keypair: int,
) -> bytes:
    """FIPS 205 Algorithm 6 wots_pkGen using pre-hashed SHA-256 state and compressed ADRS^c."""

    pack14 = _ADRSC_PREFIX14.pack
    prf_base = base_hash.copy()
    prf_base.update(pack14(layer, tree, _ADRS_WOTS_PRF, keypair))
    prf_copy = prf_base.copy

    hash_base = base_hash.copy()
    hash_base.update(pack14(layer, tree, _ADRS_WOTS_HASH, keypair))
    hash_copy = hash_base.copy

    prf_suffixes = _SLH_WOTS_PRF_SUFFIX
    hash_suffixes = _SLH_WOTS_HASH_SUFFIX
    parts: list[bytes] = []
    for chain_idx in range(_SLH_LEN):
        h = prf_copy()
        h.update(prf_suffixes[chain_idx] + sk_seed)
        tmp = h.digest()[:16]
        for step_suf in hash_suffixes[chain_idx]:
            h = hash_copy()
            h.update(step_suf + tmp)
            tmp = h.digest()[:16]
        parts.append(tmp)
    h = base_hash.copy()
    h.update(_ADRSC_PACK.pack(layer, tree, _ADRS_WOTS_PK, keypair, 0, 0) + b"".join(parts))
    return h.digest()[:16]


def _slh_wots_sign(
    msg16: bytes,
    sk_seed: bytes,
    base_hash: Any,
    layer: int,
    tree: int,
    keypair: int,
) -> bytes:
    """FIPS 205 Algorithm 7 wots_sign returning 35 * 16 = 560 bytes."""

    pack = _ADRSC_PACK.pack
    base_copy = base_hash.copy
    digits = _slh_wots_msg_nibbles(msg16)
    sig_parts: list[bytes] = []
    for chain_idx, steps in enumerate(digits):
        h = base_copy()
        h.update(pack(layer, tree, _ADRS_WOTS_PRF, keypair, chain_idx, 0))
        h.update(sk_seed)
        tmp = h.digest()[:16]
        for step in range(steps):
            h = base_copy()
            h.update(pack(layer, tree, _ADRS_WOTS_HASH, keypair, chain_idx, step))
            h.update(tmp)
            tmp = h.digest()[:16]
        sig_parts.append(tmp)
    return b"".join(sig_parts)


def _slh_wots_pk_from_sig(
    sig560: bytes,
    msg16: bytes,
    base_hash: Any,
    layer: int,
    tree: int,
    keypair: int,
) -> bytes:
    """FIPS 205 Algorithm 8 wots_pkFromSig."""

    pack = _ADRSC_PACK.pack
    base_copy = base_hash.copy
    digits = _slh_wots_msg_nibbles(msg16)
    parts: list[bytes] = []
    for chain_idx, start_step in enumerate(digits):
        tmp = sig560[chain_idx * 16 : (chain_idx + 1) * 16]
        for step in range(start_step, 15):
            h = base_copy()
            h.update(pack(layer, tree, _ADRS_WOTS_HASH, keypair, chain_idx, step))
            h.update(tmp)
            tmp = h.digest()[:16]
        parts.append(tmp)
    h = base_copy()
    h.update(pack(layer, tree, _ADRS_WOTS_PK, keypair, 0, 0))
    h.update(b"".join(parts))
    return h.digest()[:16]


def _slh_xmss_tree_and_auth(
    sk_seed: bytes,
    base_hash: Any,
    layer: int,
    tree: int,
    idx_leaf: int | None,
) -> tuple[bytes, bytes]:
    """Build full h'=9 XMSS Merkle tree bottom-up, returning ``(root, auth_bytes)``."""

    pack = _ADRSC_PACK.pack
    base_copy = base_hash.copy
    num_leaves = 1 << _SLH_HP
    level = [
        _slh_wots_pk_gen(sk_seed, base_hash, layer, tree, kp)
        for kp in range(num_leaves)
    ]
    auth_nodes: list[bytes] = []
    cur_idx = idx_leaf
    for height in range(1, _SLH_HP + 1):
        if cur_idx is not None:
            auth_nodes.append(level[cur_idx ^ 1])
            cur_idx >>= 1
        next_level: list[bytes] = []
        pair_count = len(level) >> 1
        for i in range(pair_count):
            h = base_copy()
            h.update(pack(layer, tree, _ADRS_TREE, 0, height, i))
            h.update(level[2 * i])
            h.update(level[2 * i + 1])
            next_level.append(h.digest()[:16])
        level = next_level
    return level[0], b"".join(auth_nodes)


def _slh_xmss_pk_from_sig(
    idx_leaf: int,
    sig_xmss: bytes,
    msg16: bytes,
    base_hash: Any,
    layer: int,
    tree: int,
) -> bytes:
    """FIPS 205 Algorithm 11 xmss_pkFromSig."""

    pack = _ADRSC_PACK.pack
    base_copy = base_hash.copy
    wots_len_bytes = _SLH_LEN * _SLH_N
    node = _slh_wots_pk_from_sig(
        sig_xmss[:wots_len_bytes],
        msg16,
        base_hash,
        layer,
        tree,
        idx_leaf,
    )
    auth = sig_xmss[wots_len_bytes:]
    cur_idx = idx_leaf
    for height in range(1, _SLH_HP + 1):
        sib = auth[(height - 1) * 16 : height * 16]
        is_right = cur_idx & 1
        cur_idx >>= 1
        h = base_copy()
        h.update(pack(layer, tree, _ADRS_TREE, 0, height, cur_idx))
        if is_right:
            h.update(sib)
            h.update(node)
        else:
            h.update(node)
            h.update(sib)
        node = h.digest()[:16]
    return node


def _slh_fors_indices(md21: bytes) -> list[int]:
    """Extract k=14 12-bit big-endian FORS indices from 21-byte md (FIPS 205 base_2^b)."""

    indices: list[int] = []
    for pair in range(0, 21, 3):
        b0, b1, b2 = md21[pair], md21[pair + 1], md21[pair + 2]
        indices.append((b0 << 4) | (b1 >> 4))
        indices.append(((b1 & 0x0F) << 8) | b2)
    return indices


def _slh_fors_sign_and_pk(
    md21: bytes,
    sk_seed: bytes,
    base_hash: Any,
    tree: int,
    keypair: int,
) -> tuple[bytes, bytes]:
    """FIPS 205 Algorithm 16 & 17 combined: produce FORS signature and root PK in one pass."""

    pack = _ADRSC_PACK.pack
    base_copy = base_hash.copy
    indices = _slh_fors_indices(md21)
    tree_size = 1 << _SLH_A
    sig_parts: list[bytes] = []
    roots: list[bytes] = []

    for i, target in enumerate(indices):
        base_leaf = i * tree_size
        sk_target = b""
        level: list[bytes] = []
        for leaf_off in range(tree_size):
            tree_idx = base_leaf + leaf_off
            h = base_copy()
            h.update(pack(0, tree, _ADRS_FORS_PRF, keypair, 0, tree_idx))
            h.update(sk_seed)
            sk_val = h.digest()[:16]
            if leaf_off == target:
                sk_target = sk_val
            h2 = base_copy()
            h2.update(pack(0, tree, _ADRS_FORS_TREE, keypair, 0, tree_idx))
            h2.update(sk_val)
            level.append(h2.digest()[:16])

        sig_parts.append(sk_target)
        cur_local = target
        base_node = base_leaf
        for height in range(1, _SLH_A + 1):
            sig_parts.append(level[cur_local ^ 1])
            cur_local >>= 1
            base_node >>= 1
            next_level: list[bytes] = []
            pair_count = len(level) >> 1
            for j in range(pair_count):
                h = base_copy()
                h.update(pack(0, tree, _ADRS_FORS_TREE, keypair, height, base_node + j))
                h.update(level[2 * j])
                h.update(level[2 * j + 1])
                next_level.append(h.digest()[:16])
            level = next_level
        roots.append(level[0])

    h = base_copy()
    h.update(pack(0, tree, _ADRS_FORS_ROOTS, keypair, 0, 0))
    h.update(b"".join(roots))
    fors_pk = h.digest()[:16]
    return b"".join(sig_parts), fors_pk


def _slh_fors_pk_from_sig(
    sig_fors: bytes,
    md21: bytes,
    base_hash: Any,
    tree: int,
    keypair: int,
) -> bytes:
    """FIPS 205 Algorithm 17 fors_pkFromSig."""

    pack = _ADRSC_PACK.pack
    base_copy = base_hash.copy
    indices = _slh_fors_indices(md21)
    tree_size = 1 << _SLH_A
    stride = (1 + _SLH_A) * _SLH_N
    roots: list[bytes] = []

    for i, target in enumerate(indices):
        chunk = sig_fors[i * stride : (i + 1) * stride]
        sk_val = chunk[:16]
        tree_idx = i * tree_size + target
        h = base_copy()
        h.update(pack(0, tree, _ADRS_FORS_TREE, keypair, 0, tree_idx))
        h.update(sk_val)
        node = h.digest()[:16]
        for height in range(1, _SLH_A + 1):
            sib = chunk[height * 16 : (height + 1) * 16]
            is_right = tree_idx & 1
            tree_idx >>= 1
            h = base_copy()
            h.update(pack(0, tree, _ADRS_FORS_TREE, keypair, height, tree_idx))
            if is_right:
                h.update(sib)
                h.update(node)
            else:
                h.update(node)
                h.update(sib)
            node = h.digest()[:16]
        roots.append(node)

    h = base_copy()
    h.update(pack(0, tree, _ADRS_FORS_ROOTS, keypair, 0, 0))
    h.update(b"".join(roots))
    return h.digest()[:16]


def slhdsa_sha2_128s_keygen_python(
    sk_seed: bytes | None = None,
    sk_prf: bytes | None = None,
    pk_seed: bytes | None = None,
) -> tuple[bytes, bytes]:
    """FIPS 205 Algorithm 18 SLH-DSA-SHA2-128s KeyGen returning ``(pk_32, sk_64)``."""

    s_seed = os.urandom(16) if sk_seed is None else _require_bytes("sk_seed", sk_seed, expected_len=16)
    s_prf = os.urandom(16) if sk_prf is None else _require_bytes("sk_prf", sk_prf, expected_len=16)
    p_seed = os.urandom(16) if pk_seed is None else _require_bytes("pk_seed", pk_seed, expected_len=16)

    base_hash = _slh_base_sha256(p_seed)
    pk_root, _ = _slh_xmss_tree_and_auth(s_seed, base_hash, _SLH_D - 1, 0, None)
    pk = p_seed + pk_root
    sk = s_seed + s_prf + p_seed + pk_root
    return pk, sk


def slhdsa_sha2_128s_sign_internal_python(
    sk: bytes,
    m_prime: bytes,
    opt_rand: bytes | None = None,
) -> bytes:
    """FIPS 205 Algorithm 19 slh_sign_internal for SLH-DSA-SHA2-128s."""

    checked_sk = _require_bytes("sk", sk, expected_len=SLHDSA_SHA2_128S_SK_SIZE)
    checked_mp = _require_bytes("m_prime", m_prime)

    sk_seed = checked_sk[0:16]
    sk_prf = checked_sk[16:32]
    pk_seed = checked_sk[32:48]
    pk_root = checked_sk[48:64]
    addrnd = pk_seed if opt_rand is None else _require_bytes("opt_rand", opt_rand, expected_len=16)

    r_bytes = _slh_prf_msg(sk_prf, addrnd, checked_mp)
    digest = _slh_h_msg(r_bytes, pk_seed, pk_root, checked_mp)
    md21 = digest[:21]
    idx_tree = int.from_bytes(digest[21:28], "big") & ((1 << (_SLH_H - _SLH_HP)) - 1)
    idx_leaf = int.from_bytes(digest[28:30], "big") & ((1 << _SLH_HP) - 1)

    base_hash = _slh_base_sha256(pk_seed)
    sig_fors, cur_msg = _slh_fors_sign_and_pk(md21, sk_seed, base_hash, idx_tree, idx_leaf)

    ht_parts: list[bytes] = []
    cur_tree = idx_tree
    cur_leaf = idx_leaf
    for layer in range(_SLH_D):
        wots_sig = _slh_wots_sign(cur_msg, sk_seed, base_hash, layer, cur_tree, cur_leaf)
        root, auth = _slh_xmss_tree_and_auth(sk_seed, base_hash, layer, cur_tree, cur_leaf)
        ht_parts.append(wots_sig)
        ht_parts.append(auth)
        cur_msg = root
        cur_leaf = cur_tree & ((1 << _SLH_HP) - 1)
        cur_tree >>= _SLH_HP

    return r_bytes + sig_fors + b"".join(ht_parts)


def slhdsa_sha2_128s_verify_internal_python(
    pk: bytes,
    m_prime: bytes,
    signature: bytes,
) -> bool:
    """FIPS 205 Algorithm 20 slh_verify_internal for SLH-DSA-SHA2-128s."""

    checked_pk = _require_bytes("pk", pk, expected_len=SLHDSA_SHA2_128S_PK_SIZE)
    checked_mp = _require_bytes("m_prime", m_prime)
    checked_sig = _require_bytes("signature", signature, expected_len=SLHDSA_SHA2_128S_SIG_SIZE)

    pk_seed = checked_pk[:16]
    pk_root = checked_pk[16:32]
    r_bytes = checked_sig[:16]
    fors_size = _SLH_K * (1 + _SLH_A) * _SLH_N  # 2912
    sig_fors = checked_sig[16 : 16 + fors_size]
    sig_ht = checked_sig[16 + fors_size :]

    digest = _slh_h_msg(r_bytes, pk_seed, pk_root, checked_mp)
    md21 = digest[:21]
    idx_tree = int.from_bytes(digest[21:28], "big") & ((1 << (_SLH_H - _SLH_HP)) - 1)
    idx_leaf = int.from_bytes(digest[28:30], "big") & ((1 << _SLH_HP) - 1)

    base_hash = _slh_base_sha256(pk_seed)
    node = _slh_fors_pk_from_sig(sig_fors, md21, base_hash, idx_tree, idx_leaf)

    xmss_size = (_SLH_LEN + _SLH_HP) * _SLH_N  # 704
    cur_tree = idx_tree
    cur_leaf = idx_leaf
    for layer in range(_SLH_D):
        sig_xmss = sig_ht[layer * xmss_size : (layer + 1) * xmss_size]
        node = _slh_xmss_pk_from_sig(cur_leaf, sig_xmss, node, base_hash, layer, cur_tree)
        cur_leaf = cur_tree & ((1 << _SLH_HP) - 1)
        cur_tree >>= _SLH_HP

    return hmac.compare_digest(node, pk_root)


def slhdsa_sha2_128s_sign_python(
    sk: bytes,
    message: bytes,
    *,
    opt_rand: bytes | None = None,
    ctx: bytes = b"",
) -> bytes:
    """FIPS 205 Algorithm 22 pure SLH-DSA-SHA2-128s Sign (default empty context)."""

    checked_msg = _require_bytes("message", message)
    checked_ctx = _require_bytes("ctx", ctx)
    if len(checked_ctx) > 255:
        raise ValueError(f"SLH-DSA context must be <= 255 bytes, got {len(checked_ctx)}")
    m_prime = b"\x00" + bytes((len(checked_ctx),)) + checked_ctx + checked_msg
    return slhdsa_sha2_128s_sign_internal_python(sk, m_prime, opt_rand)


def slhdsa_sha2_128s_verify_python(
    pk: bytes,
    message: bytes,
    signature: bytes,
    *,
    ctx: bytes = b"",
) -> bool:
    """FIPS 205 Algorithm 24 pure SLH-DSA-SHA2-128s Verify (default empty context)."""

    checked_msg = _require_bytes("message", message)
    checked_ctx = _require_bytes("ctx", ctx)
    if len(checked_ctx) > 255:
        return False
    m_prime = b"\x00" + bytes((len(checked_ctx),)) + checked_ctx + checked_msg
    return slhdsa_sha2_128s_verify_internal_python(pk, m_prime, signature)


def _check_native_slhdsa_parity(lib: ctypes.CDLL) -> bool:
    """Verify native SLH-DSA-SHA2-128s matches pure FIPS 205 (empty ctx) before dispatching."""

    cached = _get_parity_cache(lib, "slhdsa_sha2_128s")
    if cached is not None:
        return cached
    kg = getattr(lib, "tauhaulity_slhdsa_sha2_128s_keygen", None)
    sg = getattr(lib, "tauhaulity_slhdsa_sha2_128s_sign", None)
    vf = getattr(lib, "tauhaulity_slhdsa_sha2_128s_verify", None)
    if kg is None or sg is None or vf is None:
        _set_parity_cache(lib, "slhdsa_sha2_128s", False)
        return False
    s_seed = b"\x11" * 16
    s_prf = b"\x22" * 16
    p_seed = b"\x33" * 16
    pk_buf = ctypes.create_string_buffer(SLHDSA_SHA2_128S_PK_SIZE)
    sk_buf = ctypes.create_string_buffer(SLHDSA_SHA2_128S_SK_SIZE)
    if (
        int(
            kg(
                s_seed,
                s_prf,
                p_seed,
                ctypes.cast(pk_buf, ctypes.c_void_p),
                ctypes.cast(sk_buf, ctypes.c_void_p),
            )
        )
        != 0
    ):
        _set_parity_cache(lib, "slhdsa_sha2_128s", False)
        return False
    py_pk, py_sk = slhdsa_sha2_128s_keygen_python(s_seed, s_prf, p_seed)
    if pk_buf.raw != py_pk or sk_buf.raw != py_sk:
        _set_parity_cache(lib, "slhdsa_sha2_128s", False)
        return False
    probe_msg = b"tauhaulity-slhdsa-parity"
    sig_buf = ctypes.create_string_buffer(SLHDSA_SHA2_128S_SIG_SIZE)
    if (
        int(
            sg(
                py_sk,
                probe_msg,
                len(probe_msg),
                p_seed,
                ctypes.cast(sig_buf, ctypes.c_void_p),
            )
        )
        != 0
    ):
        _set_parity_cache(lib, "slhdsa_sha2_128s", False)
        return False
    ok = (
        slhdsa_sha2_128s_verify_python(py_pk, probe_msg, sig_buf.raw)
        and int(vf(py_pk, probe_msg, len(probe_msg), sig_buf.raw)) == 0
    )
    _set_parity_cache(lib, "slhdsa_sha2_128s", ok)
    return ok


def slhdsa_sha2_128s_keygen(
    sk_seed: bytes | None = None,
    sk_prf: bytes | None = None,
    pk_seed: bytes | None = None,
) -> tuple[bytes, bytes]:
    """FIPS 205 SLH-DSA-SHA2-128s KeyGen via verified Rust native core or Python stdlib."""

    s_seed = os.urandom(16) if sk_seed is None else _require_bytes("sk_seed", sk_seed, expected_len=16)
    s_prf = os.urandom(16) if sk_prf is None else _require_bytes("sk_prf", sk_prf, expected_len=16)
    p_seed = os.urandom(16) if pk_seed is None else _require_bytes("pk_seed", pk_seed, expected_len=16)
    native = _get_native_symbol("tauhaulity_slhdsa_sha2_128s_keygen")
    if native is not None:
        lib, sym = native
        if _check_native_slhdsa_parity(lib):
            pk_buf = ctypes.create_string_buffer(SLHDSA_SHA2_128S_PK_SIZE)
            sk_buf = ctypes.create_string_buffer(SLHDSA_SHA2_128S_SK_SIZE)
            if (
                int(
                    sym(
                        s_seed,
                        s_prf,
                        p_seed,
                        ctypes.cast(pk_buf, ctypes.c_void_p),
                        ctypes.cast(sk_buf, ctypes.c_void_p),
                    )
                )
                == 0
            ):
                return pk_buf.raw, sk_buf.raw
    return slhdsa_sha2_128s_keygen_python(s_seed, s_prf, p_seed)


def slhdsa_sha2_128s_sign(
    sk: bytes,
    message: bytes,
    *,
    opt_rand: bytes | None = None,
) -> bytes:
    """FIPS 205 SLH-DSA-SHA2-128s Sign via verified Rust native core or Python stdlib."""

    checked_sk = _require_bytes("sk", sk, expected_len=SLHDSA_SHA2_128S_SK_SIZE)
    checked_msg = _require_bytes("message", message)
    addrnd = checked_sk[32:48] if opt_rand is None else _require_bytes("opt_rand", opt_rand, expected_len=16)
    native = _get_native_symbol("tauhaulity_slhdsa_sha2_128s_sign")
    if native is not None and len(checked_msg) <= MAX_FFI_BUFFER_BYTES:
        lib, sym = native
        if _check_native_slhdsa_parity(lib):
            sig_buf = ctypes.create_string_buffer(SLHDSA_SHA2_128S_SIG_SIZE)
            if (
                int(
                    sym(
                        checked_sk,
                        checked_msg,
                        len(checked_msg),
                        addrnd,
                        ctypes.cast(sig_buf, ctypes.c_void_p),
                    )
                )
                == 0
            ):
                return sig_buf.raw
    return slhdsa_sha2_128s_sign_python(checked_sk, checked_msg, opt_rand=addrnd)


def slhdsa_sha2_128s_verify(pk: bytes, message: bytes, signature: bytes) -> bool:
    """FIPS 205 SLH-DSA-SHA2-128s Verify via verified Rust native core or Python stdlib."""

    checked_pk = _require_bytes("pk", pk, expected_len=SLHDSA_SHA2_128S_PK_SIZE)
    checked_msg = _require_bytes("message", message)
    checked_sig = _require_bytes("signature", signature, expected_len=SLHDSA_SHA2_128S_SIG_SIZE)
    native = _get_native_symbol("tauhaulity_slhdsa_sha2_128s_verify")
    if native is not None and len(checked_msg) <= MAX_FFI_BUFFER_BYTES:
        lib, sym = native
        if _check_native_slhdsa_parity(lib):
            return int(sym(checked_pk, checked_msg, len(checked_msg), checked_sig)) == 0
    return slhdsa_sha2_128s_verify_python(checked_pk, checked_msg, checked_sig)


# =============================================================================
# 7. Dudect constant-time Welch t-statistic native bridge
# =============================================================================


MAX_DUDECT_ITERATIONS: Final[int] = 1_000_000


def dudect_ct_eq_tstat(iterations: int = 100_000) -> float | None:
    """Run Rust ``tauhaulity_dudect_ct_eq_tstat(iterations)`` and return Welch t-stat, or None."""

    if (
        not isinstance(iterations, int)
        or isinstance(iterations, bool)
        or not (100 <= iterations <= MAX_DUDECT_ITERATIONS)
    ):
        raise ValueError(
            f"iterations must be an integer in [100, {MAX_DUDECT_ITERATIONS}], got {iterations!r}"
        )
    native = _get_native_symbol("tauhaulity_dudect_ct_eq_tstat")
    if native is None:
        return None
    _lib, sym = native
    val = float(sym(iterations))
    if not math.isfinite(val):
        return None
    return val


__all__ = [
    "AES256_GCM_KEY_SIZE",
    "AES256_GCM_NONCE_SIZE",
    "AES256_GCM_TAG_SIZE",
    "ED25519_PK_SIZE",
    "ED25519_SEED_SIZE",
    "ED25519_SIG_SIZE",
    "MLDSA87_PK_SIZE",
    "MLDSA87_RND_SIZE",
    "MLDSA87_SEED_SIZE",
    "MLDSA87_SIG_SIZE",
    "MLDSA87_SK_SIZE",
    "MLKEM1024_CT_SIZE",
    "MLKEM1024_DK_SIZE",
    "MLKEM1024_EK_SIZE",
    "MLKEM1024_SEED_SIZE",
    "MLKEM1024_SS_SIZE",
    "SLHDSA_SHA2_128S_N",
    "SLHDSA_SHA2_128S_PK_SIZE",
    "SLHDSA_SHA2_128S_SIG_SIZE",
    "SLHDSA_SHA2_128S_SK_SIZE",
    "X25519_KEY_SIZE",
    "aes256_gcm_open",
    "aes256_gcm_open_python",
    "aes256_gcm_seal",
    "aes256_gcm_seal_python",
    "dudect_ct_eq_tstat",
    "ed25519_public_key",
    "ed25519_public_key_python",
    "ed25519_sign",
    "ed25519_sign_python",
    "ed25519_verify",
    "ed25519_verify_python",
    "has_native_symbol",
    "mldsa87_keygen",
    "mldsa87_keygen_python",
    "mldsa87_sign",
    "mldsa87_sign_internal_python",
    "mldsa87_sign_python",
    "mldsa87_verify",
    "mldsa87_verify_internal_python",
    "mldsa87_verify_python",
    "mlkem1024_decaps",
    "mlkem1024_decaps_python",
    "mlkem1024_encaps",
    "mlkem1024_encaps_python",
    "mlkem1024_keygen",
    "mlkem1024_keygen_python",
    "slhdsa_sha2_128s_keygen",
    "slhdsa_sha2_128s_keygen_python",
    "slhdsa_sha2_128s_sign",
    "slhdsa_sha2_128s_sign_internal_python",
    "slhdsa_sha2_128s_sign_python",
    "slhdsa_sha2_128s_verify",
    "slhdsa_sha2_128s_verify_internal_python",
    "slhdsa_sha2_128s_verify_python",
    "x25519_public_key",
    "x25519_public_key_python",
    "x25519_shared_secret",
    "x25519_shared_secret_python",
]
