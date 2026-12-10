"""RFC 8439 ChaCha20, Poly1305, HChaCha20, and XChaCha20-Poly1305 AEAD.

Provides a verified stdlib pure-Python implementation and dispatches to the
zero-crate Rust native core when loaded and parity-verified by ``ShieldEngine``.
Decryption always verifies the 16-byte Poly1305 tag via ``hmac.compare_digest``
prior to producing any plaintext.
"""

from __future__ import annotations

import hmac
import struct
from typing import Final

KEY_SIZE: Final[int] = 32
XNONCE_SIZE: Final[int] = 24
IETF_NONCE_SIZE: Final[int] = 12
TAG_SIZE: Final[int] = 16
AES256_GCM_KEY_SIZE: Final[int] = 32
AES256_GCM_NONCE_SIZE: Final[int] = 12
AES256_GCM_TAG_SIZE: Final[int] = 16

_MASK32: Final[int] = 0xFFFFFFFF
_SIGMA: Final[tuple[int, int, int, int]] = (
    0x61707865,
    0x3320646E,
    0x79622D32,
    0x6B206574,
)
_POLY1305_P: Final[int] = (1 << 130) - 5
_POLY1305_CLAMP_MASK: Final[int] = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
_U32X16: Final[struct.Struct] = struct.Struct("<16I")
_U32X8: Final[struct.Struct] = struct.Struct("<8I")
_U32X4: Final[struct.Struct] = struct.Struct("<4I")
_U32X3: Final[struct.Struct] = struct.Struct("<3I")
_LEN_PAIR: Final[struct.Struct] = struct.Struct("<QQ")


class AeadAuthenticationError(ValueError):
    """Raised when Poly1305 authentication tag verification fails or ciphertext is truncated."""


def _require_bytes(name: str, value: object, *, expected_len: int | None = None) -> bytes:
    """Validate that ``value`` is exact ``bytes`` with optional fixed length."""

    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes, got {type(value).__name__}")
    if expected_len is not None and len(value) != expected_len:
        raise ValueError(f"{name} must be {expected_len} bytes, got {len(value)}")
    return value


def _rotl32(value: int, shift: int) -> int:
    """Rotate a 32-bit unsigned integer left by ``shift`` bits."""

    return ((value << shift) & _MASK32) | (value >> (32 - shift))


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    """Apply the RFC 8439 ChaCha20 quarter-round in-place."""

    state[a] = (state[a] + state[b]) & _MASK32
    state[d] = _rotl32(state[d] ^ state[a], 16)

    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotl32(state[b] ^ state[c], 12)

    state[a] = (state[a] + state[b]) & _MASK32
    state[d] = _rotl32(state[d] ^ state[a], 8)

    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotl32(state[b] ^ state[c], 7)


def _chacha20_rounds(state: list[int]) -> None:
    """Execute 20 rounds (10 column + diagonal double rounds) in-place."""

    for _ in range(10):
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)


def chacha20_block(key: bytes, counter: int, nonce12: bytes) -> bytes:
    """Compute one 64-byte RFC 8439 ChaCha20 keystream block."""

    checked_key = _require_bytes("key", key, expected_len=KEY_SIZE)
    checked_nonce = _require_bytes("nonce12", nonce12, expected_len=IETF_NONCE_SIZE)
    if not isinstance(counter, int) or isinstance(counter, bool) or not (0 <= counter <= _MASK32):
        raise ValueError(f"counter must be a uint32, got {counter!r}")

    key_words = _U32X8.unpack(checked_key)
    nonce_words = _U32X3.unpack(checked_nonce)
    initial = [
        _SIGMA[0],
        _SIGMA[1],
        _SIGMA[2],
        _SIGMA[3],
        *key_words,
        counter,
        *nonce_words,
    ]
    working = initial.copy()
    _chacha20_rounds(working)
    output_words = [(working[idx] + initial[idx]) & _MASK32 for idx in range(16)]
    return _U32X16.pack(*output_words)


def chacha20_xor(key: bytes, initial_counter: int, nonce12: bytes, data: bytes) -> bytes:
    """XOR ``data`` with the RFC 8439 ChaCha20 keystream starting at ``initial_counter``."""

    checked_key = _require_bytes("key", key, expected_len=KEY_SIZE)
    checked_nonce = _require_bytes("nonce12", nonce12, expected_len=IETF_NONCE_SIZE)
    checked_data = _require_bytes("data", data)
    if (
        not isinstance(initial_counter, int)
        or isinstance(initial_counter, bool)
        or not (0 <= initial_counter <= _MASK32)
    ):
        raise ValueError(f"initial_counter must be a uint32, got {initial_counter!r}")

    blocks_needed = (len(checked_data) + 63) // 64
    if initial_counter + blocks_needed > (1 << 32):
        raise ValueError("ChaCha20 block counter overflow")

    out = bytearray(len(checked_data))
    counter = initial_counter
    for offset in range(0, len(checked_data), 64):
        ks = chacha20_block(checked_key, counter, checked_nonce)
        chunk = checked_data[offset : offset + 64]
        for idx, byte in enumerate(chunk):
            out[offset + idx] = byte ^ ks[idx]
        counter += 1
    return bytes(out)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """Derive a 32-byte HChaCha20 subkey per ``draft-irtf-cfrg-xchacha`` Section 2.2."""

    checked_key = _require_bytes("key", key, expected_len=KEY_SIZE)
    checked_nonce = _require_bytes("nonce16", nonce16, expected_len=16)

    key_words = _U32X8.unpack(checked_key)
    nonce_words = _U32X4.unpack(checked_nonce)
    state = [
        _SIGMA[0],
        _SIGMA[1],
        _SIGMA[2],
        _SIGMA[3],
        *key_words,
        *nonce_words,
    ]
    _chacha20_rounds(state)
    return _U32X8.pack(
        state[0],
        state[1],
        state[2],
        state[3],
        state[12],
        state[13],
        state[14],
        state[15],
    )


def poly1305_mac(one_time_key: bytes, message: bytes) -> bytes:
    """Compute the 16-byte RFC 8439 Section 2.5 Poly1305 MAC."""

    checked_key = _require_bytes("one_time_key", one_time_key, expected_len=32)
    checked_msg = _require_bytes("message", message)

    r = int.from_bytes(checked_key[:16], "little") & _POLY1305_CLAMP_MASK
    s = int.from_bytes(checked_key[16:32], "little")
    acc = 0

    for offset in range(0, len(checked_msg), 16):
        block = checked_msg[offset : offset + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % _POLY1305_P

    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(TAG_SIZE, "little")


def _poly1305_aead_tag(one_time_key: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    """Compute the RFC 8439 Section 2.8 Poly1305 MAC over padded AAD and ciphertext."""

    aad_pad_len = (-len(aad)) % 16
    ct_pad_len = (-len(ciphertext)) % 16
    mac_data = b"".join(
        (
            aad,
            b"\x00" * aad_pad_len,
            ciphertext,
            b"\x00" * ct_pad_len,
            _LEN_PAIR.pack(len(aad), len(ciphertext)),
        )
    )
    return poly1305_mac(one_time_key, mac_data)


def chacha20_poly1305_seal(
    key: bytes,
    nonce12: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> bytes:
    """Seal ``plaintext`` and ``aad`` under RFC 8439 ChaCha20-Poly1305 (12-byte nonce)."""

    checked_key = _require_bytes("key", key, expected_len=KEY_SIZE)
    checked_nonce = _require_bytes("nonce12", nonce12, expected_len=IETF_NONCE_SIZE)
    checked_pt = _require_bytes("plaintext", plaintext)
    checked_aad = _require_bytes("aad", aad)

    otk = chacha20_block(checked_key, 0, checked_nonce)[:32]
    ciphertext = chacha20_xor(checked_key, 1, checked_nonce, checked_pt)
    tag = _poly1305_aead_tag(otk, checked_aad, ciphertext)
    return ciphertext + tag


def chacha20_poly1305_open(
    key: bytes,
    nonce12: bytes,
    ciphertext_and_tag: bytes,
    aad: bytes = b"",
) -> bytes:
    """Authenticate and decrypt RFC 8439 ChaCha20-Poly1305 ciphertext + 16-byte tag."""

    checked_key = _require_bytes("key", key, expected_len=KEY_SIZE)
    checked_nonce = _require_bytes("nonce12", nonce12, expected_len=IETF_NONCE_SIZE)
    checked_ct_tag = _require_bytes("ciphertext_and_tag", ciphertext_and_tag)
    checked_aad = _require_bytes("aad", aad)

    if len(checked_ct_tag) < TAG_SIZE:
        raise AeadAuthenticationError(
            f"Ciphertext shorter than {TAG_SIZE}-byte Poly1305 tag: got {len(checked_ct_tag)} bytes"
        )

    ciphertext = checked_ct_tag[:-TAG_SIZE]
    provided_tag = checked_ct_tag[-TAG_SIZE:]

    otk = chacha20_block(checked_key, 0, checked_nonce)[:32]
    expected_tag = _poly1305_aead_tag(otk, checked_aad, ciphertext)
    if not hmac.compare_digest(expected_tag, provided_tag):
        raise AeadAuthenticationError("Poly1305 authentication tag mismatch")

    return chacha20_xor(checked_key, 1, checked_nonce, ciphertext)


def xchacha20_poly1305_seal_python(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> bytes:
    """Pure-Python XChaCha20-Poly1305 seal per ``draft-irtf-cfrg-xchacha``."""

    checked_key = _require_bytes("key", key, expected_len=KEY_SIZE)
    checked_nonce = _require_bytes("nonce", nonce, expected_len=XNONCE_SIZE)
    checked_pt = _require_bytes("plaintext", plaintext)
    checked_aad = _require_bytes("aad", aad)

    subkey = hchacha20(checked_key, checked_nonce[:16])
    ietf_nonce = b"\x00\x00\x00\x00" + checked_nonce[16:24]
    return chacha20_poly1305_seal(subkey, ietf_nonce, checked_pt, checked_aad)


def xchacha20_poly1305_open_python(
    key: bytes,
    nonce: bytes,
    ciphertext_and_tag: bytes,
    aad: bytes = b"",
) -> bytes:
    """Pure-Python XChaCha20-Poly1305 open per ``draft-irtf-cfrg-xchacha``."""

    checked_key = _require_bytes("key", key, expected_len=KEY_SIZE)
    checked_nonce = _require_bytes("nonce", nonce, expected_len=XNONCE_SIZE)
    checked_ct_tag = _require_bytes("ciphertext_and_tag", ciphertext_and_tag)
    checked_aad = _require_bytes("aad", aad)

    if len(checked_ct_tag) < TAG_SIZE:
        raise AeadAuthenticationError(
            f"Ciphertext shorter than {TAG_SIZE}-byte Poly1305 tag: got {len(checked_ct_tag)} bytes"
        )

    subkey = hchacha20(checked_key, checked_nonce[:16])
    ietf_nonce = b"\x00\x00\x00\x00" + checked_nonce[16:24]
    return chacha20_poly1305_open(subkey, ietf_nonce, checked_ct_tag, checked_aad)


def aead_backend_name() -> str:
    """Return ``'rust'`` when the verified native circuit core is active, else ``'python'``."""

    from tauhaulity.primitives.loader import get_engine

    engine = get_engine()
    return "rust" if engine.has_native_circuit else "python"


def xchacha20_poly1305_seal(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> bytes:
    """Seal ``plaintext`` and ``aad`` under XChaCha20-Poly1305 using the fastest verified backend.

    Args:
        key: 32-byte symmetric key.
        nonce: 24-byte extended nonce.
        plaintext: Arbitrary plaintext bytes.
        aad: Optional additional authenticated data bytes.

    Returns:
        ``ciphertext || tag`` of length ``len(plaintext) + 16``.
    """

    checked_key = _require_bytes("key", key, expected_len=KEY_SIZE)
    checked_nonce = _require_bytes("nonce", nonce, expected_len=XNONCE_SIZE)
    checked_pt = _require_bytes("plaintext", plaintext)
    checked_aad = _require_bytes("aad", aad)

    from tauhaulity.primitives.loader import MAX_FFI_BUFFER_BYTES, get_engine

    engine = get_engine()
    if (
        engine.has_native_circuit
        and len(checked_pt) + TAG_SIZE <= MAX_FFI_BUFFER_BYTES
        and len(checked_aad) <= MAX_FFI_BUFFER_BYTES
    ):
        return engine.xchacha20_poly1305_seal(
            checked_key,
            checked_nonce,
            checked_pt,
            checked_aad,
        )
    return xchacha20_poly1305_seal_python(checked_key, checked_nonce, checked_pt, checked_aad)


def xchacha20_poly1305_open(
    key: bytes,
    nonce: bytes,
    ciphertext_and_tag: bytes,
    aad: bytes = b"",
) -> bytes:
    """Authenticate and decrypt ``ciphertext_and_tag`` under XChaCha20-Poly1305.

    Args:
        key: 32-byte symmetric key.
        nonce: 24-byte extended nonce.
        ciphertext_and_tag: Ciphertext bytes followed by a 16-byte Poly1305 tag.
        aad: Optional additional authenticated data bytes.

    Returns:
        Authenticated plaintext bytes.

    Raises:
        AeadAuthenticationError: If ciphertext is truncated or Poly1305 verification fails.
    """

    checked_key = _require_bytes("key", key, expected_len=KEY_SIZE)
    checked_nonce = _require_bytes("nonce", nonce, expected_len=XNONCE_SIZE)
    checked_ct_tag = _require_bytes("ciphertext_and_tag", ciphertext_and_tag)
    checked_aad = _require_bytes("aad", aad)

    if len(checked_ct_tag) < TAG_SIZE:
        raise AeadAuthenticationError(
            f"Ciphertext shorter than {TAG_SIZE}-byte Poly1305 tag: got {len(checked_ct_tag)} bytes"
        )

    from tauhaulity.primitives.loader import MAX_FFI_BUFFER_BYTES, get_engine

    engine = get_engine()
    if (
        engine.has_native_circuit
        and len(checked_ct_tag) <= MAX_FFI_BUFFER_BYTES
        and len(checked_aad) <= MAX_FFI_BUFFER_BYTES
    ):
        return engine.xchacha20_poly1305_open(
            checked_key,
            checked_nonce,
            checked_ct_tag,
            checked_aad,
        )
    return xchacha20_poly1305_open_python(checked_key, checked_nonce, checked_ct_tag, checked_aad)


def aes256_gcm_seal(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> bytes:
    """Seal ``plaintext`` and ``aad`` under FIPS 197 / SP 800-38D AES-256-GCM.

    Dispatches to the verified Rust native core when available, otherwise falls
    back to the pure-Python stdlib implementation.

    Args:
        key: 32-byte AES-256 symmetric key.
        nonce: 12-byte (96-bit) GCM nonce.
        plaintext: Arbitrary plaintext bytes.
        aad: Optional additional authenticated data bytes.

    Returns:
        ``ciphertext || tag`` of length ``len(plaintext) + 16``.
    """

    from tauhaulity.circuit._native_abi import aes256_gcm_seal as _abi_aes_seal

    return _abi_aes_seal(key, nonce, plaintext, aad)


def aes256_gcm_open(
    key: bytes,
    nonce: bytes,
    ciphertext_and_tag: bytes,
    aad: bytes = b"",
) -> bytes:
    """Authenticate and decrypt AES-256-GCM ciphertext + 16-byte tag fail-closed.

    Args:
        key: 32-byte AES-256 symmetric key.
        nonce: 12-byte (96-bit) GCM nonce.
        ciphertext_and_tag: Ciphertext bytes followed by a 16-byte GHASH tag.
        aad: Optional additional authenticated data bytes.

    Returns:
        Authenticated plaintext bytes.

    Raises:
        AeadAuthenticationError: If ciphertext is truncated or tag verification fails.
    """

    from tauhaulity.circuit._native_abi import aes256_gcm_open as _abi_aes_open

    return _abi_aes_open(key, nonce, ciphertext_and_tag, aad)
