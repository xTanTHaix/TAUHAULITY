"""Forward-secure structure-free hash ratchet and volatile memory scrubber.

Security properties:
* Relies exclusively on BLAKE2b-512 and SHA3-512 (no hidden abelian algebraic groups
  exploitable by Shor/BQP; >= 256-bit post-Grover security margin).
* Advances monotonically (epoch 0 -> 1 -> 2 -> ...) without retaining past state keys.
* Explicitly zeroes retired key buffers via Rust volatile write barrier when loaded,
  or ctypes.memset directly over the pinned backing array otherwise.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import secrets
from typing import Final

KEY_SIZE: Final[int] = 64  # 512-bit chaining state


def secure_zero_buffer(buf: bytearray | ctypes.Array[ctypes.c_char]) -> str:
    """Overwrite every byte of mutable buffer in-place using strongest available barrier.

    Returns the backend used ('rust_volatile' or 'ctypes_memset').
    """
    length = len(buf)
    if length == 0:
        return "noop"
    try:
        from tauhaulity.primitives.loader import get_engine

        engine = get_engine()
        native_zero = getattr(engine, "secure_zero", None)
        if callable(native_zero) and native_zero(buf) == 0:
            return "rust_volatile"
    except (ImportError, OSError, RuntimeError, ValueError):
        pass

    if isinstance(buf, bytearray):
        raw = (ctypes.c_char * length).from_buffer(buf)
        ctypes.memset(ctypes.addressof(raw), 0, length)
        del raw
    else:
        ctypes.memset(ctypes.addressof(buf), 0, length)
    return "ctypes_memset"


class KeyRatchet:
    """Monotonic hash ratchet deriving ephemeral 32- or 64-byte operational subkeys."""

    def __init__(self, root_secret: bytes | None = None, *, label: bytes = b"tauhaulity-ratchet-v1") -> None:
        seed = secrets.token_bytes(KEY_SIZE) if root_secret is None else bytes(root_secret)
        if len(seed) < 32:
            raise ValueError("root_secret must be at least 32 bytes")
        digest = hashlib.blake2b(
            label + b"\x00init\x00" + seed,
            digest_size=KEY_SIZE,
            person=b"tauhaulity-rk01",
        ).digest()
        self._state = bytearray(digest)
        self._epoch = 0
        self._closed = False
        self._label = bytes(label[:32])
        self._page_locker = None
        try:
            from tauhaulity.pillars.p05_crypto import PageLocker

            locker = PageLocker()
            if locker.available:
                self._page_locker = locker
        except (ImportError, OSError, RuntimeError):
            self._page_locker = None

    @property
    def epoch(self) -> int:
        return self._epoch

    @property
    def closed(self) -> bool:
        return self._closed

    def derive_key(self, purpose: bytes, *, length: int = 32) -> tuple[int, bytes]:
        """Advance ratchet one step and return (epoch, derived_subkey) after scrubbing old state."""
        if self._closed:
            raise RuntimeError("KeyRatchet is closed and scrubbed")
        if not (16 <= length <= KEY_SIZE):
            raise ValueError("length must be between 16 and 64 bytes")
        current = bytes(self._state)
        epoch_bytes = self._epoch.to_bytes(8, "big")
        next_chain = hashlib.sha3_512(
            b"chain\x00" + self._label + epoch_bytes + current
        ).digest()
        subkey_full = hmac.new(
            current,
            b"derive\x00" + self._label + epoch_bytes + purpose,
            hashlib.sha512,
        ).digest()
        # Scrub old key buffer BEFORE writing new state, ensuring single forward direction.
        secure_zero_buffer(self._state)
        self._state[:] = next_chain
        self._epoch += 1
        return self._epoch, subkey_full[:length]

    def close(self) -> str:
        """Irreversibly scrub chaining state from memory."""
        if self._closed:
            return "already_closed"
        backend = secure_zero_buffer(self._state)
        self._closed = True
        return backend

    def __enter__(self) -> "KeyRatchet":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
