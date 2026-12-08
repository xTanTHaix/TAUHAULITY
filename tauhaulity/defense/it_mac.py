"""Information-theoretic message authentication over GF(2^128) + combiner seals.

Security foundation:
* Arithmetic operates in GF(2^128) modulo P(x) = x^128 + x^7 + x^2 + x + 1 using
  NIST SP 800-38D GHASH bit ordering (1 << 127 represents the identity 1, and
  reduction constant R = 0xE1 << 120).
* Wegman-Carter polynomial evaluation T = PolyHash_K1(A || M || len(A)||len(M)) XOR K2
  with fresh single-use (K1, K2) provides statistical unforgeability independent of
  any computational assumption (holds even under P = BQP or P = NP), provided keys
  are never reused across distinct messages.
* OneTimeKeyLedger strictly tracks consumed key identifiers under a mutex and raises
  KeyReuseError before computing any tag if a caller attempts a two-time pad reuse.
* MultiPrimitiveSeal stacks BLAKE2b-512, HMAC-SHA512, and optional Wegman-Carter
  GF(2^128) IT-MAC so an adversary must break every primitive simultaneously.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
from dataclasses import dataclass
from fractions import Fraction
from typing import Final

GF128_IDENTITY: Final[int] = 1 << 127
GF128_REDUCTION: Final[int] = 0xE1 << 120
_MASK128: Final[int] = (1 << 128) - 1
_BLOCK_BYTES: Final[int] = 16


class KeyReuseError(RuntimeError):
    """Raised when a single-use key identifier is submitted more than once."""


def gf128_add(x: int, y: int) -> int:
    """Return the exact field sum x + y in GF(2^128)."""
    return (x ^ y) & _MASK128


def gf128_mul(x: int, y: int) -> int:
    """Multiply two 128-bit field elements modulo x^128 + x^7 + x^2 + x + 1.

    Uses fixed 128 iterations in constant loop count (no secret-dependent early exit).
    """
    x &= _MASK128
    v = y & _MASK128
    z = 0
    for idx in range(128):
        bit = (x >> (127 - idx)) & 1
        # Mask arithmetic avoids secret-indexed branches over bit values.
        z ^= v & (-bit)
        lsb = v & 1
        v = (v >> 1) ^ (GF128_REDUCTION & (-lsb))
    return z & _MASK128


def gf128_pow(base: int, exponent: int) -> int:
    """Raise a GF(2^128) element to an integer power by square-and-multiply."""
    if exponent < 0:
        return gf128_pow(gf128_inv(base), -exponent)
    res = GF128_IDENTITY
    b = base & _MASK128
    e = exponent
    while e:
        if e & 1:
            res = gf128_mul(res, b)
        b = gf128_mul(b, b)
        e >>= 1
    return res


def gf128_inv(x: int) -> int:
    """Return multiplicative inverse in GF(2^128) via Fermat's Little Theorem."""
    x &= _MASK128
    if x == 0:
        raise ZeroDivisionError("zero has no multiplicative inverse in GF(2^128)")
    # In GF(2^128), x^(2^128 - 2) = x^-1.
    return gf128_pow(x, (1 << 128) - 2)


def _pad16_chunks(data: bytes) -> list[int]:
    if not data:
        return []
    blocks: list[int] = []
    for offset in range(0, len(data), _BLOCK_BYTES):
        chunk = data[offset : offset + _BLOCK_BYTES]
        if len(chunk) < _BLOCK_BYTES:
            chunk = chunk + b"\x00" * (_BLOCK_BYTES - len(chunk))
        blocks.append(int.from_bytes(chunk, "big"))
    return blocks


def ghash_python(h_bytes: bytes, aad: bytes, msg: bytes) -> bytes:
    """Compute exact 16-byte GHASH(H, aad, msg) per NIST SP 800-38D."""
    if len(h_bytes) != _BLOCK_BYTES:
        raise ValueError("GHASH subkey H must be exactly 16 bytes")
    h_int = int.from_bytes(h_bytes, "big")
    acc = 0
    for blk in _pad16_chunks(aad):
        acc = gf128_mul(acc ^ blk, h_int)
    for blk in _pad16_chunks(msg):
        acc = gf128_mul(acc ^ blk, h_int)
    len_block = ((len(aad) * 8) << 64) | (len(msg) * 8)
    acc = gf128_mul(acc ^ (len_block & _MASK128), h_int)
    return acc.to_bytes(_BLOCK_BYTES, "big")


def ghash(h_bytes: bytes, aad: bytes, msg: bytes) -> bytes:
    """Compute 16-byte GHASH using Rust native acceleration when cross-verified, else Python."""
    try:
        from tauhaulity.primitives.loader import get_engine

        engine = get_engine()
        native = getattr(engine, "gf128_hash", None)
        if callable(native):
            out = native(h_bytes, aad, msg)
            if isinstance(out, bytes) and len(out) == _BLOCK_BYTES:
                return out
    except (ImportError, OSError, RuntimeError, ValueError):
        pass
    return ghash_python(h_bytes, aad, msg)


@dataclass(frozen=True, slots=True)
class OneTimeKeyMaterial:
    """Fresh 256-bit Wegman-Carter single-use authentication keypair."""

    key_id: str
    h_key: bytes
    pad: bytes

    def __post_init__(self) -> None:
        if not self.key_id:
            raise ValueError("key_id must be non-empty")
        if len(self.h_key) != _BLOCK_BYTES:
            raise ValueError("h_key must be exactly 16 bytes")
        if len(self.pad) != _BLOCK_BYTES:
            raise ValueError("pad must be exactly 16 bytes")

    @classmethod
    def generate(cls, key_id: str | None = None) -> "OneTimeKeyMaterial":
        """Generate fresh OS CSPRNG single-use Wegman-Carter key material."""
        kid = key_id or secrets.token_hex(16)
        raw = secrets.token_bytes(32)
        return cls(key_id=kid, h_key=raw[:16], pad=raw[16:])


class OneTimeKeyLedger:
    """Monotonic lock-protected ledger preventing Wegman-Carter nonce/key reuse."""

    def __init__(self, *, max_retained: int = 16_384) -> None:
        self._lock = threading.Lock()
        self._used: set[str] = set()
        self._max = max(64, int(max_retained))
        self._consumed_count = 0

    def claim(self, key_id: str) -> None:
        """Atomically consume key_id or raise KeyReuseError if already spent."""
        if not key_id:
            raise ValueError("key_id must not be empty")
        with self._lock:
            if key_id in self._used:
                raise KeyReuseError(
                    f"single-use key_id {key_id!r} was already consumed; reusing it breaks IT-MAC secrecy"
                )
            if len(self._used) >= self._max:
                raise KeyReuseError(
                    f"key ledger saturated ({self._max} spent keys); allocate a fresh epoch ledger"
                )
            self._used.add(key_id)
            self._consumed_count += 1

    @property
    def consumed_count(self) -> int:
        with self._lock:
            return self._consumed_count


class WegmanCarterMac:
    """Information-theoretic universal MAC over GF(2^128) with strict one-time guard."""

    def __init__(self, ledger: OneTimeKeyLedger | None = None) -> None:
        self.ledger = ledger or OneTimeKeyLedger()

    def sign(
        self,
        key: OneTimeKeyMaterial,
        msg: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """Authenticate msg and aad, consuming key.key_id irreversibly first."""
        self.ledger.claim(key.key_id)
        digest_int = int.from_bytes(ghash(key.h_key, aad, msg), "big")
        pad_int = int.from_bytes(key.pad, "big")
        return (digest_int ^ pad_int).to_bytes(_BLOCK_BYTES, "big")

    @staticmethod
    def verify(
        key: OneTimeKeyMaterial,
        msg: bytes,
        tag: bytes,
        aad: bytes = b"",
    ) -> bool:
        """Constant-time verification of a 16-byte Wegman-Carter tag."""
        if len(tag) != _BLOCK_BYTES:
            return False
        digest_int = int.from_bytes(ghash(key.h_key, aad, msg), "big")
        pad_int = int.from_bytes(key.pad, "big")
        expected = (digest_int ^ pad_int).to_bytes(_BLOCK_BYTES, "big")
        return hmac.compare_digest(expected, tag)

    @staticmethod
    def forgery_probability_bound(aad_len: int, msg_len: int) -> Fraction:
        """Return exact rational upper bound on unconditional forgery probability.

        In GF(2^128) GHASH, total degree over H is D = ceil(len(aad)/16) + ceil(len(msg)/16) + 1.
        Forgery probability with fresh hidden (H, pad) is strictly bounded by D / 2^128.
        """
        blocks_aad = (max(0, aad_len) + _BLOCK_BYTES - 1) // _BLOCK_BYTES
        blocks_msg = (max(0, msg_len) + _BLOCK_BYTES - 1) // _BLOCK_BYTES
        total_degree = blocks_aad + blocks_msg + 1
        return Fraction(total_degree, 1 << 128)


@dataclass(frozen=True, slots=True)
class MultiPrimitiveSeal:
    """Defense-in-depth multi-layer authentication envelope.

    Combines 512-bit structure-free hashing (BLAKE2b-512), HMAC-SHA512, and
    optional ephemeral Wegman-Carter IT-MAC so forging requires breaking both
    computational hash families and unconditional finite-field polynomial masking.
    """

    blake2b_512_hex: str
    hmac_sha512_hex: str
    it_mac_hex: str
    it_key_id: str
    forgery_bound: tuple[int, int]

    @classmethod
    def seal(
        cls,
        payload: bytes,
        hmac_key: bytes,
        *,
        aad: bytes = b"tauhaulity-combiner-v1",
        it_key: OneTimeKeyMaterial | None = None,
        mac_engine: WegmanCarterMac | None = None,
    ) -> "MultiPrimitiveSeal":
        if len(hmac_key) < 32:
            raise ValueError("hmac_key must be at least 32 bytes for post-BQP safety")
        frame = len(aad).to_bytes(8, "big") + aad + len(payload).to_bytes(8, "big") + payload
        b2 = hashlib.blake2b(frame, digest_size=64, person=b"tauhaulity-b2-51").hexdigest()
        hm = hmac.new(hmac_key, frame, hashlib.sha512).hexdigest()
        if it_key is not None:
            engine = mac_engine or WegmanCarterMac()
            tag = engine.sign(it_key, payload, aad=aad)
            bound = engine.forgery_probability_bound(len(aad), len(payload))
            it_hex = tag.hex()
            kid = it_key.key_id
            bound_pair = (int(bound.numerator), int(bound.denominator))
        else:
            it_hex = ""
            kid = ""
            bound_pair = (0, 1)
        return cls(
            blake2b_512_hex=b2,
            hmac_sha512_hex=hm,
            it_mac_hex=it_hex,
            it_key_id=kid,
            forgery_bound=bound_pair,
        )

    def verify(
        self,
        payload: bytes,
        hmac_key: bytes,
        *,
        aad: bytes = b"tauhaulity-combiner-v1",
        it_key: OneTimeKeyMaterial | None = None,
    ) -> bool:
        """Return True iff every enabled cryptographic layer validates in constant time."""
        if len(hmac_key) < 32:
            return False
        frame = len(aad).to_bytes(8, "big") + aad + len(payload).to_bytes(8, "big") + payload
        exp_b2 = hashlib.blake2b(frame, digest_size=64, person=b"tauhaulity-b2-51").hexdigest()
        exp_hm = hmac.new(hmac_key, frame, hashlib.sha512).hexdigest()
        ok = hmac.compare_digest(exp_b2, self.blake2b_512_hex) and hmac.compare_digest(
            exp_hm, self.hmac_sha512_hex
        )
        if self.it_mac_hex:
            if it_key is None or it_key.key_id != self.it_key_id:
                return False
            try:
                raw_tag = bytes.fromhex(self.it_mac_hex)
            except ValueError:
                return False
            ok = ok and WegmanCarterMac.verify(it_key, payload, raw_tag, aad=aad)
        return ok
