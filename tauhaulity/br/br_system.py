#!/usr/bin/env python3
"""Pure Python Cyber Defense Bridge System.

Zero third-party dependencies (Python >= 3.12 standard library plus internal
``tauhaulity.defense`` primitives). Provides:

1. ``CryptoUtils``: SHA-256/384/512 and BLAKE2b hashing, constant-time compare,
   OS CSPRNG byte generation, PBKDF2-HMAC-SHA512 key derivation, and
   information-theoretic Wegman-Carter GF(2^128) authentication helpers.
2. ``RandomUtils``: Deterministic Shannon-entropy and byte-uniformity checks.
3. ``UncertaintyMonitor``: Deterministic hardness tracking with exact rational
   bounds backed by ``tauhaulity.defense.certificate.GapLadder``.
4. ``KeyManager``: Thread-safe key lifecycle management for ``hybrid``,
   ``it_mac``, and ``classical`` key types with automatic expiry rotation.
5. ``TrafficAnalyzer``: Bounded sliding-window packet analysis with 3-sigma
   anomaly detection and bounded flow tracking.
6. ``PatternRecognizer``: Deterministic text (token + 4-gram similarity) and
   numeric (Gaussian z-score) classifier.
7. ``BridgeInterface`` & ``CyberDefenseBridge``: Thread-safe event bus and
   daemon monitoring loop with fast ``threading.Event`` shutdown.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import secrets
import threading
import time
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from fractions import Fraction
from typing import Any, Final

from tauhaulity.circuit.aead import (
    AeadAuthenticationError,
    XNONCE_SIZE,
    xchacha20_poly1305_open,
    xchacha20_poly1305_seal,
)
from tauhaulity.circuit.combiner import hkdf_sha512_expand, hkdf_sha512_extract
from tauhaulity.defense.certificate import GapClaim, GapLadder
from tauhaulity.defense.it_mac import (
    MultiPrimitiveSeal,
    OneTimeKeyLedger,
    OneTimeKeyMaterial,
    WegmanCarterMac,
)
from tauhaulity.self_guard import enforce_self_integrity

logger = logging.getLogger(__name__)

# ==============================================================================
# CONSTANTS & CONFIGURATION
# ==============================================================================
VERSION: Final[str] = "1.0.0"
SYSTEM_NAME: Final[str] = "PurePython-CyberDefense-Bridge"

# Uncertainty Monitor Parameters
UNCERTAINTY_WINDOW: Final[int] = 86_400
KEY_REFRESH_INTERVAL: Final[float] = 30.0 * 86_400.0
ALERT_THRESHOLD: Final[float] = 0.95

# Traffic Analysis Parameters
ANALYSIS_WINDOW: Final[int] = 1000
ANOMALY_THRESHOLD: Final[float] = 3.0

SUPPORTED_KEY_TYPES: Final[frozenset[str]] = frozenset({"hybrid", "it_mac", "classical"})
SUPPORTED_ROTATION_POLICIES: Final[frozenset[str]] = frozenset({"circular", "sequential"})
_SENSITIVE_FALLBACK_KEYS: Final[frozenset[str]] = frozenset(
    {"secret", "h_key", "pad", "private_key"}
)

_DEFAULT_MAC_LEDGER: Final[OneTimeKeyLedger] = OneTimeKeyLedger()

# Conservative baseline hardness catalog:
# problem_id -> (exact_fraction, assumption_tier, open_assumption)
_BASELINE_HARDNESS_CATALOG: Final[dict[str, tuple[Fraction, str, str]]] = {
    "factoring": (
        Fraction(19, 20),
        "bqp_exposed",
        "Integer factoring is vulnerable to Shor's algorithm on fault-tolerant BQP.",
    ),
    "discrete_log": (
        Fraction(23, 25),
        "bqp_exposed",
        "Discrete logarithm is vulnerable to Shor's algorithm on fault-tolerant BQP.",
    ),
    "learning_with_errors": (
        Fraction(49, 50),
        "post_bqp_hardness",
        "Module/Ring-LWE hardness assumes no polynomial quantum lattice break.",
    ),
    "lwe": (
        Fraction(49, 50),
        "post_bqp_hardness",
        "LWE hardness assumes no polynomial quantum lattice break.",
    ),
    "code_based": (
        Fraction(97, 100),
        "post_bqp_hardness",
        "Syndrome decoding hardness assumes no structural Goppa/QC key recovery.",
    ),
    "hash_preimage": (
        Fraction(99, 100),
        "post_bqp_hardness",
        "Structure-free 256/512-bit hash preimage retains >=128/256-bit Grover margin.",
    ),
    "it_mac": (
        Fraction(1, 1),
        "unconditional",
        "Single-use Wegman-Carter GF(2^128) MAC relies only on fresh CSPRNG keys.",
    ),
}
_UNKNOWN_PROBLEM_BASELINE: Final[Fraction] = Fraction(17, 20)


# ==============================================================================
# UTILITY MODULES
# ==============================================================================


class CryptoUtils:
    """Pure Python cryptographic utilities grounded in stdlib and IT-MAC."""

    @staticmethod
    def secure_hash(data: bytes, algo: str = "sha256") -> str:
        """Return hex digest for ``data`` using SHA-256/384/512 or BLAKE2b."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        if not isinstance(algo, str):
            raise TypeError("algo must be a string")
        normalized = algo.lower()
        if normalized == "sha256":
            return hashlib.sha256(data).hexdigest()
        if normalized == "sha384":
            return hashlib.sha384(data).hexdigest()
        if normalized == "sha512":
            return hashlib.sha512(data).hexdigest()
        if normalized == "blake2b":
            return hashlib.blake2b(data).hexdigest()
        raise ValueError(f"Unknown hash algorithm: {algo!r}")

    @staticmethod
    def secure_compare(a: bytes, b: bytes) -> bool:
        """Constant-time equality check via ``hmac.compare_digest``."""
        if not isinstance(a, (bytes, bytearray, memoryview)) or not isinstance(
            b, (bytes, bytearray, memoryview)
        ):
            raise TypeError("both inputs to secure_compare must be bytes-like")
        return hmac.compare_digest(a, b)

    @staticmethod
    def generate_random_bytes(length: int) -> bytes:
        """Generate ``length`` cryptographically secure random bytes."""
        if not isinstance(length, int) or isinstance(length, bool):
            raise TypeError("length must be an integer")
        if length < 0:
            raise ValueError("length must be non-negative")
        return secrets.token_bytes(length)

    @staticmethod
    def derive_key(
        secret: str,
        salt: bytes | None = None,
        iterations: int = 200_000,
        dklen: int = 32,
    ) -> bytes:
        """Derive a key from ``secret`` using PBKDF2-HMAC-SHA512."""
        if not isinstance(secret, str) or not secret:
            raise ValueError("secret must be a non-empty string")
        if salt is None:
            actual_salt = secrets.token_bytes(16)
        else:
            if not isinstance(salt, bytes):
                raise TypeError("salt must be bytes or None")
            if len(salt) == 0:
                raise ValueError("salt must be non-empty bytes")
            actual_salt = salt
        if not isinstance(iterations, int) or isinstance(iterations, bool):
            raise TypeError("iterations must be an integer")
        if iterations < 100_000:
            raise ValueError("iterations must be at least 100000")
        if not isinstance(dklen, int) or isinstance(dklen, bool) or dklen <= 0:
            raise ValueError("dklen must be a positive integer")
        return hashlib.pbkdf2_hmac(
            "sha512",
            secret.encode("utf-8"),
            actual_salt,
            iterations,
            dklen=dklen,
        )

    @staticmethod
    def derive_circuit_key(
        ikm: bytes,
        *,
        salt: bytes = b"",
        info: bytes = b"tauhaulity-br-circuit-v1",
        length: int = 32,
    ) -> bytes:
        """Derive a symmetric key through ``tauhaulity.circuit`` HKDF-SHA-512."""
        if not isinstance(ikm, bytes) or not ikm:
            raise ValueError("ikm must be non-empty bytes")
        if not isinstance(salt, bytes):
            raise TypeError("salt must be bytes")
        if not isinstance(info, bytes):
            raise TypeError("info must be bytes")
        if not isinstance(length, int) or isinstance(length, bool) or length <= 0:
            raise ValueError("length must be a positive integer")
        prk = hkdf_sha512_extract(salt, ikm)
        return hkdf_sha512_expand(prk, info, length)

    @staticmethod
    def authenticate_payload(
        key: OneTimeKeyMaterial,
        payload: bytes,
        *,
        aad: bytes = b"",
        ledger: OneTimeKeyLedger | None = None,
    ) -> bytes:
        """Compute a 16-byte single-use Wegman-Carter GF(2^128) IT-MAC tag."""
        if not isinstance(key, OneTimeKeyMaterial):
            raise TypeError("key must be an instance of OneTimeKeyMaterial")
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")
        if not isinstance(aad, bytes):
            raise TypeError("aad must be bytes")
        active_ledger = ledger if ledger is not None else _DEFAULT_MAC_LEDGER
        return WegmanCarterMac(active_ledger).sign(key, payload, aad=aad)

    @staticmethod
    def verify_payload(
        key: OneTimeKeyMaterial,
        payload: bytes,
        tag: bytes,
        *,
        aad: bytes = b"",
    ) -> bool:
        """Verify a Wegman-Carter GF(2^128) IT-MAC tag in constant time."""
        if not isinstance(key, OneTimeKeyMaterial):
            raise TypeError("key must be an instance of OneTimeKeyMaterial")
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")
        if not isinstance(tag, bytes):
            raise TypeError("tag must be bytes")
        if not isinstance(aad, bytes):
            raise TypeError("aad must be bytes")
        return WegmanCarterMac.verify(key, payload, tag, aad=aad)

    @staticmethod
    def seal_payload(
        payload: bytes,
        hmac_key: bytes,
        *,
        aad: bytes = b"tauhaulity-br-v1",
        it_key: OneTimeKeyMaterial | None = None,
        ledger: OneTimeKeyLedger | None = None,
    ) -> MultiPrimitiveSeal:
        """Seal ``payload`` with BLAKE2b-512, HMAC-SHA512, and optional IT-MAC."""
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")
        if not isinstance(hmac_key, bytes):
            raise TypeError("hmac_key must be bytes")
        if not isinstance(aad, bytes):
            raise TypeError("aad must be bytes")
        mac_engine = WegmanCarterMac(ledger or _DEFAULT_MAC_LEDGER) if it_key is not None else None
        return MultiPrimitiveSeal.seal(
            payload,
            hmac_key,
            aad=aad,
            it_key=it_key,
            mac_engine=mac_engine,
        )

    @staticmethod
    def verify_seal(
        seal: MultiPrimitiveSeal,
        payload: bytes,
        hmac_key: bytes,
        *,
        aad: bytes = b"tauhaulity-br-v1",
        it_key: OneTimeKeyMaterial | None = None,
    ) -> bool:
        """Verify a ``MultiPrimitiveSeal`` in constant time."""
        if not isinstance(seal, MultiPrimitiveSeal):
            raise TypeError("seal must be a MultiPrimitiveSeal")
        if not isinstance(payload, bytes) or not isinstance(hmac_key, bytes) or not isinstance(aad, bytes):
            raise TypeError("payload, hmac_key, and aad must be bytes")
        return seal.verify(payload, hmac_key, aad=aad, it_key=it_key)


class RandomUtils:
    """Cryptographic entropy inspection and byte-uniformity quality checks."""

    @staticmethod
    def shannon_entropy(data: bytes) -> float:
        """Return Shannon entropy in bits per byte for ``data`` (0.0 .. 8.0)."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        raw = bytes(data)
        total = len(raw)
        if total == 0:
            return 0.0
        counts = Counter(raw)
        entropy = 0.0
        for count in counts.values():
            prob = count / total
            entropy -= prob * math.log2(prob)
        return entropy

    @staticmethod
    def test_random_quality(
        data: bytes | None = None,
        *,
        sample_size: int = 1024,
        rng: secrets.SystemRandom | None = None,
    ) -> bool:
        """Inspect byte uniformity and Shannon entropy on CSPRNG or supplied bytes."""
        if data is not None:
            if not isinstance(data, (bytes, bytearray, memoryview)):
                raise TypeError("data must be bytes-like or None")
            sample = bytes(data)
        else:
            if not isinstance(sample_size, int) or isinstance(sample_size, bool) or sample_size < 64:
                raise ValueError("sample_size must be an integer >= 64")
            if rng is not None:
                if not isinstance(rng, secrets.SystemRandom):
                    raise TypeError("rng must be secrets.SystemRandom")
                sample = bytes(rng.getrandbits(8) for _ in range(sample_size))
            else:
                sample = secrets.token_bytes(sample_size)

        length = len(sample)
        if length < 64:
            return False

        mean = sum(sample) / length
        variance = sum((b - mean) ** 2 for b in sample) / length
        std_dev = math.sqrt(variance)
        entropy = RandomUtils.shannon_entropy(sample)

        min_entropy = 7.2 if length >= 256 else 5.5
        return (96.0 <= mean <= 159.0) and (std_dev >= 55.0) and (entropy >= min_entropy)


# ==============================================================================
# UNCERTAINTY MONITOR MODULE
# ==============================================================================


class UncertaintyMonitor:
    """Monitor cryptographic problem hardness with deterministic rational bounds."""

    def __init__(self, *, max_history: int = 1000) -> None:
        if not isinstance(max_history, int) or isinstance(max_history, bool) or max_history < 1:
            raise ValueError("max_history must be a positive integer")
        self._lock = threading.RLock()
        self._max_history = max_history
        self.problem_hardness: dict[str, float] = {}
        self.history: dict[str, deque[dict[str, float]]] = {}

    @staticmethod
    def _validate_problem_id(problem_id: str) -> str:
        if not isinstance(problem_id, str) or not problem_id.strip():
            raise ValueError("problem_id must be a non-empty string")
        return problem_id

    @staticmethod
    def _baseline_spec(problem_id: str) -> tuple[Fraction, str, str]:
        if problem_id in _BASELINE_HARDNESS_CATALOG:
            return _BASELINE_HARDNESS_CATALOG[problem_id]
        return (
            _UNKNOWN_PROBLEM_BASELINE,
            "post_bqp_hardness",
            f"Conservative prior assigned for uncatalogued problem {problem_id!r}.",
        )

    def _compute_bounds_locked(self, problem_id: str) -> dict[str, Any]:
        baseline_frac, tier, assumption = self._baseline_spec(problem_id)
        if problem_id not in self.problem_hardness:
            self.problem_hardness[problem_id] = float(baseline_frac)
        hardness_val = self.problem_hardness[problem_id]
        hardness_frac = Fraction(hardness_val).limit_denominator(10_000)

        samples = list(self.history.get(problem_id, ()))
        n = len(samples)
        if n == 0:
            prior_margin = Fraction(1, 20) if problem_id in _BASELINE_HARDNESS_CATALOG else Fraction(1, 10)
            uncertainty_frac = prior_margin
            confidence = 0.85 if problem_id in _BASELINE_HARDNESS_CATALOG else 0.70
        else:
            vals = [entry["hardness"] for entry in samples]
            mean_val = sum(vals) / n
            variance = sum((x - mean_val) ** 2 for x in vals) / n
            empirical_std = math.sqrt(variance)
            # Conservative finite-sample half-width shrinks deterministically as 1 / (2 * (n + 1)).
            finite_sample_floor = 1.0 / (2.0 * (n + 1) * 10.0)
            margin_val = min(0.5, max(empirical_std, finite_sample_floor))
            uncertainty_frac = Fraction(margin_val).limit_denominator(10_000)
            stability = max(0.0, 1.0 - (2.0 * empirical_std))
            confidence = min(0.99, round((0.80 + 0.19 * (n / (n + 4.0))) * stability, 6))

        lower_frac = max(Fraction(0, 1), hardness_frac - uncertainty_frac)
        upper_frac = min(Fraction(1, 1), hardness_frac + uncertainty_frac)
        is_critical = hardness_val < ALERT_THRESHOLD

        return {
            "problem_id": problem_id,
            "hardness": float(hardness_frac),
            "uncertainty": float(uncertainty_frac),
            "confidence": float(confidence),
            "lower_bound": float(lower_frac),
            "upper_bound": float(upper_frac),
            "is_critical": is_critical,
            "assumption_tier": tier,
            "open_assumption": assumption,
            "bound_fraction": (int(lower_frac.numerator), int(lower_frac.denominator)),
            "upper_bound_fraction": (int(upper_frac.numerator), int(upper_frac.denominator)),
            "sample_count": n,
        }

    def measure_hardness(self, problem_id: str) -> dict[str, Any]:
        """Return deterministic hardness and uncertainty metrics for ``problem_id``."""
        pid = self._validate_problem_id(problem_id)
        with self._lock:
            return self._compute_bounds_locked(pid)

    def update_measurement(self, problem_id: str, measured_hardness: float) -> dict[str, Any]:
        """Record a finite hardness observation in [0.0, 1.0] and recompute bounds."""
        pid = self._validate_problem_id(problem_id)
        if not isinstance(measured_hardness, (int, float)) or isinstance(measured_hardness, bool):
            raise TypeError("measured_hardness must be a float")
        val = float(measured_hardness)
        if not math.isfinite(val) or not (0.0 <= val <= 1.0):
            raise ValueError("measured_hardness must be finite and within [0.0, 1.0]")

        with self._lock:
            self.problem_hardness[pid] = val
            if pid not in self.history:
                self.history[pid] = deque(maxlen=self._max_history)
            self.history[pid].append(
                {
                    "timestamp": time.time(),
                    "hardness": val,
                }
            )
            return self._compute_bounds_locked(pid)

    def get_uncertainty_bounds(self, problem_id: str) -> dict[str, Any]:
        """Return conservative bounds ``(hardness, confidence, lower_bound, upper_bound, is_critical)``."""
        pid = self._validate_problem_id(problem_id)
        with self._lock:
            return self._compute_bounds_locked(pid)

    def get_all_hardness(self) -> dict[str, float]:
        """Return a thread-safe snapshot of tracked hardness estimates."""
        with self._lock:
            return dict(self.problem_hardness)

    def get_gap_ladder(self) -> GapLadder:
        """Build a ``GapLadder`` containing exact rational claims for all tracked problems."""
        with self._lock:
            ladder = GapLadder()
            for pid in sorted(self.problem_hardness):
                bounds = self._compute_bounds_locked(pid)
                num, den = bounds["bound_fraction"]
                claim = GapClaim(
                    claim_id=f"br-hardness-{pid}",
                    statement=f"Conservative lower hardness bound for {pid}",
                    assumption_tier=bounds["assumption_tier"],
                    bound_numerator=num,
                    bound_denominator=den,
                    verified=not bounds["is_critical"],
                    evidence=f"samples={bounds['sample_count']} hardness={bounds['hardness']:.4f}",
                    open_assumption=bounds["open_assumption"],
                )
                ladder.add(claim)
            return ladder


# ==============================================================================
# KEY MANAGEMENT MODULE
# ==============================================================================


class KeyManager:
    """Thread-safe key management with expiry rotation and fallback tracking."""

    def __init__(
        self,
        key_refresh_interval: float | None = KEY_REFRESH_INTERVAL,
        rotation_policy: str = "circular",
        *,
        max_fallbacks: int = 64,
    ) -> None:
        if key_refresh_interval is not None:
            if not isinstance(key_refresh_interval, (int, float)) or isinstance(
                key_refresh_interval, bool
            ):
                raise TypeError("key_refresh_interval must be a float or None")
            if not math.isfinite(float(key_refresh_interval)) or float(key_refresh_interval) <= 0.0:
                raise ValueError("key_refresh_interval must be strictly positive and finite")
        if rotation_policy not in SUPPORTED_ROTATION_POLICIES:
            raise ValueError(f"Unsupported rotation_policy: {rotation_policy!r}")
        if not isinstance(max_fallbacks, int) or isinstance(max_fallbacks, bool) or max_fallbacks < 1:
            raise ValueError("max_fallbacks must be a positive integer")

        self._lock = threading.RLock()
        self.key_refresh_interval: float | None = (
            float(key_refresh_interval) if key_refresh_interval is not None else None
        )
        self.rotation_policy = rotation_policy
        self._max_fallbacks = max_fallbacks

        self.keys: dict[str, dict[str, Any]] = {}
        self._secret_bytes: dict[str, bytes] = {}
        self._it_keys: dict[str, OneTimeKeyMaterial] = {}
        self.current_key: str | None = None
        self.fallback_keys: list[dict[str, Any]] = []
        self.it_ledger = OneTimeKeyLedger()

    @staticmethod
    def _public_snapshot(record: dict[str, Any]) -> dict[str, Any]:
        return {
            "key_id": record["key_id"],
            "type": record["type"],
            "key_type": record["type"],
            "created": record["created"],
            "expires": record["expires"],
            "public": record["public"],
            "public_metadata": dict(record["public_metadata"]),
        }

    def generate_key(
        self,
        key_type: str = "hybrid",
        key_id: str | None = None,
    ) -> dict[str, Any]:
        """Generate a new key record in ``{'hybrid', 'it_mac', 'classical'}``."""
        if not isinstance(key_type, str) or key_type not in SUPPORTED_KEY_TYPES:
            raise ValueError(
                f"Unsupported key_type {key_type!r}; expected one of {sorted(SUPPORTED_KEY_TYPES)}"
            )
        if key_id is not None:
            if not isinstance(key_id, str) or not key_id.strip():
                raise ValueError("key_id must be a non-empty string when provided")
            actual_key_id = key_id
        else:
            actual_key_id = secrets.token_hex(16)

        now = time.time()
        expires = now + self.key_refresh_interval if self.key_refresh_interval is not None else None

        secret_raw: bytes | None = None
        it_material: OneTimeKeyMaterial | None = None
        public_meta: dict[str, Any]

        if key_type == "it_mac":
            it_material = OneTimeKeyMaterial.generate(key_id=actual_key_id)
            digest = hashlib.sha256(it_material.h_key + it_material.pad).hexdigest()
            public_meta = {
                "key_id": actual_key_id,
                "key_type": "it_mac",
                "it_key_id": it_material.key_id,
                "key_digest": digest,
            }
        elif key_type == "classical":
            seed = secrets.token_bytes(32)
            salt = secrets.token_bytes(32)
            prk = hkdf_sha512_extract(salt, seed)
            secret_raw = hkdf_sha512_expand(
                prk,
                f"tauhaulity-br-key:classical:{actual_key_id}".encode("utf-8"),
                32,
            )
            digest = hashlib.sha256(secret_raw).hexdigest()
            public_meta = {
                "key_id": actual_key_id,
                "key_type": "classical",
                "kdf": "HKDF-SHA-512",
                "key_digest": digest,
            }
        else:
            seed = secrets.token_bytes(32)
            salt = secrets.token_bytes(32)
            prk = hkdf_sha512_extract(salt, seed)
            secret_raw = hkdf_sha512_expand(
                prk,
                f"tauhaulity-br-key:hybrid:{actual_key_id}".encode("utf-8"),
                32,
            )
            it_material = OneTimeKeyMaterial.generate(key_id=f"{actual_key_id}:it")
            digest = hashlib.sha256(secret_raw + it_material.h_key + it_material.pad).hexdigest()
            public_meta = {
                "key_id": actual_key_id,
                "key_type": "hybrid",
                "kdf": "HKDF-SHA-512",
                "aead": "XChaCha20-Poly1305",
                "it_key_id": it_material.key_id,
                "key_digest": digest,
            }

        record = {
            "key_id": actual_key_id,
            "type": key_type,
            "created": now,
            "expires": expires,
            "public": json.dumps(public_meta, sort_keys=True),
            "public_metadata": public_meta,
        }

        with self._lock:
            self.keys[actual_key_id] = record
            if secret_raw is not None:
                self._secret_bytes[actual_key_id] = secret_raw
            if it_material is not None:
                self._it_keys[actual_key_id] = it_material
            if self.current_key is None:
                self.current_key = actual_key_id
            return self._public_snapshot(record)

    def get_current_key(self) -> dict[str, Any]:
        """Return metadata for the active non-expired key, rotating if expired."""
        with self._lock:
            if self.current_key is None or self.current_key not in self.keys:
                generated = self.generate_key("hybrid")
                self.current_key = generated["key_id"]
                return generated

            record = self.keys[self.current_key]
            expires = record["expires"]
            if (
                isinstance(expires, (int, float))
                and not isinstance(expires, bool)
                and math.isfinite(float(expires))
                and time.time() >= float(expires)
            ):
                return self.rotate_key()
            return self._public_snapshot(record)

    @staticmethod
    def _assert_no_sensitive_keys(obj: object, _seen: set[int] | None = None) -> None:
        """Recursively reject forbidden secret key names at any nesting level."""
        if _seen is None:
            _seen = set()
        if isinstance(obj, Mapping):
            obj_id = id(obj)
            if obj_id in _seen:
                return
            _seen.add(obj_id)
            for key, value in obj.items():
                if isinstance(key, str) and key.lower() in _SENSITIVE_FALLBACK_KEYS:
                    raise ValueError(
                        f"fallback key metadata must not contain sensitive key {key!r}"
                    )
                KeyManager._assert_no_sensitive_keys(value, _seen)
        elif isinstance(obj, (list, tuple, set, frozenset)):
            obj_id = id(obj)
            if obj_id in _seen:
                return
            _seen.add(obj_id)
            for item in obj:
                KeyManager._assert_no_sensitive_keys(item, _seen)

    def _retained_key_ids(self) -> set[str]:
        """Return key IDs currently active or referenced in ``fallback_keys``."""
        retained: set[str] = {
            entry["key_id"]
            for entry in self.fallback_keys
            if isinstance(entry.get("key_id"), str)
        }
        if self.current_key is not None:
            retained.add(self.current_key)
        return retained

    def _evict_key_id(self, key_id: str) -> None:
        """Remove a single key ID from metadata and secret stores."""
        self.keys.pop(key_id, None)
        self._secret_bytes.pop(key_id, None)
        self._it_keys.pop(key_id, None)

    def _evict_unreferenced_keys(self) -> None:
        """Evict key records and secret material not active or in ``fallback_keys``."""
        retained = self._retained_key_ids()
        stale_ids = (
            set(self.keys.keys())
            | set(self._secret_bytes.keys())
            | set(self._it_keys.keys())
        ) - retained
        for stale_id in stale_ids:
            self._evict_key_id(stale_id)

    def _ensure_current_key_fresh(self) -> str | None:
        """Return ``self.current_key``, auto-rotating if the active key has expired."""
        if self.current_key is None or self.current_key not in self.keys:
            return self.current_key
        record = self.keys[self.current_key]
        expires = record["expires"]
        if (
            isinstance(expires, (int, float))
            and not isinstance(expires, bool)
            and math.isfinite(float(expires))
            and time.time() >= float(expires)
        ):
            rotated = self.rotate_key()
            return str(rotated["key_id"])
        return self.current_key

    def rotate_key(self, key_type: str | None = None) -> dict[str, Any]:
        """Archive the active key metadata into ``fallback_keys`` and activate a fresh key."""
        with self._lock:
            next_type = key_type
            if self.current_key is not None and self.current_key in self.keys:
                old_record = self.keys[self.current_key]
                if next_type is None:
                    next_type = old_record["type"]
                self.add_fallback(self._public_snapshot(old_record))
            if next_type is None:
                next_type = "hybrid"
            new_key = self.generate_key(key_type=next_type)
            self.current_key = new_key["key_id"]
            self._evict_unreferenced_keys()
            return new_key

    def add_fallback(self, key_data: dict[str, Any]) -> None:
        """Store a normalized public fallback key metadata entry."""
        if not isinstance(key_data, dict):
            raise TypeError("key_data must be a dict")
        key_id = key_data.get("key_id")
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("fallback key_data must include a non-empty 'key_id'")
        ktype = key_data.get("type") or key_data.get("key_type")
        if not isinstance(ktype, str) or ktype not in SUPPORTED_KEY_TYPES:
            raise ValueError("fallback key_data must include a valid 'type'")

        raw_public_meta = key_data.get("public_metadata")
        if raw_public_meta is None:
            public_meta: dict[str, Any] = {}
        elif isinstance(raw_public_meta, Mapping):
            public_meta = dict(raw_public_meta)
        else:
            raise TypeError("fallback key_data 'public_metadata' must be a mapping or None")

        self._assert_no_sensitive_keys(key_data)
        self._assert_no_sensitive_keys(public_meta)

        normalized = {
            "key_id": key_id,
            "type": ktype,
            "key_type": ktype,
            "created": key_data.get("created"),
            "expires": key_data.get("expires"),
            "public": key_data.get("public", ""),
            "public_metadata": public_meta,
        }

        with self._lock:
            pruned_id: str | None = None
            if len(self.fallback_keys) >= self._max_fallbacks:
                pruned = self.fallback_keys.pop(0)
                if isinstance(pruned.get("key_id"), str):
                    pruned_id = pruned["key_id"]
            self.fallback_keys.append(normalized)
            if pruned_id is not None and pruned_id not in self._retained_key_ids():
                self._evict_key_id(pruned_id)

    def get_hmac_key(self, key_id: str | None = None) -> bytes | None:
        """Return internal symmetric/HMAC secret bytes for ``key_id`` (or active key)."""
        with self._lock:
            target = self._ensure_current_key_fresh() if key_id is None else key_id
            if target is None:
                return None
            return self._secret_bytes.get(target)

    def get_it_key(self, key_id: str | None = None) -> OneTimeKeyMaterial | None:
        """Return the ``OneTimeKeyMaterial`` associated with ``key_id`` (or active key)."""
        with self._lock:
            target = self._ensure_current_key_fresh() if key_id is None else key_id
            if target is None:
                return None
            return self._it_keys.get(target)

    def issue_one_time_key(self, key_id: str | None = None) -> OneTimeKeyMaterial:
        """Generate a fresh single-use ``OneTimeKeyMaterial`` without storing it as long-lived."""
        return OneTimeKeyMaterial.generate(key_id=key_id)


# ==============================================================================
# TRAFFIC ANALYZER MODULE
# ==============================================================================


class TrafficAnalyzer:
    """Thread-safe zero-dependency traffic analyzer with bounded windows and flows."""

    def __init__(
        self,
        window_size: int = ANALYSIS_WINDOW,
        threshold: float = ANOMALY_THRESHOLD,
        *,
        max_flows: int = 4096,
    ) -> None:
        if not isinstance(window_size, int) or isinstance(window_size, bool) or window_size < 1:
            raise ValueError("window_size must be a positive integer")
        if not isinstance(threshold, (int, float)) or isinstance(threshold, bool):
            raise TypeError("threshold must be a positive finite float")
        if not math.isfinite(float(threshold)) or float(threshold) <= 0.0:
            raise ValueError("threshold must be strictly positive and finite")
        if not isinstance(max_flows, int) or isinstance(max_flows, bool) or max_flows < 1:
            raise ValueError("max_flows must be a positive integer")

        self._lock = threading.RLock()
        self.window_size = window_size
        self.threshold = float(threshold)
        self.max_flows = max_flows
        self.packet_times: deque[float] = deque(maxlen=window_size)
        self.packet_sizes: deque[int] = deque(maxlen=window_size)
        self.flow_stats: dict[str, dict[str, Any]] = {}

    def record_packet(
        self,
        timestamp: float,
        size: int,
        destination: str | None = None,
    ) -> None:
        """Record an observed packet and update bounded flow statistics."""
        if not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool):
            raise TypeError("timestamp must be a finite number")
        ts = float(timestamp)
        if not math.isfinite(ts):
            raise ValueError("timestamp must be finite")
        if not isinstance(size, int) or isinstance(size, bool):
            raise TypeError("size must be an integer")
        if size < 0:
            raise ValueError("size must be a non-negative integer")
        if destination is not None and not isinstance(destination, str):
            raise TypeError("destination must be a string or None")

        with self._lock:
            self.packet_times.append(ts)
            self.packet_sizes.append(size)

            if destination:
                if destination in self.flow_stats:
                    flow = self.flow_stats.pop(destination)
                    if flow["first_seen"] is None or ts < flow["first_seen"]:
                        flow["first_seen"] = ts
                    flow["last_seen"] = max(float(flow["last_seen"]), ts)
                else:
                    if len(self.flow_stats) >= self.max_flows:
                        oldest_key = next(iter(self.flow_stats))
                        del self.flow_stats[oldest_key]
                    flow = {
                        "count": 0,
                        "total_size": 0,
                        "first_seen": ts,
                        "last_seen": ts,
                        "destinations": set(),
                    }
                flow["count"] += 1
                flow["total_size"] += size
                flow["destinations"].add(destination)
                self.flow_stats[destination] = flow

    def get_statistics(self) -> dict[str, Any]:
        """Compute deterministic packet statistics and 3-sigma z-score anomalies."""
        with self._lock:
            if not self.packet_sizes:
                return {
                    "status": "no_data",
                    "packet_count": 0,
                    "flow_count": len(self.flow_stats),
                    "anomaly_count": 0,
                    "anomalies": [],
                    "is_anomalous": False,
                }

            sizes = list(self.packet_sizes)
            count = len(sizes)
            mean_size = sum(sizes) / count
            variance = sum((x - mean_size) ** 2 for x in sizes) / count
            std_dev = math.sqrt(variance)

            anomalies: list[dict[str, Any]] = []
            if std_dev > 0.0:
                cutoff = self.threshold * std_dev
                for idx, size in enumerate(sizes):
                    diff = abs(size - mean_size)
                    if diff > cutoff:
                        anomalies.append(
                            {
                                "index": idx,
                                "size": size,
                                "deviation": (size - mean_size) / std_dev,
                            }
                        )

            return {
                "status": "ok",
                "mean_packet_size": mean_size,
                "std_dev": std_dev,
                "packet_count": count,
                "flow_count": len(self.flow_stats),
                "anomaly_count": len(anomalies),
                "anomalies": anomalies,
                "is_anomalous": len(anomalies) > 0,
            }

    def get_flow_snapshot(self) -> dict[str, dict[str, Any]]:
        """Return a thread-safe deep copy of tracked flow statistics."""
        with self._lock:
            return {
                key: {
                    "count": val["count"],
                    "total_size": val["total_size"],
                    "first_seen": val["first_seen"],
                    "last_seen": val["last_seen"],
                    "destinations": sorted(val["destinations"]),
                }
                for key, val in self.flow_stats.items()
            }


# ==============================================================================
# PATTERN RECOGNIZER MODULE
# ==============================================================================


class PatternRecognizer:
    """Deterministic text and numeric threat pattern recognizer."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.patterns: dict[str, dict[str, Any]] = {}
        self.training_samples: dict[str, list[Any]] = defaultdict(list)

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        cleaned = "".join(ch if ch.isalnum() else " " for ch in text.lower())
        return [tok for tok in cleaned.split() if tok]

    @staticmethod
    def _char_ngrams(text: str, n: int = 4) -> list[str]:
        normalized = " ".join(text.lower().split())
        if not normalized:
            return []
        if len(normalized) < n:
            return [normalized]
        return [normalized[i : i + n] for i in range(len(normalized) - n + 1)]

    def train(self, data: Sequence[str | int | float], pattern_name: str) -> None:
        """Train or extend a labeled pattern class with homogeneous text or numeric data."""
        if not isinstance(pattern_name, str) or not pattern_name.strip():
            raise ValueError("pattern_name must be a non-empty string")
        if (
            not isinstance(data, Sequence)
            or isinstance(data, (str, bytes, bytearray))
            or len(data) == 0
        ):
            raise ValueError("training data must be a non-empty sequence")

        all_str = all(isinstance(item, str) for item in data)
        all_num = all(
            isinstance(item, (int, float))
            and not isinstance(item, bool)
            and math.isfinite(float(item))
            for item in data
        )
        if not (all_str or all_num):
            raise TypeError("training data must be uniformly strings or finite numbers")
        if all_str and not any(item.strip() for item in data):
            raise ValueError("text training data must include at least one non-blank string")

        incoming_type = "text" if all_str else "numeric"

        with self._lock:
            existing = self.patterns.get(pattern_name)
            if existing is not None and existing["type"] != incoming_type:
                raise TypeError(
                    f"pattern {pattern_name!r} already trained as {existing['type']!r}, cannot mix with {incoming_type!r}"
                )

            if incoming_type == "text":
                self.training_samples[pattern_name].extend(data)
                all_samples: list[str] = list(self.training_samples[pattern_name])
                token_counts: Counter[str] = Counter()
                ngram_counts: Counter[str] = Counter()
                for sample in all_samples:
                    token_counts.update(self._tokenize(sample))
                    ngram_counts.update(self._char_ngrams(sample, 4))
                self.patterns[pattern_name] = {
                    "type": "text",
                    "sample_count": len(all_samples),
                    "token_counts": dict(token_counts),
                    "ngram_counts": dict(ngram_counts),
                    "most_frequent": dict(token_counts.most_common(10)),
                    "patterns": [
                        {"pattern": gram, "count": cnt}
                        for gram, cnt in ngram_counts.most_common(10)
                    ],
                }
            else:
                self.training_samples[pattern_name].extend(float(x) for x in data)
                values: list[float] = list(self.training_samples[pattern_name])
                mean_val = sum(values) / len(values)
                variance = sum((x - mean_val) ** 2 for x in values) / len(values)
                std_val = math.sqrt(variance)
                self.patterns[pattern_name] = {
                    "type": "numeric",
                    "sample_count": len(values),
                    "mean": mean_val,
                    "std": std_val,
                    "min": min(values),
                    "max": max(values),
                }

    @staticmethod
    def _jaccard(a: set[str], b: set[str]) -> float:
        if not a or not b:
            return 0.0
        union = a | b
        if not union:
            return 0.0
        return len(a & b) / len(union)

    def classify(self, new_data: object, threshold: float = 0.5) -> dict[str, Any]:
        """Deterministically classify ``new_data`` against trained pattern classes."""
        if not isinstance(threshold, (int, float)) or isinstance(threshold, bool):
            raise TypeError("threshold must be a finite float in [0.0, 1.0]")
        thresh = float(threshold)
        if not math.isfinite(thresh) or not (0.0 <= thresh <= 1.0):
            raise ValueError("threshold must be in [0.0, 1.0]")

        if new_data is None or isinstance(new_data, bool):
            raise TypeError("new_data must be a string or finite number")

        if isinstance(new_data, str):
            if not new_data.strip():
                return {"prediction": "unknown", "confidence": 0.0, "details": {}}
            query_tokens = set(self._tokenize(new_data))
            query_ngrams = set(self._char_ngrams(new_data, 4))

            with self._lock:
                candidates: list[tuple[float, str, dict[str, Any]]] = []
                for label, info in self.patterns.items():
                    if info["type"] != "text":
                        continue
                    pat_tokens = set(info["token_counts"].keys())
                    pat_ngrams = set(info["ngram_counts"].keys())
                    tok_containment = (
                        len(query_tokens & pat_tokens) / len(query_tokens)
                        if query_tokens
                        else 0.0
                    )
                    gram_containment = (
                        len(query_ngrams & pat_ngrams) / len(query_ngrams)
                        if query_ngrams
                        else 0.0
                    )
                    best_exemplar = 0.0
                    for sample in self.training_samples.get(label, ()):
                        s_tokens = set(self._tokenize(sample))
                        s_ngrams = set(self._char_ngrams(sample, 4))
                        t_jac = self._jaccard(query_tokens, s_tokens)
                        g_jac = self._jaccard(query_ngrams, s_ngrams)
                        exemplar_sim = (
                            0.5 * t_jac + 0.5 * g_jac
                            if (query_ngrams and s_ngrams)
                            else t_jac
                        )
                        best_exemplar = max(best_exemplar, exemplar_sim)

                    class_sim = (
                        0.5 * tok_containment + 0.5 * gram_containment
                        if query_ngrams
                        else tok_containment
                    )
                    score = 0.65 * best_exemplar + 0.35 * class_sim
                    candidates.append((score, label, info))

            if not candidates:
                return {"prediction": "unknown", "confidence": 0.0, "details": {}}
            best_score, best_label, best_info = max(candidates, key=lambda item: (item[0], item[1]))
            confidence = round(min(1.0, max(0.0, best_score)), 6)
            prediction = best_label if confidence >= thresh else "unknown"
            return {
                "prediction": prediction,
                "confidence": confidence,
                "details": {
                    "matched_pattern": best_label,
                    "type": "text",
                    "sample_count": best_info["sample_count"],
                },
            }

        if isinstance(new_data, (int, float)):
            val = float(new_data)
            if not math.isfinite(val):
                raise ValueError("numeric input must be finite")
            with self._lock:
                num_candidates: list[tuple[float, str, dict[str, Any], float]] = []
                for label, info in self.patterns.items():
                    if info["type"] != "numeric":
                        continue
                    mean_val = info["mean"]
                    std_val = info["std"]
                    if std_val > 0.0:
                        z_score = abs(val - mean_val) / std_val
                        score = math.exp(-0.5 * (z_score ** 2))
                    else:
                        z_score = 0.0 if val == mean_val else math.inf
                        score = 1.0 if val == mean_val else 0.0
                    num_candidates.append((score, label, info, z_score))

            if not num_candidates:
                return {"prediction": "unknown", "confidence": 0.0, "details": {}}
            best_score, best_label, best_info, best_z = max(
                num_candidates, key=lambda item: (item[0], item[1])
            )
            confidence = round(min(1.0, max(0.0, best_score)), 6)
            prediction = best_label if confidence >= thresh else "unknown"
            return {
                "prediction": prediction,
                "confidence": confidence,
                "details": {
                    "matched_pattern": best_label,
                    "type": "numeric",
                    "z_score": best_z,
                    "sample_count": best_info["sample_count"],
                },
            }

        raise TypeError("new_data must be a string or finite number")


# ==============================================================================
# BRIDGE INTERFACE MODULE
# ==============================================================================


class BridgeInterface:
    """Thread-safe event bus and external project callback registry."""

    def __init__(self, *, max_callback_errors: int = 100) -> None:
        if (
            not isinstance(max_callback_errors, int)
            or isinstance(max_callback_errors, bool)
            or max_callback_errors < 1
        ):
            raise ValueError("max_callback_errors must be a positive integer")
        self._lock = threading.RLock()
        self._max_callback_errors = max_callback_errors
        self.callbacks: dict[str, list[Callable[[dict[str, Any]], None]]] = {}
        self.connected_projects: list[dict[str, Any]] = []
        self.callback_errors: list[dict[str, Any]] = []

    def register_callback(
        self,
        event_type: str,
        callback: Callable[[dict[str, Any]], None],
    ) -> None:
        """Register ``callback`` for ``event_type``."""
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be a non-empty string")
        if not callable(callback):
            raise TypeError("callback must be callable")
        with self._lock:
            listeners = self.callbacks.setdefault(event_type, [])
            if callback not in listeners:
                listeners.append(callback)

    def emit_event(self, event_type: str, data: dict[str, Any]) -> int:
        """Emit ``data`` to callbacks registered for ``event_type``; return success count."""
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be a non-empty string")
        if not isinstance(data, dict):
            raise TypeError("event data must be a dict")

        with self._lock:
            listeners = list(self.callbacks.get(event_type, ()))

        delivered = 0
        payload = dict(data)
        for callback in listeners:
            try:
                callback(payload)
                delivered += 1
            except Exception as exc:
                logger.warning(
                    "BridgeInterface callback %r failed for event %r: %s",
                    callback,
                    event_type,
                    exc,
                )
                error_record = {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "event_type": event_type,
                    "callback": getattr(callback, "__qualname__", repr(callback)),
                    "error": f"{type(exc).__name__}: {exc}",
                }
                with self._lock:
                    if len(self.callback_errors) >= self._max_callback_errors:
                        self.callback_errors.pop(0)
                    self.callback_errors.append(error_record)
        return delivered

    def connect_external(
        self,
        project_name: str,
        callback_func: Callable[[dict[str, Any]], None],
    ) -> dict[str, Any]:
        """Connect an external project and subscribe it to ``alert`` and ``status_update``."""
        if not isinstance(project_name, str) or not project_name.strip():
            raise ValueError("project_name must be a non-empty string")
        if not callable(callback_func):
            raise TypeError("callback_func must be callable")

        now_iso = datetime.now(UTC).isoformat()
        with self._lock:
            self.connected_projects.append(
                {
                    "name": project_name,
                    "callback": callback_func,
                    "connected_at": time.time(),
                }
            )
            self.register_callback("alert", callback_func)
            self.register_callback("status_update", callback_func)

        return {
            "status": "connected",
            "project_name": project_name,
            "connected_at": now_iso,
        }


# ==============================================================================
# MAIN CYBER DEFENSE BRIDGE CLASS
# ==============================================================================


class CyberDefenseBridge:
    """Thread-safe Cyber Defense Bridge orchestrator."""

    def __init__(self, *, max_issued_it_keys: int = 4096) -> None:
        if (
            not isinstance(max_issued_it_keys, int)
            or isinstance(max_issued_it_keys, bool)
            or max_issued_it_keys < 1
        ):
            raise ValueError("max_issued_it_keys must be a positive integer")
        self._state_lock = threading.RLock()
        self._stop_event = threading.Event()
        self._monitor_thread: threading.Thread | None = None
        self._max_issued_it_keys = max_issued_it_keys
        self._issued_it_keys: dict[str, OneTimeKeyMaterial] = {}
        self._issued_circuit_seals: dict[str, tuple[bytes, bytes, bytes]] = {}

        self.crypto_utils = CryptoUtils()
        self.uncertainty_monitor = UncertaintyMonitor()
        self.key_manager = KeyManager()
        self.traffic_analyzer = TrafficAnalyzer()
        self.pattern_recognizer = PatternRecognizer()
        self.bridge_interface = BridgeInterface()

        self.is_running = False
        self.alert_count = 0
        self.start_time: float | None = None
        self.monitor_cycles = 0

    def _monitoring_loop(self, interval: float, stop_event: threading.Event) -> None:
        try:
            while not stop_event.wait(timeout=interval):
                try:
                    self.key_manager.get_current_key()
                    with self._state_lock:
                        if not self.is_running or stop_event.is_set():
                            break
                        self.monitor_cycles += 1
                        cycle = self.monitor_cycles
                    self.bridge_interface.emit_event(
                        "status_update",
                        {
                            "timestamp": datetime.now(UTC).isoformat(),
                            "cycle": cycle,
                            "status": "healthy",
                        },
                    )
                except (RuntimeError, ValueError, OSError) as exc:
                    logger.warning("CyberDefenseBridge monitor cycle error: %s", exc)
        finally:
            with self._state_lock:
                if self._monitor_thread is threading.current_thread():
                    self.is_running = False
                    self._monitor_thread = None

    def start_monitoring(self, interval: float = 60.0) -> dict[str, Any]:
        """Start the background daemon monitoring thread."""
        enforce_self_integrity(lightweight=True)
        if not isinstance(interval, (int, float)) or isinstance(interval, bool):
            raise TypeError("interval must be a positive finite float")
        interval_val = float(interval)
        if not math.isfinite(interval_val) or interval_val <= 0.0:
            raise ValueError("interval must be strictly positive and finite")

        with self._state_lock:
            if self.is_running:
                return {"status": "already_running"}
            stop_event = threading.Event()
            self._stop_event = stop_event
            self.is_running = True
            self.start_time = time.time()
            thread = threading.Thread(
                target=self._monitoring_loop,
                args=(interval_val, stop_event),
                name="tauhaulity-br-monitor",
                daemon=True,
            )
            self._monitor_thread = thread
            thread.start()

        self.bridge_interface.emit_event(
            "system_ready",
            {
                "time": datetime.now(UTC).isoformat(),
                "version": VERSION,
                "name": SYSTEM_NAME,
            },
        )
        return {"status": "monitoring_started", "interval": interval_val}

    def stop_monitoring(self, timeout: float = 2.0) -> dict[str, Any]:
        """Signal the daemon monitoring thread to stop and join within ``timeout``."""
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool):
            raise TypeError("timeout must be a non-negative finite float")
        timeout_val = float(timeout)
        if not math.isfinite(timeout_val) or timeout_val < 0.0:
            raise ValueError("timeout must be non-negative and finite")

        with self._state_lock:
            was_running = self.is_running
            self.is_running = False
            self._stop_event.set()
            thread = self._monitor_thread
            self._monitor_thread = None

        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_val)

        return {
            "status": "stopped",
            "was_running": was_running,
            "thread_alive": bool(thread is not None and thread.is_alive()),
        }

    def connect_external(
        self,
        project_name: str,
        callback_func: Callable[[dict[str, Any]], None],
    ) -> dict[str, Any]:
        """Connect an external defense project to bridge events."""
        return self.bridge_interface.connect_external(project_name, callback_func)

    def get_status_report(self) -> dict[str, Any]:
        """Return a comprehensive thread-safe system status report."""
        enforce_self_integrity(lightweight=True)
        current_time = time.time()
        current_key = self.key_manager.get_current_key()
        traffic_stats = self.traffic_analyzer.get_statistics()

        uncertainty_bounds: dict[str, dict[str, Any]] = {}
        for prob in ("factoring", "discrete_log", "lwe", "code_based"):
            uncertainty_bounds[prob] = self.uncertainty_monitor.get_uncertainty_bounds(prob)

        with self._state_lock:
            is_running = self.is_running
            start_time = self.start_time
            alert_count = self.alert_count
            monitor_cycles = self.monitor_cycles

        with self.key_manager._lock:
            fallback_count = len(self.key_manager.fallback_keys)

        with self.bridge_interface._lock:
            connected_projects = [p["name"] for p in self.bridge_interface.connected_projects]
            registered_events = list(self.bridge_interface.callbacks.keys())
            callback_error_count = len(self.bridge_interface.callback_errors)

        return {
            "system": {
                "name": SYSTEM_NAME,
                "version": VERSION,
                "uptime": current_time - start_time if start_time is not None else 0.0,
                "is_running": is_running,
                "alert_count": alert_count,
                "monitor_cycles": monitor_cycles,
            },
            "crypto": {
                "key_id": current_key["key_id"],
                "key_type": current_key["type"],
                "key_expires": current_key["expires"],
                "fallback_count": fallback_count,
                "circuit_kdf": "HKDF-SHA-512",
                "circuit_aead": "XChaCha20-Poly1305",
            },
            "monitoring": {
                "uncertainty_bounds": uncertainty_bounds,
                "traffic_status": traffic_stats,
            },
            "bridge": {
                "connected_projects": connected_projects,
                "registered_events": registered_events,
                "callback_error_count": callback_error_count,
            },
        }

    def handle_alert(
        self,
        severity: str,
        source: str,
        data: dict[str, Any],
    ) -> dict[str, Any]:
        """Process an alert, update traffic stats, emit event, and rotate on critical."""
        enforce_self_integrity(lightweight=True)
        if not isinstance(severity, str) or not severity.strip():
            raise ValueError("severity must be a non-empty string")
        if not isinstance(source, str) or not source.strip():
            raise ValueError("source must be a non-empty string")
        if not isinstance(data, dict):
            raise TypeError("data must be a dict")

        raw_size = data.get("size")
        if raw_size is not None:
            if isinstance(raw_size, bool) or not isinstance(raw_size, int):
                raise TypeError("alert data 'size' must be an int when provided")
            if raw_size < 0:
                raise ValueError("alert data 'size' must be a non-negative integer")

        with self._state_lock:
            self.alert_count += 1
            alert_id = self.alert_count

        if raw_size is not None:
            dest = data.get("destination") or data.get("source") or source
            self.traffic_analyzer.record_packet(time.time(), raw_size, str(dest))

        alert_data = {
            "alert_id": alert_id,
            "severity": severity,
            "source": source,
            "timestamp": datetime.now(UTC).isoformat(),
            "data": dict(data),
        }

        self.bridge_interface.emit_event("alert", alert_data)

        if severity.lower() == "critical":
            self.key_manager.rotate_key()

        return alert_data

    def seal_message(
        self,
        payload: bytes | str,
        *,
        aad: bytes = b"",
        key_id: str | None = None,
    ) -> dict[str, Any]:
        """Seal ``payload`` through ``tauhaulity.circuit`` HKDF-SHA-512 + XChaCha20-Poly1305."""
        enforce_self_integrity(lightweight=True)
        if isinstance(payload, str):
            raw_payload = payload.encode("utf-8")
        elif isinstance(payload, bytes):
            raw_payload = payload
        else:
            raise TypeError("payload must be bytes or str")
        if not isinstance(aad, bytes):
            raise TypeError("aad must be bytes")

        target_key_id = key_id
        if target_key_id is None:
            current = self.key_manager.get_current_key()
            target_key_id = str(current["key_id"])
        base_secret = self.key_manager.get_hmac_key(target_key_id)
        if base_secret is None:
            generated = self.key_manager.generate_key("hybrid")
            target_key_id = str(generated["key_id"])
            base_secret = self.key_manager.get_hmac_key(target_key_id)
        if base_secret is None:
            raise RuntimeError("unable to obtain active symmetric key material")

        nonce = secrets.token_bytes(XNONCE_SIZE)
        prk = hkdf_sha512_extract(nonce, base_secret)
        aead_key = hkdf_sha512_expand(
            prk,
            b"tauhaulity-br-aead-v1:" + target_key_id.encode("utf-8"),
            32,
        )
        sealed = xchacha20_poly1305_seal(aead_key, nonce, raw_payload, aad=aad)
        return {
            "algorithm": "XChaCha20-Poly1305",
            "kdf": "HKDF-SHA-512",
            "key_id": target_key_id,
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": sealed.hex(),
        }

    def open_message(
        self,
        ciphertext_hex: str,
        nonce_hex: str,
        key_id: str,
        *,
        aad: bytes = b"",
    ) -> bytes:
        """Authenticate and decrypt a message sealed by ``seal_message``."""
        enforce_self_integrity(lightweight=True)
        if (
            not isinstance(ciphertext_hex, str)
            or not isinstance(nonce_hex, str)
            or not isinstance(key_id, str)
        ):
            raise TypeError("ciphertext_hex, nonce_hex, and key_id must be strings")
        if not isinstance(aad, bytes):
            raise TypeError("aad must be bytes")

        base_secret = self.key_manager.get_hmac_key(key_id)
        if base_secret is None:
            raise AeadAuthenticationError(f"unknown or non-symmetric key_id: {key_id!r}")
        try:
            raw_ct = bytes.fromhex(ciphertext_hex)
            raw_nonce = bytes.fromhex(nonce_hex)
        except ValueError as exc:
            raise AeadAuthenticationError("invalid hexadecimal encoding") from exc
        if len(raw_nonce) != XNONCE_SIZE:
            raise AeadAuthenticationError(f"nonce must be {XNONCE_SIZE} bytes")

        prk = hkdf_sha512_extract(raw_nonce, base_secret)
        aead_key = hkdf_sha512_expand(
            prk,
            b"tauhaulity-br-aead-v1:" + key_id.encode("utf-8"),
            32,
        )
        return xchacha20_poly1305_open(aead_key, raw_nonce, raw_ct, aad=aad)

    def authenticate_message(
        self,
        payload: bytes | str,
        *,
        aad: bytes = b"",
        it_key: OneTimeKeyMaterial | None = None,
    ) -> dict[str, Any]:
        """Authenticate ``payload`` with Wegman-Carter IT-MAC and LIB Circuit XChaCha20-Poly1305."""
        enforce_self_integrity(lightweight=True)
        if isinstance(payload, str):
            raw_payload = payload.encode("utf-8")
        elif isinstance(payload, bytes):
            raw_payload = payload
        else:
            raise TypeError("payload must be bytes or str")
        if not isinstance(aad, bytes):
            raise TypeError("aad must be bytes")

        key_material = it_key if it_key is not None else self.key_manager.issue_one_time_key()
        tag = self.crypto_utils.authenticate_payload(
            key_material,
            raw_payload,
            aad=aad,
            ledger=self.key_manager.it_ledger,
        )
        bound = WegmanCarterMac.forgery_probability_bound(len(aad), len(raw_payload))

        circuit_nonce = secrets.token_bytes(XNONCE_SIZE)
        prk = hkdf_sha512_extract(circuit_nonce, key_material.h_key + key_material.pad)
        circuit_key = hkdf_sha512_expand(
            prk,
            b"tauhaulity-br-auth-v1:" + key_material.key_id.encode("utf-8"),
            32,
        )
        circuit_seal = xchacha20_poly1305_seal(
            circuit_key,
            circuit_nonce,
            raw_payload,
            aad=aad + tag,
        )

        with self._state_lock:
            if len(self._issued_it_keys) >= self._max_issued_it_keys:
                oldest_kid = next(iter(self._issued_it_keys))
                del self._issued_it_keys[oldest_kid]
                self._issued_circuit_seals.pop(oldest_kid, None)
            self._issued_it_keys[key_material.key_id] = key_material
            self._issued_circuit_seals[key_material.key_id] = (
                circuit_nonce,
                circuit_seal,
                tag,
            )

        return {
            "algorithm": "Wegman-Carter-GF128",
            "circuit_algorithm": "XChaCha20-Poly1305",
            "circuit_kdf": "HKDF-SHA-512",
            "key_id": key_material.key_id,
            "tag_hex": tag.hex(),
            "circuit_nonce_hex": circuit_nonce.hex(),
            "circuit_seal_hex": circuit_seal.hex(),
            "forgery_bound": (int(bound.numerator), int(bound.denominator)),
        }

    def verify_message(
        self,
        payload: bytes | str,
        tag_hex: str,
        key_id: str,
        *,
        aad: bytes = b"",
        circuit_seal_hex: str | None = None,
        circuit_nonce_hex: str | None = None,
    ) -> bool:
        """Verify Wegman-Carter IT-MAC and LIB Circuit XChaCha20-Poly1305 authentication."""
        enforce_self_integrity(lightweight=True)
        if isinstance(payload, str):
            raw_payload = payload.encode("utf-8")
        elif isinstance(payload, bytes):
            raw_payload = payload
        else:
            raise TypeError("payload must be bytes or str")
        if not isinstance(tag_hex, str) or not isinstance(key_id, str) or not isinstance(aad, bytes):
            return False

        with self._state_lock:
            key_material = self._issued_it_keys.get(key_id)
            stored_circuit = self._issued_circuit_seals.get(key_id)
        if key_material is None:
            return False

        try:
            raw_tag = bytes.fromhex(tag_hex)
        except ValueError:
            return False

        if not self.crypto_utils.verify_payload(key_material, raw_payload, raw_tag, aad=aad):
            return False

        if circuit_seal_hex is not None or circuit_nonce_hex is not None:
            if not isinstance(circuit_seal_hex, str) or not isinstance(circuit_nonce_hex, str):
                return False
            try:
                nonce_bytes = bytes.fromhex(circuit_nonce_hex)
                seal_bytes = bytes.fromhex(circuit_seal_hex)
            except ValueError:
                return False
        elif stored_circuit is not None:
            nonce_bytes, seal_bytes, _stored_tag = stored_circuit
        else:
            return False

        if len(nonce_bytes) != XNONCE_SIZE:
            return False
        prk = hkdf_sha512_extract(nonce_bytes, key_material.h_key + key_material.pad)
        circuit_key = hkdf_sha512_expand(
            prk,
            b"tauhaulity-br-auth-v1:" + key_material.key_id.encode("utf-8"),
            32,
        )
        try:
            opened = xchacha20_poly1305_open(
                circuit_key,
                nonce_bytes,
                seal_bytes,
                aad=aad + raw_tag,
            )
        except (AeadAuthenticationError, ValueError, TypeError):
            return False
        return hmac.compare_digest(opened, raw_payload)

    def get_recommendations(self) -> list[dict[str, Any]]:
        """Generate deterministic security recommendations from live bridge state."""
        enforce_self_integrity(lightweight=True)
        recommendations: list[dict[str, Any]] = []

        current_key = self.key_manager.get_current_key()
        expires = current_key.get("expires")
        if (
            isinstance(expires, (int, float))
            and not isinstance(expires, bool)
            and math.isfinite(float(expires))
            and time.time() > float(expires) - (7.0 * 86_400.0)
        ):
            recommendations.append(
                {
                    "priority": "high",
                    "category": "key_management",
                    "message": (
                        "Current key expires soon ("
                        f"{datetime.fromtimestamp(float(expires), tz=UTC).isoformat()})"
                    ),
                    "action": "rotate_key",
                }
            )

        for problem, hardness in sorted(self.uncertainty_monitor.get_all_hardness().items()):
            if hardness < ALERT_THRESHOLD:
                recommendations.append(
                    {
                        "priority": "critical",
                        "category": "problem_hardness",
                        "message": f"Problem {problem} hardness below threshold ({hardness:.2f})",
                        "action": "upgrade_to_post_bqp_or_it_mac",
                    }
                )

        traffic = self.traffic_analyzer.get_statistics()
        if traffic.get("is_anomalous"):
            recommendations.append(
                {
                    "priority": "high",
                    "category": "traffic_anomaly",
                    "message": f"Detected {traffic['anomaly_count']} anomalous packet sizes",
                    "action": "inspect_flows",
                }
            )

        with self.bridge_interface._lock:
            err_count = len(self.bridge_interface.callback_errors)
        if err_count > 0:
            recommendations.append(
                {
                    "priority": "medium",
                    "category": "bridge_callbacks",
                    "message": f"Recorded {err_count} external callback failures",
                    "action": "inspect_callback_errors",
                }
            )

        return recommendations


# ==============================================================================
# CONVENIENCE FUNCTIONS
# ==============================================================================


def create_bridge() -> CyberDefenseBridge:
    """Create and configure a new ``CyberDefenseBridge`` instance."""
    enforce_self_integrity(lightweight=True)
    bridge = CyberDefenseBridge()
    bridge.key_manager.generate_key("hybrid")
    bridge.uncertainty_monitor.measure_hardness("factoring")
    bridge.uncertainty_monitor.measure_hardness("discrete_log")
    return bridge
