"""Fail-closed cipher suite policy and downgrade protection for LIB Circuit."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, IntFlag


class CircuitSuiteId(IntEnum):
    """Approved hybrid post-quantum cipher suites for LIB Circuit envelopes."""

    HYBRID_X25519_MLKEM1024_XCHACHA20 = 0x0001
    HYBRID_X25519_MLKEM1024_AES256GCM = 0x0002


class CircuitFlag(IntFlag):
    """Bitmask flags encoded in the LIB Circuit envelope header."""

    CHUNKED = 0x01
    DUAL_SIGNATURE = 0x02


CURRENT_VERSION: int = 0x0001
_KNOWN_FLAG_MASK: int = int(CircuitFlag.CHUNKED | CircuitFlag.DUAL_SIGNATURE)
_KNOWN_SUITE_IDS: frozenset[int] = frozenset(int(item) for item in CircuitSuiteId)
_DEFAULT_ALLOWED_SUITES: frozenset[int] = frozenset(
    {
        int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
        int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM),
    }
)


class CircuitPolicyError(ValueError):
    """Raised when an envelope header violates structural or policy constraints."""


class DowngradeError(CircuitPolicyError):
    """Raised when a header attempts a version, suite, or signature downgrade."""


def _is_strict_int(value: object) -> bool:
    """Return True when value is an int instance and not a bool."""

    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True, slots=True)
class CircuitPolicy:
    """Immutable validation policy enforced before payload decryption or emission.

    Attributes:
        min_version: Minimum accepted uint16 envelope format version.
        allowed_suites: Frozenset of approved uint16 cipher suite identifiers.
        require_dual_signature: When True, require CircuitFlag.DUAL_SIGNATURE.
        max_version: Maximum accepted uint16 envelope format version.
    """

    min_version: int = CURRENT_VERSION
    allowed_suites: frozenset[int] = _DEFAULT_ALLOWED_SUITES
    require_dual_signature: bool = False
    max_version: int = CURRENT_VERSION

    def __post_init__(self) -> None:
        if not _is_strict_int(self.min_version) or not (1 <= self.min_version <= 0xFFFF):
            raise CircuitPolicyError(
                f"min_version must be an integer in [1, 65535], got {self.min_version!r}"
            )
        if not _is_strict_int(self.max_version) or not (1 <= self.max_version <= 0xFFFF):
            raise CircuitPolicyError(
                f"max_version must be an integer in [1, 65535], got {self.max_version!r}"
            )
        if self.min_version > self.max_version:
            raise CircuitPolicyError(
                f"min_version (0x{self.min_version:04x}) must be <= "
                f"max_version (0x{self.max_version:04x})"
            )
        if not isinstance(self.allowed_suites, frozenset) or not self.allowed_suites:
            raise CircuitPolicyError("allowed_suites must be a non-empty frozenset[int]")
        for suite in self.allowed_suites:
            if not _is_strict_int(suite) or int(suite) not in _KNOWN_SUITE_IDS:
                raise CircuitPolicyError(f"Unsupported suite id in policy: {suite!r}")
        if not isinstance(self.require_dual_signature, bool):
            raise CircuitPolicyError("require_dual_signature must be a bool")

    def validate_header_policy(self, version: int, suite_id: int, flags: int) -> None:
        """Validate header metadata fail-closed against version, suite, and flag rules.

        Args:
            version: Envelope format version (uint16).
            suite_id: Cipher suite identifier (uint16).
            flags: Header flag bitmask (uint8).

        Raises:
            CircuitPolicyError: If field types, numeric ranges, or flag bits are invalid.
            DowngradeError: If version, suite_id, or signature policy is downgraded.
        """

        if not _is_strict_int(version) or not (0 <= version <= 0xFFFF):
            raise CircuitPolicyError(f"Invalid envelope version: {version!r}")
        if version < self.min_version:
            raise DowngradeError(
                f"Envelope version 0x{version:04x} is below policy minimum 0x{self.min_version:04x}"
            )
        if version > self.max_version:
            raise CircuitPolicyError(
                f"Envelope version 0x{version:04x} exceeds policy maximum 0x{self.max_version:04x}"
            )

        if not _is_strict_int(suite_id) or not (0 <= suite_id <= 0xFFFF):
            raise CircuitPolicyError(f"Invalid cipher suite id: {suite_id!r}")
        if int(suite_id) not in _KNOWN_SUITE_IDS or int(suite_id) not in self.allowed_suites:
            raise DowngradeError(f"Disallowed or unknown cipher suite id: 0x{suite_id:04x}")

        if not _is_strict_int(flags) or not (0 <= flags <= 0xFF):
            raise CircuitPolicyError(f"Invalid header flags byte: {flags!r}")
        if flags & ~_KNOWN_FLAG_MASK:
            raise CircuitPolicyError(f"Unknown header flag bits set: 0x{flags:02x}")
        if self.require_dual_signature and not (flags & int(CircuitFlag.DUAL_SIGNATURE)):
            raise DowngradeError("Policy requires DUAL_SIGNATURE flag (0x02)")
