"""Fail-closed binary header serialization, parsing, and AAD binding for LIB Circuit."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from tauhaulity.circuit.combiner import CLASSICAL_CT_SIZE, PQC_CT_SIZE, SALT_SIZE
from tauhaulity.circuit.policy import CURRENT_VERSION, CircuitPolicy, CircuitPolicyError

__all__ = [
    "CURRENT_VERSION",
    "HEADER_SIZE",
    "HEADER_STRUCT",
    "MAGIC",
    "CircuitHeader",
    "header_aad_bytes",
    "parse_circuit_header",
    "serialize_circuit_header",
]

MAGIC: bytes = b"CIRC"
HEADER_STRUCT: struct.Struct = struct.Struct(">4sHHB32s32s1568s")
HEADER_SIZE: int = HEADER_STRUCT.size  # 1641 bytes


def _validate_bytes_field(name: str, value: object, expected_len: int) -> None:
    """Validate fixed-size bytes fields in CircuitHeader."""

    if not isinstance(value, bytes):
        raise CircuitPolicyError(f"{name} must be bytes, got {type(value).__name__}")
    if len(value) != expected_len:
        raise CircuitPolicyError(f"{name} must be {expected_len} bytes, got {len(value)}")


def _validate_uint_field(name: str, value: object, max_value: int) -> None:
    """Validate bounded integer header fields in CircuitHeader."""

    if not isinstance(value, int) or isinstance(value, bool):
        raise CircuitPolicyError(f"{name} must be int, got {type(value).__name__}")
    if value < 0 or value > max_value:
        raise CircuitPolicyError(f"{name} must be in [0, {max_value}], got {value}")


@dataclass(frozen=True, slots=True)
class CircuitHeader:
    """Immutable representation of fields 1..7 of the LIB Circuit envelope header.

    Attributes:
        magic: 4-byte file signature (b"CIRC").
        version: uint16 envelope version.
        suite_id: uint16 hybrid cipher suite identifier.
        flags: uint8 envelope mode bitmask.
        salt: 32-byte per-message OS CSPRNG salt.
        classical_ct: 32-byte X25519 ephemeral public key.
        pqc_ct: 1,568-byte ML-KEM-1024 ciphertext.
    """

    magic: bytes
    version: int
    suite_id: int
    flags: int
    salt: bytes
    classical_ct: bytes
    pqc_ct: bytes

    def __post_init__(self) -> None:
        _validate_bytes_field("magic", self.magic, 4)
        _validate_uint_field("version", self.version, 0xFFFF)
        _validate_uint_field("suite_id", self.suite_id, 0xFFFF)
        _validate_uint_field("flags", self.flags, 0xFF)
        _validate_bytes_field("salt", self.salt, SALT_SIZE)
        _validate_bytes_field("classical_ct", self.classical_ct, CLASSICAL_CT_SIZE)
        _validate_bytes_field("pqc_ct", self.pqc_ct, PQC_CT_SIZE)


def header_aad_bytes(header: CircuitHeader) -> bytes:
    """Return the exact 1,641-byte AAD wire image bound to fields 1..7.

    Args:
        header: Validated CircuitHeader instance.

    Returns:
        Deterministic 1,641-byte header image suitable for AEAD AAD binding.

    Raises:
        CircuitPolicyError: If header is not a CircuitHeader or magic != b"CIRC".
    """

    if not isinstance(header, CircuitHeader):
        raise CircuitPolicyError(f"Expected CircuitHeader, got {type(header).__name__}")
    if header.magic != MAGIC:
        raise CircuitPolicyError(f"Invalid circuit magic: {header.magic!r}")
    return HEADER_STRUCT.pack(
        header.magic,
        header.version,
        header.suite_id,
        header.flags,
        header.salt,
        header.classical_ct,
        header.pqc_ct,
    )


def serialize_circuit_header(
    header: CircuitHeader,
    policy: CircuitPolicy | None = None,
) -> bytes:
    """Validate header against policy and serialize it to 1,641 wire bytes.

    Args:
        header: Header instance to validate and encode.
        policy: Optional policy override; defaults to CircuitPolicy().

    Returns:
        1,641-byte big-endian serialized header.

    Raises:
        CircuitPolicyError: On invalid header type, magic, or flag bits.
        DowngradeError: On disallowed version, suite_id, or missing signature flag.
    """

    if not isinstance(header, CircuitHeader):
        raise CircuitPolicyError(f"Expected CircuitHeader, got {type(header).__name__}")
    if header.magic != MAGIC:
        raise CircuitPolicyError(f"Invalid circuit magic: {header.magic!r}")
    active_policy = policy if policy is not None else CircuitPolicy()
    active_policy.validate_header_policy(header.version, header.suite_id, header.flags)
    return header_aad_bytes(header)


def parse_circuit_header(
    raw: bytes | bytearray | memoryview,
    policy: CircuitPolicy | None = None,
) -> tuple[CircuitHeader, memoryview]:
    """Parse and fail-closed validate a LIB Circuit header before touching payload bytes.

    Args:
        raw: Contiguous byte-like buffer starting at offset 0 of the envelope.
        policy: Optional policy override; defaults to CircuitPolicy().

    Returns:
        Tuple of ``(CircuitHeader, payload_view)`` where ``payload_view`` is a
        zero-copy ``memoryview`` starting immediately after byte 1,641.

    Raises:
        CircuitPolicyError: If input is not byte-like, truncated, or fails magic/flags checks.
        DowngradeError: If version, suite_id, or signature policy fails.
    """

    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise CircuitPolicyError(f"Expected bytes-like buffer, got {type(raw).__name__}")
    view = memoryview(raw)
    if not view.c_contiguous:
        raise CircuitPolicyError("header buffer must be C-contiguous")
    if view.ndim != 1 or view.itemsize != 1:
        view = view.cast("B")
    if len(view) < HEADER_SIZE:
        raise CircuitPolicyError(
            f"Truncated circuit header: expected at least {HEADER_SIZE} bytes, got {len(view)}"
        )

    magic, version, suite_id, flags, salt, classical_ct, pqc_ct = HEADER_STRUCT.unpack(
        view[:HEADER_SIZE]
    )
    if magic != MAGIC:
        raise CircuitPolicyError(f"Invalid circuit magic: {magic!r}")

    active_policy = policy if policy is not None else CircuitPolicy()
    active_policy.validate_header_policy(version, suite_id, flags)

    header = CircuitHeader(
        magic=magic,
        version=version,
        suite_id=suite_id,
        flags=flags,
        salt=salt,
        classical_ct=classical_ct,
        pqc_ct=pqc_ct,
    )
    return header, view[HEADER_SIZE:]
