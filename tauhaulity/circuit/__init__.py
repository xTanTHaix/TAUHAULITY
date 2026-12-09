"""Phase 1 LIB Circuit envelope, policy, and Dual-PRF HKDF-SHA-512 contracts."""

from __future__ import annotations

from tauhaulity.circuit.combiner import (
    DerivedCircuitKeys,
    combine_hybrid_secrets,
    derive_chunk_nonce,
    hkdf_sha512_expand,
    hkdf_sha512_extract,
)
from tauhaulity.circuit.envelope import (
    CURRENT_VERSION,
    HEADER_SIZE,
    MAGIC,
    CircuitHeader,
    header_aad_bytes,
    parse_circuit_header,
    serialize_circuit_header,
)
from tauhaulity.circuit.policy import (
    CircuitFlag,
    CircuitPolicy,
    CircuitPolicyError,
    CircuitSuiteId,
    DowngradeError,
)

__all__ = [
    "CURRENT_VERSION",
    "CircuitFlag",
    "CircuitHeader",
    "CircuitPolicy",
    "CircuitPolicyError",
    "CircuitSuiteId",
    "DerivedCircuitKeys",
    "DowngradeError",
    "HEADER_SIZE",
    "MAGIC",
    "combine_hybrid_secrets",
    "derive_chunk_nonce",
    "header_aad_bytes",
    "hkdf_sha512_expand",
    "hkdf_sha512_extract",
    "parse_circuit_header",
    "serialize_circuit_header",
]
