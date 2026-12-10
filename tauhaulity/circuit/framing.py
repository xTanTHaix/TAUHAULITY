"""Fail-closed 64 KiB chunked CIRC envelope framing and streaming over XChaCha20-Poly1305."""

from __future__ import annotations

import struct
from typing import BinaryIO, Final

from tauhaulity.circuit.aead import (
    TAG_SIZE,
    XNONCE_SIZE,
    xchacha20_poly1305_open,
    xchacha20_poly1305_seal,
)
from tauhaulity.circuit.combiner import DerivedCircuitKeys, derive_chunk_nonce
from tauhaulity.circuit.envelope import (
    HEADER_SIZE,
    CircuitHeader,
    parse_circuit_header,
    serialize_circuit_header,
)
from tauhaulity.circuit.memory_hygiene import SecureBuffer, wipe_bytes_buffer
from tauhaulity.circuit.policy import CircuitPolicy, CircuitSuiteId

#: Maximum plaintext bytes sealed per chunk frame (64 KiB).
CHUNK_PLAINTEXT_SIZE: Final[int] = 65536
#: Big-endian per-chunk frame header: uint32(ct_with_tag_len) || uint8(is_final).
CHUNK_HEADER_STRUCT: Final[struct.Struct] = struct.Struct(">IB")
#: Byte length of the per-chunk frame header (5 bytes).
CHUNK_HEADER_SIZE: Final[int] = CHUNK_HEADER_STRUCT.size
#: Big-endian per-chunk AAD trailer: uint64(chunk_index) || uint8(is_final).
_CHUNK_AAD_TRAILER: Final[struct.Struct] = struct.Struct(">QB")
#: Hard ceiling on chunk frames per envelope to prevent unbounded counter wraparound.
MAX_CHUNKS: Final[int] = 1 << 32
#: Cipher suite supported by Phase 2 XChaCha20-Poly1305 framing.
_SUPPORTED_FRAMING_SUITE: Final[int] = int(
    CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20
)


class CircuitFramingError(ValueError):
    """Raised when a CIRC envelope violates chunk framing, bounds, or suite invariants."""


def _enforce_self_guard() -> None:
    """Enforce TAUHAULITY self-integrity fail-closed before cryptographic framing."""

    from tauhaulity.self_guard import enforce_self_integrity

    enforce_self_integrity(lightweight=True)


def _validate_keys(keys: object) -> DerivedCircuitKeys:
    """Validate that ``keys`` is a DerivedCircuitKeys instance."""

    if not isinstance(keys, DerivedCircuitKeys):
        raise TypeError(f"keys must be DerivedCircuitKeys, got {type(keys).__name__}")
    return keys


def _validate_chunk_size(chunk_size: object) -> int:
    """Validate caller-supplied chunk_size lies strictly within [1, CHUNK_PLAINTEXT_SIZE]."""

    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool):
        raise TypeError(f"chunk_size must be int, got {type(chunk_size).__name__}")
    if chunk_size < 1 or chunk_size > CHUNK_PLAINTEXT_SIZE:
        raise ValueError(
            f"chunk_size must be in [1, {CHUNK_PLAINTEXT_SIZE}], got {chunk_size}"
        )
    return chunk_size


def _require_framing_suite(header: CircuitHeader) -> None:
    """Fail closed when header selects a suite not implemented by Phase 2 XChaCha20 framing."""

    if int(header.suite_id) != _SUPPORTED_FRAMING_SUITE:
        raise CircuitFramingError(
            f"Unsupported framing cipher suite 0x{header.suite_id:04x}: "
            f"Phase 2 framing requires XChaCha20-Poly1305 (0x{_SUPPORTED_FRAMING_SUITE:04x})"
        )


def _chunk_aad(header_bytes: bytes, chunk_index: int, is_final: bool) -> bytes:
    """Construct the 1,650-byte per-chunk AAD binding header, index, and finality."""

    return header_bytes + _CHUNK_AAD_TRAILER.pack(chunk_index, 1 if is_final else 0)


def _read_exact(reader: BinaryIO, count: int) -> bytes:
    """Read up to ``count`` bytes from a binary stream, looping across short reads until EOF."""

    if count == 0:
        return b""
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        piece = reader.read(remaining)
        if not piece:
            break
        if not isinstance(piece, (bytes, bytearray, memoryview)):
            raise TypeError(f"reader.read() must return bytes-like, got {type(piece).__name__}")
        piece_bytes = bytes(piece)
        chunks.append(piece_bytes)
        remaining -= len(piece_bytes)
    if not chunks:
        return b""
    if len(chunks) == 1:
        return chunks[0]
    return b"".join(chunks)


def seal_envelope(
    header: CircuitHeader,
    keys: DerivedCircuitKeys,
    plaintext: bytes,
    *,
    policy: CircuitPolicy | None = None,
    chunk_size: int = CHUNK_PLAINTEXT_SIZE,
) -> bytes:
    """Seal an in-memory plaintext payload into a chunked CIRC binary envelope.

    Wire-compatible byte-for-byte with Rust ``circuit::framing::seal_envelope``.

    Args:
        header: Validated ``CircuitHeader`` for the envelope.
        keys: ``DerivedCircuitKeys`` produced by ``combine_hybrid_secrets``.
        plaintext: Arbitrary plaintext bytes (empty produces one final chunk).
        policy: Optional ``CircuitPolicy`` override.
        chunk_size: Plaintext chunk size in ``[1, 65536]`` (default 65,536).

    Returns:
        Complete serialized CIRC envelope bytes.

    Raises:
        SelfIntegrityError: If runtime self-integrity verification fails.
        CircuitPolicyError / DowngradeError: If header fails policy validation.
        CircuitFramingError: If suite_id is unsupported for Phase 2 framing.
        TypeError / ValueError: On invalid input types or chunk_size bounds.
    """

    _enforce_self_guard()
    checked_keys = _validate_keys(keys)
    checked_chunk_size = _validate_chunk_size(chunk_size)
    if not isinstance(plaintext, bytes):
        raise TypeError(f"plaintext must be bytes, got {type(plaintext).__name__}")

    header_bytes = serialize_circuit_header(header, policy=policy)
    _require_framing_suite(header)

    parts: list[bytes] = [header_bytes]
    total_len = len(plaintext)
    if total_len == 0:
        num_chunks = 1
    else:
        num_chunks = (total_len + checked_chunk_size - 1) // checked_chunk_size
    if num_chunks > MAX_CHUNKS:
        raise CircuitFramingError(f"Chunk count {num_chunks} exceeds MAX_CHUNKS ({MAX_CHUNKS})")

    for chunk_idx in range(num_chunks):
        start = chunk_idx * checked_chunk_size
        end = min(start + checked_chunk_size, total_len)
        chunk_pt = plaintext[start:end]
        is_final = chunk_idx + 1 == num_chunks

        nonce = derive_chunk_nonce(
            checked_keys.base_nonce,
            chunk_idx,
            is_final,
            nonce_len=XNONCE_SIZE,
        )
        aad = _chunk_aad(header_bytes, chunk_idx, is_final)
        ct_and_tag = xchacha20_poly1305_seal(checked_keys.fek, nonce, chunk_pt, aad)
        parts.append(CHUNK_HEADER_STRUCT.pack(len(ct_and_tag), 1 if is_final else 0))
        parts.append(ct_and_tag)

    return b"".join(parts)


def open_envelope(
    raw: bytes | bytearray | memoryview,
    keys: DerivedCircuitKeys,
    *,
    policy: CircuitPolicy | None = None,
) -> tuple[CircuitHeader, bytes]:
    """Parse, authenticate, and decrypt an in-memory CIRC binary envelope fail-closed.

    Any authentication failure, truncation, reordering, duplication, invalid
    flag byte, or trailing garbage causes immediate volatile scrubbing of all
    previously decrypted bytes before raising.

    Args:
        raw: Contiguous bytes-like CIRC envelope.
        keys: ``DerivedCircuitKeys`` derived from the hybrid KEM transcript.
        policy: Optional ``CircuitPolicy`` override.

    Returns:
        Tuple of ``(CircuitHeader, plaintext_bytes)``.

    Raises:
        SelfIntegrityError: If runtime self-integrity verification fails.
        CircuitPolicyError / DowngradeError: If header fails policy checks.
        CircuitFramingError: On malformed chunk headers, truncation, or trailing bytes.
        AeadAuthenticationError: On Poly1305 tag verification failure.
    """

    _enforce_self_guard()
    checked_keys = _validate_keys(keys)
    plaintext_acc = bytearray()
    header, payload_view = parse_circuit_header(raw, policy=policy)

    try:
        _require_framing_suite(header)

        header_bytes = serialize_circuit_header(header, policy=policy)
        payload_len = len(payload_view)
        offset = 0
        chunk_index = 0
        saw_final = False

        while offset < payload_len:
            if chunk_index >= MAX_CHUNKS:
                raise CircuitFramingError(f"Chunk index exceeded MAX_CHUNKS ({MAX_CHUNKS})")
            if payload_len - offset < CHUNK_HEADER_SIZE:
                raise CircuitFramingError(
                    f"Truncated chunk header at chunk {chunk_index}: "
                    f"need {CHUNK_HEADER_SIZE} bytes, got {payload_len - offset}"
                )
            ct_with_tag_len, is_final_byte = CHUNK_HEADER_STRUCT.unpack_from(payload_view, offset)
            offset += CHUNK_HEADER_SIZE

            if is_final_byte not in (0, 1):
                raise CircuitFramingError(
                    f"Invalid is_final flag 0x{is_final_byte:02x} at chunk {chunk_index}"
                )
            if ct_with_tag_len < TAG_SIZE:
                raise CircuitFramingError(
                    f"Chunk {chunk_index} length {ct_with_tag_len} is smaller than {TAG_SIZE}-byte tag"
                )
            if ct_with_tag_len > CHUNK_PLAINTEXT_SIZE + TAG_SIZE:
                raise CircuitFramingError(
                    f"Chunk {chunk_index} length {ct_with_tag_len} exceeds maximum "
                    f"{CHUNK_PLAINTEXT_SIZE + TAG_SIZE}"
                )
            if payload_len - offset < ct_with_tag_len:
                raise CircuitFramingError(
                    f"Truncated chunk {chunk_index} payload: expected {ct_with_tag_len} bytes, "
                    f"got {payload_len - offset}"
                )

            ct_and_tag = bytes(payload_view[offset : offset + ct_with_tag_len])
            offset += ct_with_tag_len
            is_final = is_final_byte == 1

            nonce = derive_chunk_nonce(
                checked_keys.base_nonce,
                chunk_index,
                is_final,
                nonce_len=XNONCE_SIZE,
            )
            aad = _chunk_aad(header_bytes, chunk_index, is_final)
            chunk_pt = xchacha20_poly1305_open(checked_keys.fek, nonce, ct_and_tag, aad)
            plaintext_acc.extend(chunk_pt)

            if is_final:
                saw_final = True
                if offset != payload_len:
                    raise CircuitFramingError(
                        f"Found {payload_len - offset} trailing byte(s) after final chunk {chunk_index}"
                    )
                break

            chunk_index += 1

        if not saw_final:
            raise CircuitFramingError("Envelope stream ended without a final (is_final=1) chunk")

        result = bytes(plaintext_acc)
        return header, result
    finally:
        # Always scrub the mutable accumulator so plaintext never lingers in bytearray memory.
        wipe_bytes_buffer(plaintext_acc)
        plaintext_acc.clear()
        payload_view.release()


def seal_stream(
    header: CircuitHeader,
    keys: DerivedCircuitKeys,
    reader: BinaryIO,
    writer: BinaryIO,
    *,
    policy: CircuitPolicy | None = None,
    chunk_size: int = CHUNK_PLAINTEXT_SIZE,
) -> int:
    """Stream-encrypt ``reader`` into ``writer`` using 64 KiB CIRC framing in O(chunk_size) RAM.

    Args:
        header: Validated ``CircuitHeader`` for the stream.
        keys: ``DerivedCircuitKeys`` derived from the hybrid KEM transcript.
        reader: Binary readable stream.
        writer: Binary writable stream.
        policy: Optional ``CircuitPolicy`` override.
        chunk_size: Plaintext chunk size in ``[1, 65536]`` (default 65,536).

    Returns:
        Total number of wire bytes written to ``writer``.
    """

    _enforce_self_guard()
    checked_keys = _validate_keys(keys)
    checked_chunk_size = _validate_chunk_size(chunk_size)

    header_bytes = serialize_circuit_header(header, policy=policy)
    _require_framing_suite(header)

    writer.write(header_bytes)
    total_written = HEADER_SIZE

    with SecureBuffer(checked_chunk_size) as staging:
        current = _read_exact(reader, checked_chunk_size)
        if not current:
            nonce = derive_chunk_nonce(
                checked_keys.base_nonce,
                0,
                True,
                nonce_len=XNONCE_SIZE,
            )
            aad = _chunk_aad(header_bytes, 0, True)
            ct_and_tag = xchacha20_poly1305_seal(checked_keys.fek, nonce, b"", aad)
            frame_hdr = CHUNK_HEADER_STRUCT.pack(len(ct_and_tag), 1)
            writer.write(frame_hdr)
            writer.write(ct_and_tag)
            return total_written + CHUNK_HEADER_SIZE + len(ct_and_tag)

        chunk_index = 0
        while True:
            if chunk_index >= MAX_CHUNKS:
                raise CircuitFramingError(f"Chunk index exceeded MAX_CHUNKS ({MAX_CHUNKS})")

            next_chunk = _read_exact(reader, checked_chunk_size)
            is_final = len(next_chunk) == 0

            staging.wipe()
            staging.write(current, 0)
            chunk_pt = staging.to_bytes()[: len(current)]

            nonce = derive_chunk_nonce(
                checked_keys.base_nonce,
                chunk_index,
                is_final,
                nonce_len=XNONCE_SIZE,
            )
            aad = _chunk_aad(header_bytes, chunk_index, is_final)
            ct_and_tag = xchacha20_poly1305_seal(checked_keys.fek, nonce, chunk_pt, aad)
            frame_hdr = CHUNK_HEADER_STRUCT.pack(len(ct_and_tag), 1 if is_final else 0)
            writer.write(frame_hdr)
            writer.write(ct_and_tag)
            total_written += CHUNK_HEADER_SIZE + len(ct_and_tag)

            if is_final:
                break
            current = next_chunk
            chunk_index += 1

    return total_written


def open_stream(
    reader: BinaryIO,
    writer: BinaryIO,
    keys: DerivedCircuitKeys,
    *,
    policy: CircuitPolicy | None = None,
) -> tuple[CircuitHeader, int]:
    """Stream-authenticate and decrypt a CIRC envelope from ``reader`` into ``writer``.

    Each chunk is authenticated with Poly1305 BEFORE any plaintext byte for that
    chunk is written to ``writer``. Trailing bytes after the final chunk are
    checked BEFORE writing the final chunk.

    Args:
        reader: Binary readable stream positioned at byte 0 of the CIRC header.
        writer: Binary writable stream receiving authenticated plaintext chunks.
        keys: ``DerivedCircuitKeys`` derived from the hybrid KEM transcript.
        policy: Optional ``CircuitPolicy`` override.

    Returns:
        Tuple of ``(CircuitHeader, total_plaintext_bytes_written)``.
    """

    _enforce_self_guard()
    checked_keys = _validate_keys(keys)

    raw_header = _read_exact(reader, HEADER_SIZE)
    header, remainder = parse_circuit_header(raw_header, policy=policy)
    remainder.release()
    _require_framing_suite(header)

    header_bytes = serialize_circuit_header(header, policy=policy)
    chunk_index = 0
    total_plaintext = 0
    saw_final = False

    with SecureBuffer(CHUNK_PLAINTEXT_SIZE) as staging:
        while True:
            if chunk_index >= MAX_CHUNKS:
                raise CircuitFramingError(f"Chunk index exceeded MAX_CHUNKS ({MAX_CHUNKS})")

            frame_hdr = _read_exact(reader, CHUNK_HEADER_SIZE)
            if not frame_hdr:
                break
            if len(frame_hdr) < CHUNK_HEADER_SIZE:
                raise CircuitFramingError(
                    f"Truncated chunk header at chunk {chunk_index}: "
                    f"expected {CHUNK_HEADER_SIZE} bytes, got {len(frame_hdr)}"
                )

            ct_with_tag_len, is_final_byte = CHUNK_HEADER_STRUCT.unpack(frame_hdr)
            if is_final_byte not in (0, 1):
                raise CircuitFramingError(
                    f"Invalid is_final flag 0x{is_final_byte:02x} at chunk {chunk_index}"
                )
            if ct_with_tag_len < TAG_SIZE:
                raise CircuitFramingError(
                    f"Chunk {chunk_index} length {ct_with_tag_len} is smaller than {TAG_SIZE}-byte tag"
                )
            if ct_with_tag_len > CHUNK_PLAINTEXT_SIZE + TAG_SIZE:
                raise CircuitFramingError(
                    f"Chunk {chunk_index} length {ct_with_tag_len} exceeds maximum "
                    f"{CHUNK_PLAINTEXT_SIZE + TAG_SIZE}"
                )

            ct_and_tag = _read_exact(reader, ct_with_tag_len)
            if len(ct_and_tag) < ct_with_tag_len:
                raise CircuitFramingError(
                    f"Truncated chunk {chunk_index} payload: expected {ct_with_tag_len} bytes, "
                    f"got {len(ct_and_tag)}"
                )

            is_final = is_final_byte == 1
            nonce = derive_chunk_nonce(
                checked_keys.base_nonce,
                chunk_index,
                is_final,
                nonce_len=XNONCE_SIZE,
            )
            aad = _chunk_aad(header_bytes, chunk_index, is_final)
            chunk_pt = xchacha20_poly1305_open(checked_keys.fek, nonce, ct_and_tag, aad)

            if is_final:
                trailing = reader.read(1)
                if trailing:
                    raise CircuitFramingError(
                        f"Trailing byte(s) detected after final chunk {chunk_index}"
                    )
                saw_final = True

            if chunk_pt:
                staging.wipe()
                staging.write(chunk_pt, 0)
                writer.write(staging.to_bytes()[: len(chunk_pt)])
                staging.wipe()
                total_plaintext += len(chunk_pt)

            if is_final:
                break

            chunk_index += 1

    if not saw_final:
        raise CircuitFramingError("Envelope stream ended without a final (is_final=1) chunk")

    return header, total_plaintext
