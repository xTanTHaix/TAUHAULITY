"""Fail-closed 64 KiB chunked CIRC envelope framing and hybrid PQC seal/open."""

from __future__ import annotations

import os
import struct
from collections.abc import Callable
from typing import BinaryIO, Final

from tauhaulity.circuit._native_abi import (
    MLKEM1024_DK_SIZE,
    MLKEM1024_EK_SIZE,
    X25519_KEY_SIZE,
    mlkem1024_decaps,
    mlkem1024_encaps,
    x25519_public_key,
    x25519_shared_secret,
)
from tauhaulity.circuit.aead import (
    AES256_GCM_NONCE_SIZE,
    TAG_SIZE,
    XNONCE_SIZE,
    aes256_gcm_open,
    aes256_gcm_seal,
    xchacha20_poly1305_open,
    xchacha20_poly1305_seal,
)
from tauhaulity.circuit.combiner import (
    DerivedCircuitKeys,
    combine_hybrid_secrets,
    derive_chunk_nonce,
)
from tauhaulity.circuit.envelope import (
    CURRENT_VERSION,
    HEADER_SIZE,
    MAGIC,
    CircuitHeader,
    parse_circuit_header,
    serialize_circuit_header,
)
from tauhaulity.circuit.memory_hygiene import SecureBuffer, wipe_bytes_buffer
from tauhaulity.circuit.policy import CircuitFlag, CircuitPolicy, CircuitSuiteId
from tauhaulity.circuit.sig_gate import (
    ALG_SLH_DSA_SHA2_128S,
    HybridSignature,
    HybridSignatureError,
    enforce_hybrid_signature_and,
    sign_hybrid_transcript,
)

#: Maximum plaintext bytes sealed per chunk frame (64 KiB).
CHUNK_PLAINTEXT_SIZE: Final[int] = 65536
#: Big-endian per-chunk frame header: uint32(ct_with_tag_len) || uint8(is_final).
CHUNK_HEADER_STRUCT: Final[struct.Struct] = struct.Struct(">IB")
#: Byte length of the per-chunk frame header (5 bytes).
CHUNK_HEADER_SIZE: Final[int] = CHUNK_HEADER_STRUCT.size
#: Big-endian per-chunk AAD trailer: uint64(chunk_index) || uint8(is_final).
_CHUNK_AAD_TRAILER: Final[struct.Struct] = struct.Struct(">QB")
#: Big-endian 4-byte trailing signature byte-length suffix when DUAL_SIGNATURE is set.
_SIG_TRAILER_LEN_STRUCT: Final[struct.Struct] = struct.Struct(">I")
_SIG_TRAILER_LEN_SIZE: Final[int] = _SIG_TRAILER_LEN_STRUCT.size
#: Hard ceiling on chunk frames per envelope to prevent unbounded counter wraparound.
MAX_CHUNKS: Final[int] = 1 << 32
#: Cipher suites supported by LIB Circuit chunk framing.
_SUPPORTED_FRAMING_SUITES: Final[frozenset[int]] = frozenset(
    {
        int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
        int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM),
    }
)

_SealFn = Callable[[bytes, bytes, bytes, bytes], bytes]
_OpenFn = Callable[[bytes, bytes, bytes, bytes], bytes]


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


def _resolve_suite_aead(header: CircuitHeader) -> tuple[int, _SealFn, _OpenFn]:
    """Resolve ``(nonce_len, seal_fn, open_fn)`` for an approved framing suite fail-closed."""

    suite = int(header.suite_id)
    if suite == int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20):
        return XNONCE_SIZE, xchacha20_poly1305_seal, xchacha20_poly1305_open
    if suite == int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM):
        return AES256_GCM_NONCE_SIZE, aes256_gcm_seal, aes256_gcm_open
    raise CircuitFramingError(
        f"Unsupported framing cipher suite 0x{header.suite_id:04x}: "
        f"expected one of {sorted(hex(s) for s in _SUPPORTED_FRAMING_SUITES)}"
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

    Supports both ``HYBRID_X25519_MLKEM1024_XCHACHA20`` (0x0001, 24-byte nonce)
    and ``HYBRID_X25519_MLKEM1024_AES256GCM`` (0x0002, 12-byte nonce).

    Args:
        header: Validated ``CircuitHeader`` for the envelope.
        keys: ``DerivedCircuitKeys`` produced by ``combine_hybrid_secrets``.
        plaintext: Arbitrary plaintext bytes (empty produces one final chunk).
        policy: Optional ``CircuitPolicy`` override.
        chunk_size: Plaintext chunk size in ``[1, 65536]`` (default 65,536).

    Returns:
        Complete serialized CIRC envelope bytes.
    """

    _enforce_self_guard()
    checked_keys = _validate_keys(keys)
    checked_chunk_size = _validate_chunk_size(chunk_size)
    if not isinstance(plaintext, bytes):
        raise TypeError(f"plaintext must be bytes, got {type(plaintext).__name__}")

    header_bytes = serialize_circuit_header(header, policy=policy)
    nonce_len, seal_fn, _open_fn = _resolve_suite_aead(header)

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
            nonce_len=nonce_len,
        )
        aad = _chunk_aad(header_bytes, chunk_idx, is_final)
        ct_and_tag = seal_fn(checked_keys.fek, nonce, chunk_pt, aad)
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
    """

    _enforce_self_guard()
    checked_keys = _validate_keys(keys)
    plaintext_acc = bytearray()
    header, payload_view = parse_circuit_header(raw, policy=policy)

    try:
        nonce_len, _seal_fn, open_fn = _resolve_suite_aead(header)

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
                nonce_len=nonce_len,
            )
            aad = _chunk_aad(header_bytes, chunk_index, is_final)
            chunk_pt = open_fn(checked_keys.fek, nonce, ct_and_tag, aad)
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
    """Stream-encrypt ``reader`` into ``writer`` using 64 KiB CIRC framing in O(chunk_size) RAM."""

    _enforce_self_guard()
    checked_keys = _validate_keys(keys)
    checked_chunk_size = _validate_chunk_size(chunk_size)

    header_bytes = serialize_circuit_header(header, policy=policy)
    nonce_len, seal_fn, _open_fn = _resolve_suite_aead(header)

    writer.write(header_bytes)
    total_written = HEADER_SIZE

    with SecureBuffer(checked_chunk_size) as staging:
        current = _read_exact(reader, checked_chunk_size)
        if not current:
            nonce = derive_chunk_nonce(
                checked_keys.base_nonce,
                0,
                True,
                nonce_len=nonce_len,
            )
            aad = _chunk_aad(header_bytes, 0, True)
            ct_and_tag = seal_fn(checked_keys.fek, nonce, b"", aad)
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
                nonce_len=nonce_len,
            )
            aad = _chunk_aad(header_bytes, chunk_index, is_final)
            ct_and_tag = seal_fn(checked_keys.fek, nonce, chunk_pt, aad)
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

    Each chunk is authenticated BEFORE any plaintext byte for that chunk is
    written to ``writer``. Trailing bytes after the final chunk are checked
    BEFORE writing the final chunk.
    """

    _enforce_self_guard()
    checked_keys = _validate_keys(keys)

    raw_header = _read_exact(reader, HEADER_SIZE)
    header, remainder = parse_circuit_header(raw_header, policy=policy)
    remainder.release()
    nonce_len, _seal_fn, open_fn = _resolve_suite_aead(header)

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
                nonce_len=nonce_len,
            )
            aad = _chunk_aad(header_bytes, chunk_index, is_final)
            chunk_pt = open_fn(checked_keys.fek, nonce, ct_and_tag, aad)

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


def seal_hybrid_envelope(
    plaintext: bytes,
    *,
    recipient_x25519_pk: bytes,
    recipient_mlkem1024_pk: bytes,
    suite_id: int = int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
    signing_ed25519_seed: bytes | None = None,
    signing_pqc_sk: bytes | None = None,
    pqc_alg: str = ALG_SLH_DSA_SHA2_128S,
    policy: CircuitPolicy | None = None,
    chunk_size: int = CHUNK_PLAINTEXT_SIZE,
) -> bytes:
    """Seal ``plaintext`` end-to-end using X25519 + ML-KEM-1024 + CIRC AEAD + optional dual sig.

    Pipeline:
        1. Enforce runtime self-integrity fail-closed.
        2. Generate ephemeral X25519 keypair + ML-KEM-1024 encapsulation inside ``SecureBuffer``.
        3. Combine shared secrets and ciphertexts via Dual-PRF HKDF-SHA-512.
        4. Seal 64 KiB CIRC chunks under the approved suite (XChaCha20-Poly1305 or AES-256-GCM).
        5. When signing keys are provided, set ``CircuitFlag.DUAL_SIGNATURE`` and append
           the Ed25519 + PQC (``SLH-DSA-SHA2-128s`` or ``ML-DSA-87``) signature trailer.
    """

    _enforce_self_guard()
    if not isinstance(plaintext, bytes):
        raise TypeError(f"plaintext must be bytes, got {type(plaintext).__name__}")
    if not isinstance(recipient_x25519_pk, bytes) or len(recipient_x25519_pk) != X25519_KEY_SIZE:
        raise ValueError(f"recipient_x25519_pk must be {X25519_KEY_SIZE} bytes")
    if not isinstance(recipient_mlkem1024_pk, bytes) or len(recipient_mlkem1024_pk) != MLKEM1024_EK_SIZE:
        raise ValueError(f"recipient_mlkem1024_pk must be {MLKEM1024_EK_SIZE} bytes")

    has_ed = signing_ed25519_seed is not None
    has_pqc = signing_pqc_sk is not None
    if has_ed != has_pqc:
        raise ValueError("Both signing_ed25519_seed and signing_pqc_sk must be provided together")

    flags = int(CircuitFlag.CHUNKED)
    if has_ed and has_pqc:
        flags |= int(CircuitFlag.DUAL_SIGNATURE)

    salt = os.urandom(32)
    with SecureBuffer(128) as secret_arena:
        # Layout in SecureBuffer: [0:32] eph_sk | [32:64] kem_m | [64:96] ss_cl | [96:128] ss_pqc
        secret_arena.write(os.urandom(32), 0)
        secret_arena.write(os.urandom(32), 32)
        eph_sk = secret_arena.to_bytes()[0:32]
        kem_m = secret_arena.to_bytes()[32:64]

        ct_cl = x25519_public_key(eph_sk)
        ss_cl = x25519_shared_secret(eph_sk, recipient_x25519_pk)
        ct_pqc, ss_pqc = mlkem1024_encaps(recipient_mlkem1024_pk, kem_m)
        secret_arena.write(ss_cl, 64)
        secret_arena.write(ss_pqc, 96)

        header = CircuitHeader(
            magic=MAGIC,
            version=CURRENT_VERSION,
            suite_id=int(suite_id),
            flags=flags,
            salt=salt,
            classical_ct=ct_cl,
            pqc_ct=ct_pqc,
        )
        keys = combine_hybrid_secrets(
            salt,
            secret_arena.to_bytes()[64:96],
            secret_arena.to_bytes()[96:128],
            ct_cl,
            ct_pqc,
            int(suite_id),
        )
        body = seal_envelope(header, keys, plaintext, policy=policy, chunk_size=chunk_size)

    if signing_ed25519_seed is not None and signing_pqc_sk is not None:
        hybrid_sig = sign_hybrid_transcript(
            body,
            ed25519_seed=signing_ed25519_seed,
            pqc_sk=signing_pqc_sk,
            pqc_alg=pqc_alg,
        )
        sig_bytes = hybrid_sig.to_bytes()
        return body + sig_bytes + _SIG_TRAILER_LEN_STRUCT.pack(len(sig_bytes))
    return body


def open_hybrid_envelope(
    raw: bytes | bytearray | memoryview,
    *,
    recipient_x25519_sk: bytes,
    recipient_mlkem1024_dk: bytes,
    verify_ed25519_pk: bytes | None = None,
    verify_pqc_pk: bytes | None = None,
    policy: CircuitPolicy | None = None,
) -> tuple[CircuitHeader, bytes]:
    """Authenticate, verify hybrid signatures (if flagged), decapsulate, and decrypt a CIRC envelope.

    Policy validation and strict constant-time AND hybrid signature verification
    execute BEFORE decapsulation and BEFORE releasing any plaintext byte.
    """

    _enforce_self_guard()
    if not isinstance(recipient_x25519_sk, bytes) or len(recipient_x25519_sk) != X25519_KEY_SIZE:
        raise ValueError(f"recipient_x25519_sk must be {X25519_KEY_SIZE} bytes")
    if not isinstance(recipient_mlkem1024_dk, bytes) or len(recipient_mlkem1024_dk) != MLKEM1024_DK_SIZE:
        raise ValueError(f"recipient_mlkem1024_dk must be {MLKEM1024_DK_SIZE} bytes")

    header, payload_view = parse_circuit_header(raw, policy=policy)
    payload_view.release()
    raw_bytes = bytes(raw)

    is_signed = bool(header.flags & int(CircuitFlag.DUAL_SIGNATURE))
    if is_signed:
        if verify_ed25519_pk is None or verify_pqc_pk is None:
            raise HybridSignatureError(
                "DUAL_SIGNATURE envelope requires both verify_ed25519_pk and verify_pqc_pk"
            )
        if len(raw_bytes) < HEADER_SIZE + CHUNK_HEADER_SIZE + TAG_SIZE + _SIG_TRAILER_LEN_SIZE:
            raise HybridSignatureError("Truncated DUAL_SIGNATURE envelope trailer")
        (sig_len,) = _SIG_TRAILER_LEN_STRUCT.unpack_from(
            raw_bytes, len(raw_bytes) - _SIG_TRAILER_LEN_SIZE
        )
        body_end = len(raw_bytes) - _SIG_TRAILER_LEN_SIZE - sig_len
        if sig_len == 0 or body_end <= HEADER_SIZE:
            raise HybridSignatureError(
                f"Invalid DUAL_SIGNATURE trailer length {sig_len} for {len(raw_bytes)}-byte envelope"
            )
        body = raw_bytes[:body_end]
        sig_raw = raw_bytes[body_end : len(raw_bytes) - _SIG_TRAILER_LEN_SIZE]
        signature = HybridSignature.from_bytes(sig_raw)
        enforce_hybrid_signature_and(
            body,
            signature,
            ed25519_pk=verify_ed25519_pk,
            pqc_pk=verify_pqc_pk,
        )
    else:
        if verify_ed25519_pk is not None or verify_pqc_pk is not None:
            raise HybridSignatureError(
                "Envelope does not carry DUAL_SIGNATURE flag (0x02), but verification keys were provided"
            )
        body = raw_bytes

    with SecureBuffer(64) as ss_arena:
        ss_cl = x25519_shared_secret(recipient_x25519_sk, header.classical_ct)
        ss_pqc = mlkem1024_decaps(recipient_mlkem1024_dk, header.pqc_ct)
        ss_arena.write(ss_cl, 0)
        ss_arena.write(ss_pqc, 32)
        keys = combine_hybrid_secrets(
            header.salt,
            ss_arena.to_bytes()[0:32],
            ss_arena.to_bytes()[32:64],
            header.classical_ct,
            header.pqc_ct,
            header.suite_id,
        )
        return open_envelope(body, keys, policy=policy)
