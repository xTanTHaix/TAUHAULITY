"""Phase 2 verification suite for LIB Circuit AEAD, 64 KiB framing, memory hygiene, and Rust FFI."""

from __future__ import annotations

import array
import hashlib
import io
import os
import struct
from pathlib import Path

import pytest

from tauhaulity.circuit import (
    CHUNK_HEADER_SIZE,
    CHUNK_PLAINTEXT_SIZE,
    CURRENT_VERSION,
    HEADER_SIZE,
    MAGIC,
    TAG_SIZE,
    AeadAuthenticationError,
    CircuitFlag,
    CircuitFramingError,
    CircuitHeader,
    CircuitPolicy,
    CircuitSuiteId,
    DerivedCircuitKeys,
    SecureBuffer,
    aead_backend_name,
    chacha20_block,
    chacha20_poly1305_open,
    chacha20_poly1305_seal,
    combine_hybrid_secrets,
    disable_core_dumps,
    hchacha20,
    hkdf_sha512_expand,
    hkdf_sha512_extract,
    open_envelope,
    open_stream,
    poly1305_mac,
    seal_envelope,
    seal_stream,
    wipe_bytes_buffer,
    xchacha20_poly1305_open,
    xchacha20_poly1305_open_python,
    xchacha20_poly1305_seal,
    xchacha20_poly1305_seal_python,
)
from tauhaulity.primitives.loader import (
    DISABLE_NATIVE_ENV,
    LIBRARY_ENV,
    _reset_engine,
    get_engine,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _find_release_cdylib() -> Path | None:
    """Locate the freshly built Rust release cdylib in rust_silicon_shield/target."""

    target_root = REPO_ROOT / "rust_silicon_shield" / "target"
    if os.name == "nt":
        names = ("tauhaulity_silicon_shield.dll",)
    else:
        names = ("libtauhaulity_silicon_shield.so", "libtauhaulity_silicon_shield.dylib")

    candidates: list[Path] = []
    for name in names:
        direct = target_root / "release" / name
        if direct.is_file():
            candidates.append(direct)
        if target_root.is_dir():
            for child in sorted(target_root.iterdir()):
                if child.is_dir() and child.name not in {"release", "debug"}:
                    nested = child / "release" / name
                    if nested.is_file():
                        candidates.append(nested)
    return candidates[0] if candidates else None


def _sample_header_and_keys(
    *,
    suite_id: int = int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
    flags: int = int(CircuitFlag.CHUNKED),
) -> tuple[CircuitHeader, DerivedCircuitKeys]:
    salt = bytes(range(32))
    ss_cl = bytes((idx + 0x10) & 0xFF for idx in range(32))
    ss_pqc = bytes((idx + 0x30) & 0xFF for idx in range(32))
    ct_cl = bytes((idx + 0x50) & 0xFF for idx in range(32))
    ct_pqc = bytes((idx * 7 + 3) & 0xFF for idx in range(1568))
    header = CircuitHeader(
        magic=MAGIC,
        version=CURRENT_VERSION,
        suite_id=suite_id,
        flags=flags,
        salt=salt,
        classical_ct=ct_cl,
        pqc_ct=ct_pqc,
    )
    keys = combine_hybrid_secrets(salt, ss_cl, ss_pqc, ct_cl, ct_pqc, suite_id)
    return header, keys


class _TrickleReader(io.RawIOBase):
    """Binary reader returning tiny slices per read() to stress _read_exact loops."""

    def __init__(self, payload: bytes, step: int = 137) -> None:
        self._payload = payload
        self._pos = 0
        self._step = step

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if self._pos >= len(self._payload):
            return b""
        if size is None or size < 0:
            take = self._step
        else:
            take = min(size, self._step)
        chunk = self._payload[self._pos : self._pos + take]
        self._pos += len(chunk)
        return chunk


@pytest.fixture
def backend_mode(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """Configure either pure-Python or freshly built Rust cdylib backend and reset cleanly."""

    mode: str = str(request.param)
    if mode == "python":
        monkeypatch.setenv(DISABLE_NATIVE_ENV, "1")
        monkeypatch.delenv(LIBRARY_ENV, raising=False)
    elif mode == "rust":
        lib_path = _find_release_cdylib()
        if lib_path is None:
            pytest.skip("tauhaulity_silicon_shield is not built for this platform")
        monkeypatch.delenv(DISABLE_NATIVE_ENV, raising=False)
        monkeypatch.setenv(LIBRARY_ENV, str(lib_path))
    else:
        raise ValueError(f"Unknown backend mode: {mode}")

    _reset_engine()
    engine = get_engine()
    if mode == "rust":
        assert engine.backend == "rust", f"Expected rust backend, got {engine.backend}: {engine.detail}"
        assert engine.has_native_circuit, f"Native circuit symbols missing: {engine.detail}"
        assert aead_backend_name() == "rust"
    else:
        assert engine.backend == "python"
        assert not engine.has_native_circuit
        assert aead_backend_name() == "python"

    try:
        yield mode
    finally:
        monkeypatch.undo()
        _reset_engine()


def test_rfc8439_and_hchacha20_primitive_vectors() -> None:
    # RFC 8439 Section 2.3.2 ChaCha20 block test vector
    key_232 = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    nonce_232 = bytes.fromhex("000000090000004a00000000")
    expected_232 = bytes.fromhex(
        "10f1e7e4d13b5915500fdd1fa32071c4"
        "c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2"
        "b5129cd1de164eb9cbd083e8a2503c4e"
    )
    assert chacha20_block(key_232, 1, nonce_232) == expected_232

    # RFC 8439 Section 2.5.2 Poly1305 MAC test vector
    otk_252 = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    msg_252 = b"Cryptographic Forum Research Group"
    assert poly1305_mac(otk_252, msg_252) == bytes.fromhex("a8061dc1305136c6c22b8baf0c0127a9")

    # RFC 8439 Section 2.8.2 ChaCha20-Poly1305 AEAD test vector
    key_282 = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce_282 = bytes.fromhex("070000004041424344454647")
    aad_282 = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt_282 = (
        b"Ladies and Gentlemen of the class of '99: "
        b"If I could offer you only one tip for the future, sunscreen would be it."
    )
    expected_ct_282 = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2"
        "a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b"
        "1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58"
        "fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b"
        "6116"
    )
    expected_tag_282 = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")
    sealed_282 = chacha20_poly1305_seal(key_282, nonce_282, pt_282, aad_282)
    assert sealed_282 == expected_ct_282 + expected_tag_282
    assert chacha20_poly1305_open(key_282, nonce_282, sealed_282, aad_282) == pt_282

    # draft-irtf-cfrg-xchacha Section 2.2.1 HChaCha20 test vector
    nonce_221 = bytes.fromhex("000000090000004a0000000031415927")
    expected_221 = bytes.fromhex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
    assert hchacha20(key_232, nonce_221) == expected_221


@pytest.mark.parametrize("backend_mode", ["python", "rust"], indirect=True)
def test_xchacha20_poly1305_rfc_vector_both_backends(backend_mode: str) -> None:
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("404142434445464748494a4b4c4d4e4f5051525354555657")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    plaintext = (
        b"Ladies and Gentlemen of the class of '99: "
        b"If I could offer you only one tip for the future, sunscreen would be it."
    )
    expected_ct = bytes.fromhex(
        "bd6d179d3e83d43b9576579493c0e939"
        "572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39"
        "ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e"
        "3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13"
        "b52e"
    )
    expected_tag = bytes.fromhex("c0875924c1c7987947deafd8780acf49")

    assert aead_backend_name() == backend_mode
    sealed = xchacha20_poly1305_seal(key, nonce, plaintext, aad)
    assert sealed == expected_ct + expected_tag
    assert xchacha20_poly1305_open(key, nonce, sealed, aad) == plaintext

    # Tampered tag raises AeadAuthenticationError and does not downgrade native engine.
    tampered = bytearray(sealed)
    tampered[-1] ^= 0x01
    with pytest.raises(AeadAuthenticationError):
        xchacha20_poly1305_open(key, nonce, bytes(tampered), aad)
    assert aead_backend_name() == backend_mode

    # Tampered AAD raises AeadAuthenticationError.
    with pytest.raises(AeadAuthenticationError):
        xchacha20_poly1305_open(key, nonce, sealed, aad + b"\x00")

    # Truncated ciphertext (< 16 bytes) raises AeadAuthenticationError.
    with pytest.raises(AeadAuthenticationError):
        xchacha20_poly1305_open(key, nonce, sealed[:15], aad)


def test_rust_and_python_byte_for_byte_interoperability(monkeypatch: pytest.MonkeyPatch) -> None:
    lib_path = _find_release_cdylib()
    if lib_path is None:
        pytest.skip("tauhaulity_silicon_shield is not built for this platform")

    try:
        # Step 1: Activate Rust native backend
        monkeypatch.delenv(DISABLE_NATIVE_ENV, raising=False)
        monkeypatch.setenv(LIBRARY_ENV, str(lib_path))
        _reset_engine()
        rust_engine = get_engine()
        assert rust_engine.has_native_circuit

        # SHA-512 parity across padding boundaries
        for payload in (b"", b"abc", b"A" * 111, b"B" * 112, bytes(range(256)) * 16):
            assert rust_engine.sha512(payload) == hashlib.sha512(payload).digest()

        # HKDF-SHA-512 parity across RFC 5869 TC1, TC2, TC3
        for salt, ikm, info, length in (
            (bytes(range(0x0D)), bytes.fromhex("0b" * 22), bytes(range(0xF0, 0xFA)), 42),
            (bytes(range(0x60, 0xB0)), bytes(range(0x50)), bytes(range(0xB0, 0x100)), 82),
            (b"", bytes.fromhex("0b" * 22), b"", 42),
        ):
            rust_okm = rust_engine.hkdf_sha512(salt, ikm, info, length)
            py_prk = hkdf_sha512_extract(salt, ikm)
            py_okm = hkdf_sha512_expand(py_prk, info, length)
            assert rust_okm == py_okm

        # XChaCha20-Poly1305 parity including embedded NUL bytes
        key_with_nuls = b"\x00\x01\x00\x02" * 8
        nonce_with_nuls = b"\x00\x00\xaa\x00" * 6
        for pt in (b"", b"\x00", b"\x00\x01\x02\x00" * 17, bytes((i * 13) & 0xFF for i in range(4096))):
            aad = b"\x00header\x00aad"
            rust_ct = rust_engine.xchacha20_poly1305_seal(key_with_nuls, nonce_with_nuls, pt, aad)
            py_ct = xchacha20_poly1305_seal_python(key_with_nuls, nonce_with_nuls, pt, aad)
            assert rust_ct == py_ct
            assert xchacha20_poly1305_open_python(key_with_nuls, nonce_with_nuls, rust_ct, aad) == pt
            assert rust_engine.xchacha20_poly1305_open(key_with_nuls, nonce_with_nuls, py_ct, aad) == pt

        # Multi-chunk 64 KiB CIRC envelope interop (Rust seal -> Python open & vice versa)
        header, keys = _sample_header_and_keys()
        large_payload = bytes((idx * 29 + 7) & 0xFF for idx in range(200_000))
        rust_envelope = seal_envelope(header, keys, large_payload)

        # Switch to pure-Python backend
        monkeypatch.setenv(DISABLE_NATIVE_ENV, "1")
        monkeypatch.delenv(LIBRARY_ENV, raising=False)
        _reset_engine()
        assert aead_backend_name() == "python"

        py_envelope = seal_envelope(header, keys, large_payload)
        assert py_envelope == rust_envelope

        parsed_header, opened_py = open_envelope(rust_envelope, keys)
        assert parsed_header == header
        assert opened_py == large_payload

        # Switch back to Rust backend and open Python-sealed envelope
        monkeypatch.delenv(DISABLE_NATIVE_ENV, raising=False)
        monkeypatch.setenv(LIBRARY_ENV, str(lib_path))
        _reset_engine()
        assert aead_backend_name() == "rust"

        parsed_header_rs, opened_rs = open_envelope(py_envelope, keys)
        assert parsed_header_rs == header
        assert opened_rs == large_payload
    finally:
        monkeypatch.undo()
        _reset_engine()


@pytest.mark.parametrize("backend_mode", ["python", "rust"], indirect=True)
@pytest.mark.parametrize("payload_len", [0, 1, 65_535, 65_536, 65_537, 200_000])
def test_framing_envelope_and_streaming_boundaries(backend_mode: str, payload_len: int) -> None:
    assert aead_backend_name() == backend_mode
    header, keys = _sample_header_and_keys()
    payload = bytes((idx * 37 + 11) & 0xFF for idx in range(payload_len))

    # In-memory envelope roundtrip
    sealed = seal_envelope(header, keys, payload)
    if payload_len == 0:
        assert len(sealed) == HEADER_SIZE + CHUNK_HEADER_SIZE + TAG_SIZE
        assert sealed[HEADER_SIZE + 4] == 1
    parsed_hdr, recovered = open_envelope(sealed, keys)
    assert parsed_hdr == header
    assert recovered == payload

    # Streaming seal/open with trickle short-reads must match in-memory bytes identically
    stream_out = io.BytesIO()
    written = seal_stream(header, keys, _TrickleReader(payload, step=1021), stream_out)
    assert written == len(sealed)
    assert stream_out.getvalue() == sealed

    decrypted_stream = io.BytesIO()
    stream_hdr, pt_count = open_stream(
        _TrickleReader(stream_out.getvalue(), step=733),
        decrypted_stream,
        keys,
    )
    assert stream_hdr == header
    assert pt_count == payload_len
    assert decrypted_stream.getvalue() == payload


@pytest.mark.parametrize("backend_mode", ["python", "rust"], indirect=True)
def test_adversarial_framing_attacks_fail_closed(backend_mode: str) -> None:
    assert aead_backend_name() == backend_mode
    header, keys = _sample_header_and_keys()
    payload = bytes((idx * 19 + 3) & 0xFF for idx in range(150_000))
    sealed = seal_envelope(header, keys, payload)

    chunk0_len = CHUNK_HEADER_SIZE + CHUNK_PLAINTEXT_SIZE + TAG_SIZE
    chunk1_len = CHUNK_HEADER_SIZE + CHUNK_PLAINTEXT_SIZE + TAG_SIZE

    # 1. Truncation: drop final chunk (header + chunk 0 + chunk 1 only)
    truncated = sealed[: HEADER_SIZE + chunk0_len + chunk1_len]
    with pytest.raises(CircuitFramingError, match="final"):
        open_envelope(truncated, keys)
    with pytest.raises(CircuitFramingError, match="final"):
        open_stream(io.BytesIO(truncated), io.BytesIO(), keys)

    # 2. Chunk reordering: swap chunk 0 and chunk 1
    swapped = (
        sealed[:HEADER_SIZE]
        + sealed[HEADER_SIZE + chunk0_len : HEADER_SIZE + chunk0_len + chunk1_len]
        + sealed[HEADER_SIZE : HEADER_SIZE + chunk0_len]
        + sealed[HEADER_SIZE + chunk0_len + chunk1_len :]
    )
    with pytest.raises(AeadAuthenticationError):
        open_envelope(swapped, keys)
    with pytest.raises(AeadAuthenticationError):
        open_stream(io.BytesIO(swapped), io.BytesIO(), keys)

    # 3. Chunk duplication: repeat chunk 0 before chunk 1
    duplicated = (
        sealed[: HEADER_SIZE + chunk0_len]
        + sealed[HEADER_SIZE : HEADER_SIZE + chunk0_len]
        + sealed[HEADER_SIZE + chunk0_len :]
    )
    with pytest.raises(AeadAuthenticationError):
        open_envelope(duplicated, keys)

    # 4. Flipped header byte (AAD mismatch in salt)
    bad_header = bytearray(sealed)
    bad_header[12] ^= 0x01
    with pytest.raises(AeadAuthenticationError):
        open_envelope(bytes(bad_header), keys)

    # 5. Flipped Poly1305 tag bit on terminal chunk
    bad_tag = bytearray(sealed)
    bad_tag[-1] ^= 0x80
    with pytest.raises(AeadAuthenticationError):
        open_envelope(bytes(bad_tag), keys)

    # 6. Trailing byte after final chunk
    trailing = sealed + b"\x00"
    with pytest.raises(CircuitFramingError, match="[Tt]railing"):
        open_envelope(trailing, keys)
    trailing_out = io.BytesIO()
    with pytest.raises(CircuitFramingError, match="[Tt]railing"):
        open_stream(io.BytesIO(trailing), trailing_out, keys)
    # Final chunk must not be written when trailing garbage is detected.
    assert len(trailing_out.getvalue()) < len(payload)

    # 7. Oversized chunk length (> 65536 + 16)
    oversized = bytearray(sealed)
    oversized[HEADER_SIZE : HEADER_SIZE + 4] = (CHUNK_PLAINTEXT_SIZE + TAG_SIZE + 1).to_bytes(4, "big")
    with pytest.raises(CircuitFramingError, match="exceeds maximum"):
        open_envelope(bytes(oversized), keys)

    # 8. Undersized chunk length (< 16)
    undersized = bytearray(sealed)
    undersized[HEADER_SIZE : HEADER_SIZE + 4] = (TAG_SIZE - 1).to_bytes(4, "big")
    with pytest.raises(CircuitFramingError, match="smaller than"):
        open_envelope(bytes(undersized), keys)

    # 9. Invalid is_final flag byte (2)
    bad_flag = bytearray(sealed)
    bad_flag[HEADER_SIZE + 4] = 2
    with pytest.raises(CircuitFramingError, match="is_final"):
        open_envelope(bytes(bad_flag), keys)

    # 10. Cross-suite header mutation (0x0001 -> 0x0002) fails AAD/tag check and releases payload_view
    aes_header, aes_keys = _sample_header_and_keys(
        suite_id=int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM)
    )
    allow_both = CircuitPolicy(
        allowed_suites=frozenset(
            {
                int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
                int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM),
            }
        )
    )
    aes_sealed = seal_envelope(aes_header, aes_keys, b"secret", policy=allow_both)
    _, aes_opened = open_envelope(aes_sealed, aes_keys, policy=allow_both)
    assert aes_opened == b"secret"

    # open_envelope must reject cross-suite tampering and release payload_view even on failure.
    aes_raw = bytearray(sealed)
    aes_raw[6:8] = int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM).to_bytes(2, "big")
    with pytest.raises((AeadAuthenticationError, CircuitFramingError)):
        open_envelope(aes_raw, aes_keys, policy=allow_both)
    aes_raw.clear()  # Fails with BufferError if payload_view leaked.


@pytest.mark.parametrize("backend_mode", ["python", "rust"], indirect=True)
def test_memory_hygiene_secure_buffer_and_core_dumps(backend_mode: str) -> None:
    # 1. wipe_bytes_buffer scrubs mutable bytearray and rejects non-bytearray
    secret_buf = bytearray(b"TOP-SECRET-KEY-MATERIAL-12345678")
    wipe_bytes_buffer(secret_buf)
    assert secret_buf == bytearray(len(secret_buf))
    wipe_bytes_buffer(bytearray())
    with pytest.raises(TypeError, match="bytearray"):
        wipe_bytes_buffer(b"immutable")  # type: ignore[arg-type]

    # 2. disable_core_dumps returns structured status without raising
    status = disable_core_dumps()
    assert isinstance(status, dict)
    assert isinstance(status["disabled"], bool)
    assert isinstance(status["native"], bool)
    assert isinstance(status["method"], str)
    assert isinstance(status["detail"], str)
    if backend_mode == "rust" and os.name == "nt":
        assert status["native"] is True
        assert status["disabled"] is True

    # 3. SecureBuffer lifecycle (0 B rejected, small, multi-page) + zeroing + idempotent close
    with pytest.raises(ValueError, match=">= 1"):
        SecureBuffer(0)

    with SecureBuffer(64) as sbuf:
        assert len(sbuf) == 64
        assert sbuf.to_bytes() == b"\x00" * 64
        sbuf.write(b"A" * 32, offset=0)
        mv = sbuf.view
        mv[32:64] = b"B" * 32
        assert sbuf.to_bytes() == (b"A" * 32) + (b"B" * 32)
        sbuf.wipe()
        assert sbuf.to_bytes() == b"\x00" * 64
        # Repeated released views must be pruned so _views does not grow unboundedly.
        for _ in range(16):
            temp_mv = sbuf.view
            temp_mv.release()
        _ = sbuf.view
        assert len(sbuf._views) <= 2
        # Writing a multi-byte array memoryview must release both raw_src and cast_src.
        src_arr = array.array("H", [0x0102, 0x0304])
        written_bytes = sbuf.write(memoryview(src_arr), offset=0)
        assert written_bytes == 4
        src_arr.append(0x0506)  # Fails with BufferError if raw_src was leaked.
        sbuf.write(b"Z" * 64, offset=0)
        # Intentionally leave `mv` unreleased to prove __exit__ cleans up without BufferError.
    assert sbuf.closed
    sbuf.close()  # idempotent
    with pytest.raises(ValueError, match="closed"):
        _ = sbuf.to_bytes()

    # 4. SecureBuffer wipes and closes unconditionally when an exception unwinds the block
    captured: SecureBuffer | None = None
    with pytest.raises(RuntimeError, match="simulated failure"), SecureBuffer(8192) as err_buf:
        captured = err_buf
        err_buf.write(b"\x5a" * 8192, offset=0)
        assert err_buf[0] == 0x5A
        assert err_buf[8191] == 0x5A
        raise RuntimeError("simulated failure")
    assert captured is not None
    assert captured.closed


def _poly1305_pre_select_h(otk: bytes, mac_data: bytes) -> int:
    """Compute 5x26-bit Poly1305 limb accumulator prior to final modular select."""

    r_bytes = bytearray(otk[:16])
    for idx in (3, 7, 11, 15):
        r_bytes[idx] &= 15
    for idx in (4, 8, 12):
        r_bytes[idx] &= 252
    t0, t1, t2, t3 = struct.unpack("<4I", r_bytes)
    r0 = t0 & 0x03FF_FFFF
    r1 = ((t0 >> 26) | (t1 << 6)) & 0x03FF_FFFF
    r2 = ((t1 >> 20) | (t2 << 12)) & 0x03FF_FFFF
    r3 = ((t2 >> 14) | (t3 << 18)) & 0x03FF_FFFF
    r4 = (t3 >> 8) & 0x03FF_FFFF
    s1, s2, s3, s4 = r1 * 5, r2 * 5, r3 * 5, r4 * 5

    h0 = h1 = h2 = h3 = h4 = 0
    for offset in range(0, len(mac_data), 16):
        block = mac_data[offset : offset + 16]
        if len(block) == 16:
            hibit = 1 << 24
        else:
            block = block + b"\x01" + b"\x00" * (15 - len(block))
            hibit = 0
        b0, b1, b2, b3 = struct.unpack("<4I", block)
        h0 += b0 & 0x03FF_FFFF
        h1 += ((b0 >> 26) | (b1 << 6)) & 0x03FF_FFFF
        h2 += ((b1 >> 20) | (b2 << 12)) & 0x03FF_FFFF
        h3 += ((b2 >> 14) | (b3 << 18)) & 0x03FF_FFFF
        h4 += (b3 >> 8) | hibit

        d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
        d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
        d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
        d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
        d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

        c = d0 >> 26
        h0 = d0 & 0x03FF_FFFF
        d1 += c
        c = d1 >> 26
        h1 = d1 & 0x03FF_FFFF
        d2 += c
        c = d2 >> 26
        h2 = d2 & 0x03FF_FFFF
        d3 += c
        c = d3 >> 26
        h3 = d3 & 0x03FF_FFFF
        d4 += c
        c = d4 >> 26
        h4 = d4 & 0x03FF_FFFF
        h0 += c * 5
        c0 = h0 >> 26
        h0 &= 0x03FF_FFFF
        h1 += c0

    c = h1 >> 26
    h1 &= 0x03FF_FFFF
    h2 += c
    c = h2 >> 26
    h2 &= 0x03FF_FFFF
    h3 += c
    c = h3 >> 26
    h3 &= 0x03FF_FFFF
    h4 += c
    c = h4 >> 26
    h4 &= 0x03FF_FFFF
    h0 += c * 5
    c = h0 >> 26
    h0 &= 0x03FF_FFFF
    h1 += c
    return h0 + (h1 << 26) + (h2 << 52) + (h3 << 78) + (h4 << 104)


def test_poly1305_2_130_minus_5_reduction_parity(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Python and Rust Poly1305 tags match when accumulator h >= 2^130 - 5."""

    poly_p = (1 << 130) - 5
    clamp = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    key = b"\x11" * 32
    nonce = b"\x22" * 24

    subkey = hchacha20(key, nonce[:16])
    ietf_nonce = b"\x00\x00\x00\x00" + nonce[16:24]
    otk = chacha20_block(subkey, 0, ietf_nonce)[:32]
    r = int.from_bytes(otk[:16], "little") & clamp
    r_inv = pow(r, -1, poly_p)
    len_block = struct.pack("<QQ", 32, 0)
    n_len = int.from_bytes(len_block + b"\x01", "little")

    boundary_aad: bytes | None = None
    for seed in range(256):
        a0_int = (seed * 0x123456789ABCDEF123456789ABCDEF11) & ((1 << 128) - 1)
        n0 = a0_int + (1 << 128)
        for target in range(5):
            rhs = (target * r_inv - n_len) % poly_p
            n1 = (rhs * r_inv - n0 * r) % poly_p
            if (1 << 128) <= n1 < (1 << 129):
                a1_int = n1 - (1 << 128)
                candidate = a0_int.to_bytes(16, "little") + a1_int.to_bytes(16, "little")
                if _poly1305_pre_select_h(otk, candidate + len_block) >= poly_p:
                    boundary_aad = candidate
                    break
        if boundary_aad is not None:
            break
    assert boundary_aad is not None

    py_sealed = xchacha20_poly1305_seal_python(key, nonce, b"", boundary_aad)
    assert xchacha20_poly1305_open_python(key, nonce, py_sealed, boundary_aad) == b""

    lib_path = _find_release_cdylib()
    if lib_path is None:
        pytest.skip("tauhaulity_silicon_shield is not built for this platform")

    monkeypatch.delenv(DISABLE_NATIVE_ENV, raising=False)
    monkeypatch.setenv(LIBRARY_ENV, str(lib_path))
    _reset_engine()
    try:
        engine = get_engine()
        assert engine.has_native_circuit
        rs_sealed = engine.xchacha20_poly1305_seal(key, nonce, b"", boundary_aad)
        assert rs_sealed == py_sealed
        assert engine.xchacha20_poly1305_open(key, nonce, py_sealed, boundary_aad) == b""
        assert xchacha20_poly1305_open_python(key, nonce, rs_sealed, boundary_aad) == b""
    finally:
        monkeypatch.undo()
        _reset_engine()
