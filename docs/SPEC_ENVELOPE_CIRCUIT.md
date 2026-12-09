# LIB Circuit Wire Format and Cryptographic Specification

**Status:** Phase 1 Normative Specification
**Domain Separator:** `LIB-CIRCUIT-V1`
**Boundary:** Python >=3.12 stdlib (`dependencies = []`) + Pure-Rust zero-crate core + fail-closed KAT-gated OpenSSL/CNG C-ABI

---

## 1. Crypto-Agility Envelope Wire Format

Every LIB Circuit payload is wrapped in a big-endian binary envelope with a fixed **1,641-byte** authenticated header (`>4sHHB32s32s1568s`), followed by 64 KB AEAD-authenticated chunks and an optional hybrid signature trailer.

| Index | Field | Size (Bytes) | Type / Encoding | Purpose and Security Invariant |
| --- | --- | --- | --- | --- |
| 1 | `Magic` | 4 | `b"CIRC"` (ASCII) | File/stream identifier; fail closed on mismatch. |
| 2 | `Format Version` | 2 | `uint16` BE (`0x0001`) | Envelope schema version; rejects `< min_version`. |
| 3 | `Cipher Suite ID` | 2 | `uint16` BE | Approved hybrid suite identifier; unknown or weak IDs raise `DowngradeError`. |
| 4 | `Flags` | 1 | `uint8` bitmask | `0x01 = CHUNKED`, `0x02 = DUAL_SIGNATURE`; unknown bits fail closed. |
| 5 | `Context / Salt` | 32 | OS CSPRNG bytes | Per-message domain salt preventing key reuse across invocations. |
| 6 | `Classical KEM CT` | 32 | X25519 ephemeral pubkey | Classical key encapsulation payload. |
| 7 | `PQC KEM CT` | 1,568 | ML-KEM-1024 ciphertext | Post-quantum key encapsulation payload (FIPS 203). |
| 8 | `Chunked Payload` | Variable | 64 KB PT chunks + AEAD tag | Streaming AEAD records (`XChaCha20-Poly1305` or `AES-256-GCM`). |
| 9 | `Hybrid Signature` | Variable | Ed25519 + ML-DSA-87 | Optional dual signature over fields 1..8 digest (`DUAL_SIGNATURE` flag). |

### 1.1 Registered Cipher Suites (Phase 1)

| Suite ID | Symbolic Constant | KEM | AEAD | Key / Nonce Sizes |
| --- | --- | --- | --- | --- |
| `0x0001` | `HYBRID_X25519_MLKEM1024_XCHACHA20` | X25519 + ML-KEM-1024 | XChaCha20-Poly1305 | 256-bit FEK, 192-bit nonce |
| `0x0002` | `HYBRID_X25519_MLKEM1024_AES256GCM` | X25519 + ML-KEM-1024 | AES-256-GCM | 256-bit FEK, 96-bit nonce |

### 1.2 Header AAD Binding Rule

Fields 1 through 7 (all **1,641** bytes) form the exact Associated Authenticated Data (`AAD`) passed into AEAD chunk encryption and decryption. Mutating any single bit of `Magic`, `Version`, `SuiteID`, `Flags`, `Salt`, `Classical KEM CT`, or `PQC KEM CT` invalidates the AEAD tag on chunk 0 immediately and prevents release of any plaintext byte.

---

## 2. Core Cryptographic Pipelines

### 2.1 Dual-PRF Hybrid KEM Combiner (`LIB-CIRCUIT-V1`)

Simple XOR or raw addition of classical and post-quantum shared secrets weakens combiner security. LIB Circuit derives session material through RFC 5869 `HKDF-SHA-512` acting as a Dual-PRF combiner binding both shared secrets, both ciphertexts, and the suite identifier:

```text
IKM = SS_cl (32B) || SS_pqc (32B) || CT_cl (32B) || CT_pqc (1568B) || SuiteID (2B BE) || "LIB-CIRCUIT-V1"
PRK = HKDF-SHA512-Extract(salt=Salt, ikm=IKM)
OKM = HKDF-SHA512-Expand(prk=PRK, info="LIB-CIRCUIT-V1", length=64)

FEK       = OKM[0:32]    (256-bit File Encryption Key)
BaseNonce = OKM[32:64]   (256-bit Base Nonce material)
```

Both `SS_cl` and `SS_pqc` remain bound alongside their transcripts (`CT_cl`, `CT_pqc`), so a fault or compromise in either primitive invalidates or fails to yield the derived key without affecting combiner integrity.

### 2.2 Grover-Resistant Streaming AEAD and Nonce Derivation

To bound peak RAM usage on large payloads and defeat chunk truncation, reordering, and duplication:

1. Plaintext is partitioned into fixed **64 KB** (`65,536`-byte) chunks (the final chunk may be shorter).
2. Each chunk is encrypted with a 256-bit AEAD (`XChaCha20-Poly1305` or `AES-256-GCM`) to preserve 128-bit post-quantum security against Grover's search.
3. Per-chunk nonces are derived deterministically from `BaseNonce[:nonce_len]` (`nonce_len = 24` for XChaCha20-Poly1305, `12` for AES-256-GCM) via XOR against a 9-byte domain suffix:

```text
Mask        = 0x00 * (nonce_len - 9) || IsFinalChunk (1B: 0x00 or 0x01) || ChunkIndex (8B BE uint64)
ChunkNonce  = BaseNonce[:nonce_len] XOR Mask
```

Setting `IsFinalChunk = 1` on the terminal chunk binds end-of-stream status into the AEAD nonce and tag, rejecting silent trailing-chunk truncation or chunk swapping.

### 2.3 Hybrid Signature Verification (Strict AND Gate)

When `CircuitFlag.DUAL_SIGNATURE` (`0x02`) is set:

- **Signing:** Compute a collision-resistant digest (`BLAKE3` or `SHA-512`) over `Header (fields 1..7) || Encrypted Chunked Payload (field 8)`, then sign independently with `Ed25519` and `ML-DSA-87` (FIPS 204).
- **Verification:** Execute a strict **AND Gate** requiring both `Ed25519` and `ML-DSA-87` verifications to pass. Both verifiers MUST execute unconditionally before combining results in constant time so timing cannot leak which primitive failed.

---

## 3. Architecture and Zero-Dependency Boundary

TAUHAULITY enforces a strict supply-chain boundary with zero third-party runtime dependencies:

1. **Control, Policy, Combiner, and Wire Plane (`tauhaulity/circuit/`):** Implemented strictly in Python `>=3.12` standard library (`dependencies = []`), providing `CircuitSuiteId`, `CircuitFlag`, `CircuitPolicy`, fail-closed header parsing/serialization, RFC 5869 `HKDF-SHA-512`, and deterministic chunk-nonce derivation.
2. **Native Shield and C-ABI Primitive Plane (`rust_silicon_shield/`):** Implemented as a pure-Rust zero-crate core paired with fail-closed Known-Answer-Test (KAT)-gated OpenSSL / Windows CNG C-ABI bindings for constant-time `X25519`, `Ed25519`, `ML-KEM-1024`, `ML-DSA-87`, and `AES-256-GCM` / `XChaCha20-Poly1305`. Any primitive whose startup KAT self-test fails MUST refuse initialization.

### Target Module Map

```text
tauhaulity/circuit/
|-- __init__.py      # Public Phase 1 API surface
|-- policy.py        # CircuitSuiteId, CircuitFlag, CircuitPolicy, DowngradeError
|-- combiner.py      # RFC 5869 HKDF-SHA-512, Dual-PRF combiner, chunk nonce derivation
\-- envelope.py      # 1641-byte header parser/serializer, AAD binding, fail-closed gates
```
