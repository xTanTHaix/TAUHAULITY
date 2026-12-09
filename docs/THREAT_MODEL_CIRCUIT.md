# LIB Circuit Threat Model and Verification Standard

**Status:** Phase 1 Security Architecture
**Applies To:** `tauhaulity/circuit/` and native `rust_silicon_shield` C-ABI backend

---

## 1. Dual-Adversary Threat Model

LIB Circuit defends concurrently against two distinct adversary classes on modern workstations:

1. **Future Quantum Adversary (Harvest Now, Decrypt Later - HNDL):** An adversary capable of recording ciphertexts today and applying Shor's algorithm (breaking X25519/Ed25519) and Grover's algorithm (halving symmetric effective key strength) in the future.
   - *Mitigation:* Hybrid KEM combining classical `X25519` with `ML-KEM-1024` (FIPS 203) via a Dual-PRF `HKDF-SHA-512` combiner (`LIB-CIRCUIT-V1`), 256-bit AEAD keys (`XChaCha20-Poly1305` / `AES-256-GCM`), and strict-AND `Ed25519 + ML-DSA-87` (FIPS 204) signatures.
2. **Local PC Adversary (Malware, Swap, and Post-Mortem Forensics):** Unprivileged or post-compromise local inspection reading process heap/stack memory, swap files, or OS crash dumps.
   - *Mitigation:* Process-level OS memory hygiene (core dump suppression, locked non-pageable allocations, guard pages, and compiler-barriered zeroization).
3. **Fail-Closed & Downgrade-Proof Invariant:** Any malformed header, unknown cipher suite, unsupported flag bit, version `< min_version`, or primitive self-test failure aborts immediately without releasing plaintext or falling back to weaker algorithms.

---

## 2. Security Boundaries and Controls

### 2.1 Header and Policy Enforcement

- **Fail-Closed Header Gate:** `parse_circuit_header` and `serialize_circuit_header` validate `CIRC` magic, exact 1,641-byte header length, `version >= min_version`, `suite_id in allowed_suites`, known `CircuitFlag` bits, and `require_dual_signature` before returning a `memoryview` slice of payload bytes.
- **Header-to-Payload Binding:** All 1,641 header bytes (fields 1..7) are bound as AEAD `AAD` on every chunk. Bit flips in header fields are detected cryptographically even if they pass syntactic policy checks.
- **No-Fallback Guarantee:** Unknown or deprecated `SuiteID` values (e.g., `0x0000`, `0x00FF`) raise `DowngradeError` unconditionally.

### 2.2 OS-Level Memory Hygiene (Native Key Lifecycle)

When native key-bearing buffers (`MasterKey`, `FEK`, `SS_cl`, `SS_pqc`, signing keys) are allocated in the Rust/C-ABI tier:

1. **Core Dump Suppression:** Disable process core dumps immediately on module load (`setrlimit(RLIMIT_CORE, 0)` on POSIX; minidump suppression / restricted dump flags on Windows).
2. **Locked Pages & Guard Pages:** Lock sensitive key allocations in physical RAM (`mlock()` on POSIX, `VirtualLock()` on Windows) to prevent paging to disk/swap, flanked by unreadable/unwritable guard pages (`mprotect` / `VirtualProtect` `PAGE_NOACCESS`) to trap buffer overflows.
3. **Guaranteed Volatile Zeroization:** Overwrite every sensitive buffer with `0x00` via volatile/explicit memory writes (`explicit_bzero` / `SecureZeroMemory` / `ptr::write_volatile` + compiler fence) on scope exit, error, or panic prior to unlocking and freeing memory.

### 2.3 Zero-Dependency Supply-Chain Boundary

- **Python Layer:** Pure Python `>=3.12` standard library (`dependencies = []`), eliminating PyPI transitive package risk.
- **Native Layer:** Pure-Rust zero-crate core plus fail-closed KAT-gated OpenSSL / Windows CNG C-ABI calls. No external third-party cryptography crates are linked unless audited and pinned with deterministic KAT verification.

---

## 3. Six Mandatory Verification Categories

Security validation requires proving that invalid inputs, faulted keys, and side channels fail safely:

| Category | Test Method & Fault Condition | Mandatory Pass Criteria |
| --- | --- | --- |
| **1. NIST KAT Vectors** | Feed official NIST FIPS 203 (`ML-KEM-1024`), FIPS 204 (`ML-DSA-87`), and FIPS 205 (`SLH-DSA`) Known-Answer Tests plus RFC 5869 `HKDF-SHA-512` vectors. | Outputs (ciphertexts, shared secrets, signatures, PRK/OKM) match reference vectors **100% bit-for-bit**. |
| **2. Hybrid Fault Injection** | Flip 1 bit in `Classical KEM CT` while keeping `PQC KEM CT` valid; repeat inversely by flipping 1 bit in `PQC KEM CT` while keeping `Classical KEM CT` valid. | Both decryption attempts **fail**; neither KEM component may authorize decryption independently. |
| **3. Downgrade & Tampering** | Mutate `Format Version` (`0x0000`), `Cipher Suite ID` (`0x0000` / `0x00FF`), or `Flags` in serialized headers and AAD. | Policy gate raises `DowngradeError` / `CircuitPolicyError`, and AEAD rejects chunk 0 with **0 bytes** of plaintext emitted. |
| **4. Chunk Manipulation** | (a) Truncate final chunk, (b) swap chunk 2 and chunk 3, (c) duplicate chunk 1. | AEAD tag verification fails immediately on the affected chunk; temporary output artifacts are deleted. |
| **5. Memory Forensics** | Execute encryption with known canary key material, drop contexts, dump process heap/stack memory, and scan for canary patterns. | **Zero occurrences** of `MasterKey`, `FEK`, `SS_cl`, or `SS_pqc` remain in process memory. |
| **6. Constant-Time Audit (Dudect)** | Run statistical timing Welch t-test across `1,000,000` iterations comparing valid vs. malformed ciphertexts and dual-signature failures. | Absolute `t-value` remains within statistical indistinguishability bounds (no timing side-channel leakage). |
