# TAUHAULITY Security Assurance Case

**Version:** `0.6.0`
**Scope:** Local Python package (`tauhaulity/`), standalone zipapp (`tauhaulity.pyz`),
and optional native Rust C-ABI engine (`rust_silicon_shield/`).

---

## 1. Top-Level Security Claim

**Claim:** TAUHAULITY provides high-integrity, offline-first local security
scanning, containment, and cryptographically verifiable dossier/bundle tooling
without introducing third-party runtime supply-chain risk or leaking secret
material across process, filesystem, or network boundaries.

This claim is supported by four pillars of evidence:
1. Explicit threat model and trust boundaries (Sections 2--3).
2. Adherence to Saltzer-Schroeder and modern secure design principles (Section 4).
3. Concrete code-level and CI-enforced mitigations against common CWE weakness
   classes (Section 5).
4. Transparent documentation of residual boundaries and limitations (Section 6).

---

## 2. Threat Model Summary

TAUHAULITY is designed to operate safely even when scanning untrusted
repositories, hostile inputs, or compromised developer dependencies:

1. **Untrusted Repository / Supply-Chain Artifacts:** Malicious Python files,
   crafted pickle payloads, symlink traversal traps, archive bombs, poisoned
   `requirements.txt` / lockfiles, or rogue MCP tool inputs.
2. **Network / SSRF & Egress Exfiltration:** Attempts to redirect optional OSV
   or threat-feed lookups toward localhost, RFC 1918 private networks, cloud
   metadata endpoints (`169.254.169.254`), or cross-origin redirects.
3. **Host Tampering & Post-Mortem Forensics:** Tampering with installed
   TAUHAULITY bytecode/files (`self_guard`), forged dossiers or offline packs,
   or memory inspection of key buffers via core dumps and swap.
4. **Future Cryptographic & Quantum Adversary (HNDL):** Long-term harvest-now,
   decrypt-later threats against envelopes and signed bundles (detailed further
   in [docs/THREAT_MODEL_CIRCUIT.md](THREAT_MODEL_CIRCUIT.md)).

---

## 3. Trust Boundaries

```text
[Untrusted Target Project / CLI Args / Archives / MCP Inputs]
                         |
                         v  (Boundary 1: Fail-Closed Input & Path Gate)
      +---------------------------------------------------+
      |  tauhaulity/core/ (fs_guard, net_guard),            |
      |  tauhaulity/pillars/p06_supply.py & artifact_scan |
      +---------------------------------------------------+
                         |
                         v  (Boundary 2: Self-Integrity & Policy Gate)
      +---------------------------------------------------+
      |  tauhaulity/self_guard/ (manifest, bytecode audit)|
      |  tauhaulity/pillars/ (12 isolated static/runtime  |
      |  probes) + tauhaulity/circuit/ (CIRC v1 envelope) |
      +---------------------------------------------------+
                         |
                         v  (Boundary 3: Bounds-Checked C-ABI FFI)
      +---------------------------------------------------+
      |  rust_silicon_shield (#![deny(unsafe_code)] core, |
      |  MAX_FFI_LEN guards, mlock/VirtualLock, zeroize)  |
      +---------------------------------------------------+
                         |
                         v  (Boundary 4: Cryptographic Output & Undo Net)
      [Signed Dossiers (SHA-512/HMAC-512/PQC), TauPack, Atomic Undo Store]
```

- **Boundary 1 (Untrusted Input -> Scanner):** All file paths are resolved and
  checked against symlink escapes (`O_NOFOLLOW` / `tauhaulity/core/fs_guard.py`);
  network URLs are scheme-validated and pre-connect IP-filtered
  (`tauhaulity/core/net_guard.py`); pickle streams are inspected statically
  without executing `pickle.loads` (`tauhaulity/pillars/p06_supply.py`,
  `tauhaulity/tools/artifact_scan.py`, and `tauhaulity/runtime/audit_hook.py`).
- **Boundary 2 (Runtime Self-Trust):** `tauhaulity/self_guard/` verifies
  shipped file SHA-512 manifests and runtime bytecode bindings before strict
  scans (`doctor --verify-self --strict`).
- **Boundary 3 (Python -> Native Rust FFI):** Every `extern "C"` entrypoint
  enforces non-null pointers and `len <= MAX_FFI_LEN`; variable-output
  entrypoints enforce explicit checked output buffer capacities before
  constructing Rust slices, while fixed-digest helpers such as
  `tauhaulity_sha512` check non-null pointers and rely on the caller providing
  a 64-byte output buffer.
- **Boundary 4 (Artifact & Key Persistence):** Private keys are never embedded
  in source, configs, or logs; outputs are written atomically with restrictive
  permissions (`0o600` on POSIX). Text dossiers (`.md`/`.txt`) carry an
  integrity trailer (`sha256`/HMAC and additive `sha512`/`hmac512` fields),
  while JSON dossiers carry a canonical `hmac_sha256` payload verified in
  `tauhaulity/dossier/report.py` and `tauhaulity/dossier/verify.py`.

---

## 4. Secure Design Principles Argument

| Principle | Concrete Implementation in TAUHAULITY |
| --- | --- |
| **Economy of Mechanism (Zero Runtime Deps)** | `pyproject.toml` has `dependencies = []` and `rust_silicon_shield/Cargo.toml` has empty `[dependencies]`, verified in CI via `python -S` isolated import checks. |
| **Fail-Safe Defaults (Fail-Closed)** | Unknown cipher suites, unsupported header flags, bad MACs, missing manifest entries, private/IMDS IPs, and tampered dossiers fail closed with non-zero exit codes and zero plaintext release. |
| **Least Privilege** | Runs completely unprivileged in user space; all GitHub Actions workflows enforce top-level `permissions: contents: read` with minimal job-scoped elevation. |
| **Defense in Depth** | Combines static 12-pillar scanning, runtime audit/containment hooks, Rust native engine with pure-Python parity fallback, OS memory hygiene, and signed dossiers. |
| **Complete Mediation** | Every chunk of a `CIRC` envelope authenticates the full 1,641-byte header as AEAD AAD; every optional outbound HTTP request passes through `net_guard.py` with proxy inheritance disabled and redirects blocked. |
| **Open Design** | All algorithms, envelope wire formats (`docs/SPEC_ENVELOPE_CIRCUIT.md`), threat boundaries (`README.md`), and verification suites (`tests/`) are open-source and reproducible without relying on obscurity. |

---

## 5. Mitigations Against Common Implementation Weaknesses (CWE)

| Weakness Class | Control / Mechanism | Continuous Verification Evidence |
| --- | --- | --- |
| **CWE-119 / CWE-787 (Memory Safety / Buffer Overflow)** | Crate-wide `#![deny(unsafe_code)]` in `rust_silicon_shield`, strictly bounded `extern "C"` shims (`MAX_FFI_LEN`), safe Rust slices. | `.github/workflows/sanitizers.yml` (Miri strict provenance + AddressSanitizer/LeakSanitizer), `.github/workflows/cflite.yml` (ClusterFuzzLite ASan). |
| **CWE-502 (Insecure Deserialization)** | Static opcode inspection of Python pickle streams rejecting `GLOBAL`/`REDUCE`/`INST`/`OBJ` without executing `pickle.loads`. | `tauhaulity/pillars/p06_supply.py`, `tauhaulity/tools/artifact_scan.py`, `tauhaulity/runtime/audit_hook.py`, `tests/test_fuzz_parsers.py`, red-team corpus. |
| **CWE-918 (SSRF)** | Pre-connect DNS/IP validation rejecting loopback, RFC 1918, link-local, and cloud IMDS ranges; `ProxyHandler({})`; `max_redirects=0`. | `tauhaulity/core/net_guard.py`, `tests/test_online_replay.py`. |
| **CWE-22 / CWE-59 (Path Traversal & Symlink Attacks)** | Canonicalized root containment, `O_NOFOLLOW` atomic writes, `0o600` temp permissions, backup preservation on partial undo failure. | `tauhaulity/core/fs_guard.py`, `tauhaulity/tools/taupack.py`, `tauhaulity/daemon/undo_store.py`. |
| **CWE-327 / CWE-328 / CWE-208 (Weak Crypto & Timing Side-Channels)** | Modern authenticated primitives (`XChaCha20-Poly1305`, `AES-256-GCM`, `SHA-512`, `HMAC-SHA512`, `X25519` + `ML-KEM-1024` / `ML-DSA-87` / `SLH-DSA`), constant-time comparisons and branchless arithmetic. | `rust_silicon_shield/src/circuit/dudect.rs`, `tests/test_lib_circuit.py`, `tests/test_slh_dsa.py`, `tests/test_circuit_phase2.py`. |
| **CWE-316 / CWE-528 (Cleartext Sensitive Data in Memory / Core Dumps)** | `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, `mlock`/`VirtualLock`, guard pages, and volatile zeroization on drop. | `rust_silicon_shield/src/circuit/mem_hygiene.rs`, `tauhaulity/circuit/memory_hygiene.py`. |
| **CWE-494 / CWE-829 (Supply-Chain / Untrusted Artifact Tampering)** | Bit-for-bit reproducible builds, CycloneDX 1.5 SBOM, Sigstore SLSA Build Provenance, SHA-256 pinned GitHub Actions, ClusterFuzzLite Dockerfile, and pip CI lockfiles (note: `cargo-audit` in `security.yml` uses `cargo install --locked` without a pinned artifact hash), plus runtime `self_guard` manifest checks. | `.github/workflows/ci.yml`, `.github/workflows/release-attestation.yml`, `.github/workflows/security.yml`, `tests/test_release_artifacts.py`, `tests/test_self_integrity.py`. |
| **CWE-798 (Hardcoded Credentials)** | All signing/encryption keys loaded from external key files or environment variables; Gitleaks blocking CI gate + `tauhaulity` secret scanner. | `.github/workflows/security.yml` (`gitleaks`), `tests/test_adversarial_phase2.py`, `tests/test_adversarial_phase3.py`. |

---

## 6. Honest Residual Boundaries & Limitations

- **User-Space Scope:** TAUHAULITY does not provide Ring-0 kernel isolation and
  cannot defend against an attacker who already holds `root` / `SYSTEM` or
  kernel-level code execution on the host.
- **Custom Cryptographic Implementations:** To uphold the zero-dependency
  invariant, `tauhaulity/circuit/` and `rust_silicon_shield/src/circuit/`
  implement cryptographic primitives directly; they are verified against NIST
  KATs, Rust-vs-Python byte-for-byte parity tests, Miri, ASan, ClusterFuzzLite,
  and a `dudect.rs` statistical timing check scoped to `ct_eq_16` (with
  debug/Miri runs checking finite statistic computation rather than proving
  constant-time execution across all primitives), and have not yet undergone a
  formal third-party external cryptographic audit.
- **Static vs. Dynamic Visibility:** Heavily obfuscated runtime payloads not
  executed under containment may evade static heuristics; exact per-detector
  boundaries are documented in `README.md` (`Detection boundaries` and
  `Enforced vs reported`).
