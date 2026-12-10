# Changelog

All notable releases, security hardening updates, and known vulnerability fixes are recorded here and published under [GitHub Releases](https://github.com/xTanTHaix/TAUHAULITY/releases). Versions follow PEP 440 / Semantic Versioning (`vMAJOR.MINOR.PATCH`).

## `0.6.0a2` (`v0.6.0-alpha2`) - 2026-12-10

**Phase 2 self-integrity guard (`SELF_COMPROMISED`), zero-crate Rust/Python `LIB Circuit` XChaCha20-Poly1305 64 KiB streaming AEAD + OS memory hygiene, bit-for-bit reproducible builds, CycloneDX SBOM attestation, and Continuous Fuzzing / Miri+ASan CI trust pipelines.**

- **Fail-closed self-integrity engine (`tauhaulity.self_guard`):** Adds `manifest.py` (canonical `SHA-512` + `BLAKE2b-512` + HMAC-SHA-512 sealed manifests embedded in `.whl`/`.pyz` with `__main__.py` zipapp sealing, duplicate JSON/ZIP rejection, and unmanifested `.py`/`.pyc`/`.pyd`/`.pth` detection), `bytecode_audit.py` (28 critical security callables + 13 cross-module bindings + `__globals__`/`__defaults__`/`__kwdefaults__`/`builtins.compile` verification), `negative_control.py` (5 live in-memory adversarial controls), and `isolated_probe.py` (`python -I -S` child cross-hash). Adds `VERDICT_SELF_COMPROMISED` (`verdict=3`, CLI exit code `5`) wired fail-closed across `engine.py`, `cli.py`, `doctor.py` (`doctor --verify-self --strict`), `mcp/server.py` (JSON-RPC `-32099`), `br/br_system.py`, and `circuit/framing.py`.
- **Zero-crate Rust + Python `LIB Circuit` Phase 2 (`rust_silicon_shield/src/circuit/` & `tauhaulity/circuit/`):** Implements RFC 6234 `SHA-512`, RFC 5869 `HKDF-SHA-512`, constant-time RFC 8439 / `draft-irtf-cfrg-xchacha` `XChaCha20-Poly1305` (with `2^130 - 5` boundary parity verified between Rust and Python), 64 KiB `CIRC` streaming AEAD framing (`seal_envelope`/`open_envelope`/`seal_stream`/`open_stream` with anti-truncation, anti-reordering, and 1,641-byte header AAD binding), and cross-platform OS memory hygiene (`RLIMIT_CORE=0` / `PR_SET_DUMPABLE=0` / `SetErrorMode`, `mlock`/`VirtualLock`, leading/trailing `PROT_NONE`/`PAGE_NOACCESS` guard pages, and volatile `0x00` zeroization). Exposes 5 hardened C-ABI symbols in `rust_silicon_shield` wired through `primitives/loader.py`.
- **Reproducible releases, SBOM & CI Trust Stack:** Makes `.whl`, `.pyz`, and `sbom.cdx.json` (CycloneDX 1.5 via `scripts/generate_sbom.py`) bit-for-bit deterministic in `scripts/build_release.py`; adds `.github/workflows/cflite.yml` (ClusterFuzzLite AddressSanitizer fuzzing over `fuzz_circuit_framing`, `fuzz_crypto_primitives`, and `fuzz_ffi_abi`), `.github/workflows/sanitizers.yml` (Rust `Miri` + `ASan`), double-build Reproducible Build Gate in `ci.yml`, and `actions/attest-sbom` in `release-attestation.yml`.
- **Verification:** Adds `tests/test_self_integrity.py`, `tests/test_circuit_phase2.py`, `tests/test_adversarial_phase2.py`, and `tests/test_fuzz_parsers.py` (deterministic fuzzing of `TelemetryFrame`, `parse_circuit_header`, `open_envelope`, `net_guard`, `PickleGate`, and `parse_form`), plus 50 Rust unit tests (`cargo fmt`/`clippy --all-targets -- -D warnings` clean).

## `0.6.0a1` (`v0.6.0-alpha1`) - 2026-12-09

**Phase 1 security hardening sweep, zero-dependency network/filesystem guards, hardened MCP/deserialization boundaries, `tauhaulity.br` remediation, LIB Circuit Phase 1 foundation, and OpenSSF trust stack.**

- **SSRF, redirect, and proxy hardening (`tauhaulity.core.net_guard`):** Centralizes stdlib HTTP access behind `safe_urlopen()` with a minimal `OpenerDirector` (`ProxyHandler({})`, omitting `File`/`FTP`/`Data` handlers), pre-connect IPv4/IPv6 checks blocking RFC1918, loopback, link-local IMDS (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `::ffff:...`), `%`/whitespace hostname smuggling rejection, strict redirect blocking/re-validation, and cross-origin header stripping across `osv_client`, `threat_feed`, `e03_pypi_confusion`, and `scripts/threat_feed_check.py`.
- **Symlink & root-containment hardening (`tauhaulity.core.fs_guard`):** Enforces `safe_walk_files()`, `safe_walk_entries()`, and `is_safe_contained()` across `daemon/canary.py`, `tools/git_sentinel.py`, `tools/posture.py`, and `scripts/build_release.py` (including file-by-file `build_zipapp()` staging).
- **Deserializer, FFI & IDE MCP hardening:** Adds `_RestrictedPrimitiveUnpickler` (`find_class` + `persistent_load` + unconditional `EXT1/2/4`/`NEXT_BUFFER`/`READONLY_BUFFER` block + size caps) in `p06_supply.py`; removes untrusted `Path.cwd()` DLL/SO search and adds `MAX_FFI_BUFFER_BYTES` (64 MiB) + pinned buffer bounds in `primitives/loader.py`; hardens `mcp/hooks.py` & `hooks.json` against obfuscated execution, multi-edit secret writes, IMDS aliases, and sensitive file reads (`view_file`/`read_file` including `"Path"`); locks `mcp/server.py` default allowed roots strictly to `Path.cwd()` (plus foreign Windows drive/UNC rejection on POSIX) and bounds LSP `Content-Length` (4 MiB).
- **`tauhaulity.br` remediation & LIB Circuit Phase 1 (`tauhaulity.circuit`):** Adds typed `tauhaulity/br/` (PBKDF2-SHA-512 KDF, `secrets` CSPRNG, `RLock`-protected `KeyManager` with key eviction, bounded `TrafficAnalyzer`, deterministic `PatternRecognizer`, `threading.Event` monitor loop) and `tauhaulity/circuit/` (`CIRC` 1,641-byte binary header with AAD binding, fail-closed `CircuitPolicy` anti-downgrade gate, RFC 5869 `HKDF-SHA-512` combiner, and `docs/SPEC_ENVELOPE_CIRCUIT.md` / `docs/THREAT_MODEL_CIRCUIT.md`).
- **Trust & provenance stack:** Added `SECURITY.md` with GitHub Private Vulnerability Reporting, `CONTRIBUTING.md`, `OpenSSF Scorecard`, and `SLSA Build Provenance (Sigstore)` release attestations.

## `0.5.0` (`v0.5.0`) - 2026-12-08

- **Fault-tolerant bridge layer (`tauhaulity.bridge`):** Six modular probes (`e01`..`e06`) behind `BridgeRouter` circuit breakers and monotonic findings.
- **Native Rust & OS daemon upgrades:** Exported `tauhaulity_gf128_tag` and `tauhaulity_secure_zero` in `rust_silicon_shield`, Win32 Restart Manager (`rstrtmgr.dll`) lock lookup in `watch.py`, and bounded child containment.
- **MCP stdio server & Antigravity hooks:** Zero-dependency JSON-RPC 2.0 MCP server with 7 tools and `PreToolUse`/`Stop` hooks.

## `0.4.1` (`v0.4.1`) & `0.4.0` (`v0.4.0`)

- **Security linting workflows:** `ci.yml`, `codeql.yml`, `osv.yml`, `security.yml` (`zizmor`, `actionlint`, `bandit`, `ruff S`, `gitleaks`, `trivy`, `cargo audit`).
- **Ransomware write-burst & backup-destruction detection:** Bounded 512-op deque detector, `canary` decoy farm, and non-clobber protections.

## `0.3.0` - `0.3.3` & `0.2.0b0`

- Provenance-aware PEP-578 runtime containment (`shield --children`), outbound buffer secret scanning, `deps` typosquat audit, `vulns` OSV cache, `quarantine` vault, 12-pillar scorecard + red-team/usage/runtime corpora, and zero-dependency wheel/zipapp builder. For full verbose entry notes, see [README.md](README.md#changelog).
