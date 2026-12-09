# Changelog

All notable releases, security hardening updates, and known vulnerability fixes are recorded here and published under [GitHub Releases](https://github.com/xTanTHaix/TAUHAULITY/releases). Versions follow PEP 440 / Semantic Versioning (`vMAJOR.MINOR.PATCH`).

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
