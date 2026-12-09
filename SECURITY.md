# Security Policy

## Supported Versions

Only the active maintenance lines receive security patches and dependency advisory updates:

| Version Line | Security Support | Notes |
|---|---|---|
| `0.6.x` (`0.6.0a1`+) | Active | Current hardening and pre-release line |
| `0.5.x` | Security fixes only | Bridge and MCP baseline |
| `< 0.5.0` | Unsupported | Upgrade to `0.6.x` |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Use **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability`) on `xTanTHaix/TAUHAULITY` so details remain confidential during triage:

- Report directly: <https://github.com/xTanTHaix/TAUHAULITY/security/advisories/new>

When reporting, include:
1. Affected version, operating system, and Python/Rust tier (`rust`, `ctypes`, or `python`).
2. Step-by-step reproduction or minimal proof-of-concept fixture.
3. Security boundary bypassed (for example: containment, SSRF guard, deserialization firewall, MCP hook, or dossier integrity).

### Response Commitments

- **Acknowledgement:** Within 72 hours.
- **Triage & Severity Classification:** Within 7 days.
- **Fix & Coordinated Disclosure:** Patches, regression tests, and advisory notes are published after verification in isolated CI and Linux/Windows matrices.

## Verifying Official Release Artifacts

Official release wheels and single-file zipapps built by GitHub Actions carry cryptographic **SLSA Build Provenance** attestations anchored in the Sigstore public transparency log in addition to SHA-256 checksums:

```console
# Verify SHA-256 digest
sha256sum -c dist/SHA256SUMS

# Verify SLSA Build Provenance via GitHub CLI (Sigstore)
gh attestation verify dist/tauhaulity-0.6.0a1-py3-none-any.whl --repo xTanTHaix/TAUHAULITY
gh attestation verify dist/tauhaulity.pyz --repo xTanTHaix/TAUHAULITY
```

## Security Guarantees & Honest Boundaries

- Zero third-party Python runtime dependencies (`dependencies = []`) and zero external Cargo crates in `rust_silicon_shield`.
- Optional network checks (`osv_client`, `threat_feed`, `e03_pypi_confusion`) validate schemes, reject private/link-local/IMDS IP ranges pre-connect, disable proxy environment inheritance (`ProxyHandler({})`), and block cross-origin redirects (`max_redirects=0` by default).
- Local static scans do not grant kernel isolation against an already privileged Ring-0 compromise; see `README.md` (`Detection boundaries`) and `docs/THREAT_MODEL_CIRCUIT.md` for documented limits.
