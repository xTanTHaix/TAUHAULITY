# Security Policy

## Supported Versions

Only the active maintenance lines receive security patches and dependency advisory updates:

| Version Line | Security Support | Support Duration & EOL Policy |
|---|---|---|
| `0.6.x` (`0.6.5`+) | Active | Full security and bug fixes while `0.6.x` is the latest minor line. |
| `0.5.x` | Security fixes only | Critical/High security fixes for **90 days** after the `0.6.0` GA release (`2026-12-10`), reaching **EOL on `2027-03-10`**. |
| `< 0.5.0` | Unsupported (EOL) | Reached End-of-Life upon release of `0.6.0`; no further security patches. Upgrade to `0.6.x`. |

*Release Support Lifecycle:* Each latest minor line (`0.X.y`) receives active maintenance until `0.(X+1).0` GA ships. The immediately preceding minor line transitions to Critical/High security-only maintenance for 90 calendar days, after which it reaches EOL and receives no further updates. EOL announcements are recorded in `CHANGELOG.md` and GitHub Releases.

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

Official release wheels (`py3-none-any`, `win_amd64`, `manylinux_2_35_x86_64`), the single-file zipapp, CycloneDX 1.5 SBOM, and checksum manifests are built in GitHub Actions and published exclusively on [GitHub Releases](https://github.com/xTanTHaix/TAUHAULITY/releases) (never committed to git). Every release carries cryptographic **SLSA Build Provenance** attestations anchored in the Sigstore public transparency log:

```console
# Download release assets for v0.6.5, then verify SHA-256 digests
sha256sum -c SHA256SUMS
sha256sum -c SHA256SUMS.wheels

# Verify SLSA Build Provenance via GitHub CLI (Sigstore)
gh attestation verify tauhaulity-0.6.5-py3-none-any.whl --repo xTanTHaix/TAUHAULITY
gh attestation verify tauhaulity-0.6.5-py3-none-win_amd64.whl --repo xTanTHaix/TAUHAULITY
gh attestation verify tauhaulity-0.6.5-py3-none-manylinux_2_35_x86_64.whl --repo xTanTHaix/TAUHAULITY
gh attestation verify tauhaulity.pyz --repo xTanTHaix/TAUHAULITY
```

## Secrets and Credentials Management Policy

1. **Zero Committed Secrets:** Credentials, API keys, private signing keys, and `.env` files MUST NEVER be committed to git or embedded in CI logs, issues, or PRs. Enforcement runs via `gitleaks`, `trivy`, and TAUHAULITY's own credential sentinel (`tauhaulity hook install`).
2. **Keyless CI Releases & Least Privilege:** Release attestations and platform-wheel publishing use short-lived GitHub Actions **OIDC** tokens (`id-token: write`, `attestations: write`) rather than long-lived personal release signing secrets. All PR jobs run with `contents: read` and `persist-credentials: false`.
3. **Personal Signing Keys:** Maintainers sign release Git tags (`git tag -s`) using hardware-backed or Ed25519 SSH signing keys registered as GitHub Signing Keys (never stored in the repository; private keys remain exclusively on the maintainer's workstation).
4. **Rotation & Exposure SLA:** Any credential suspected of exposure MUST be revoked and rotated within **24 hours**, followed by a **full-history secret scan** (`gitleaks detect --source .` covering the entire git history, since default `tauhaulity audit` caps git history inspection at 60 commits), manual review of all findings, and a security advisory if release integrity or downstream users could be impacted.

## Vulnerability Exploitability eXchange (VEX)

Machine-readable exploitability status for released builds is published as CycloneDX 1.5 VEX in [docs/vex.cdx.json](docs/vex.cdx.json). Because `tauhaulity` and `rust_silicon_shield` carry zero third-party runtime dependencies, any future upstream or toolchain advisory evaluated as non-exploitable is recorded in `docs/vex.cdx.json` with an explicit justification and linked CI scan evidence.

## Security Guarantees & Honest Boundaries

- Zero third-party Python runtime dependencies (`dependencies = []`) and zero external Cargo crates in `rust_silicon_shield`.
- Optional network checks (`osv_client`, `threat_feed`, `e03_pypi_confusion`) validate schemes, reject private/link-local/IMDS IP ranges pre-connect, disable proxy environment inheritance (`ProxyHandler({})`), and block cross-origin redirects (`max_redirects=0` by default).
- Local static scans do not grant kernel isolation against an already privileged Ring-0 compromise; see `README.md` (`Detection boundaries`) and `docs/THREAT_MODEL_CIRCUIT.md` for documented limits.
