# TAUHAULITY Public Roadmap

**Planning Horizon:** 2026-12 through 2027-12 (12 months)
**Current Stable Release:** `v0.6.0`

This document outlines the planned public engineering work for TAUHAULITY over
the next 12 months, as well as capabilities that are explicitly out of scope.
Concrete timelines may adjust based on security advisories and community
feedback.

## 1. Planned Work (Next 12 Months)

### Q1 2027 -- Supply-Chain Hardening & Verification Maturity (`v0.6.x`)
- Maintain bit-for-bit reproducible wheel, `.pyz`, and CycloneDX 1.5 SBOM
  builds across CPython 3.12 through 3.15 (including free-threaded builds).
- Sustain >= 80% statement test coverage across `tauhaulity/` with automated CI
  coverage reporting and regression tests for every resolved defect.
- Expand ClusterFuzzLite and Rust sanitizer (Miri / ASan) fuzzing corpora for
  parser, envelope framing, and offline bundle verification paths.
- Keep all GitHub Actions, Docker base images, and CI toolchains strictly
  pinned by cryptographic SHA-256 digests.

### Q2 2027 -- Native Engine & Cross-Platform Ergonomics (`v0.7.0`)
- Expand prebuilt native `rust_silicon_shield` build instructions and CI
  verification coverage for Linux x86_64/arm64 and Windows x86_64 while keeping
  the pure-Python fallback 100% parity-tested.
- Add reproducible performance benchmark regression tracking for Rust vs.
  ctypes vs. pure-Python engine tiers.
- Improve CLI ergonomics (`--profile quick|strict|ci`, SARIF export polish, and
  structured JSON schema stability guarantees).

### Q3 2027 -- Offline Threat Intelligence & Policy Workflows (`v0.8.0`)
- Enhance `tauhaulity pack` offline verification workflows for air-gapped CI
  runners and developer workstations.
- Expand declarative policy schema validation and sign-off dossier diffing so
  teams can track risk score deltas cleanly across Pull Requests.
- Publish signed Git release tags (SSH/GPG) alongside Sigstore SLSA provenance
  and SBOM attestations.

### Q4 2027 -- OpenSSF Gold & Long-Term Stability (`v1.0.0` Prep)
- Freeze stable public Python API, CLI flags, dossier JSON schema v2, and exit
  codes ahead of a `1.0.0` release candidate.
- Complete full branch-coverage verification and independent security review
  readiness aligned with OpenSSF Best Practices Gold criteria.

## 2. Explicit Non-Goals (What TAUHAULITY Will Not Do)

- **No Third-Party Runtime Dependencies:** `pyproject.toml` (`dependencies = []`)
  and `rust_silicon_shield/Cargo.toml` (`[dependencies]` empty) will remain
  strictly zero-dependency at runtime.
- **No Telemetry or Background Phone-Home:** TAUHAULITY will never collect
  usage analytics, crash telemetry, or undocumented outbound network beacons.
- **Not a Kernel / Ring-0 EDR:** TAUHAULITY operates in user space as a daily
  developer utility and containment shield; it does not install kernel drivers
  or claim protection against an already compromised Ring-0 kernel.
- **Explicit Remediation Boundaries:** Destructive cleanup (`tauhaulity rm`) and
  quarantine actions remain explicit and logged. `tauhaulity rm` captures
  readable files into the undo net before removal (`tauhaulity undo`);
  quarantined artifacts are restored via `tauhaulity quarantine restore --id <ID>`
  (not `tauhaulity undo`). Ephemeral CI scans (`tauhaulity ci`) intentionally
  clean temporary `.tauhaulity` scan directories when completing a pipeline run.
