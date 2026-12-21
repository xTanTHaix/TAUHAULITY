# Project Governance and Continuity

This document defines the governance model, key roles and responsibilities,
decision-making process, and operational access continuity plan for
**TAUHAULITY** (`https://github.com/xTanTHaix/TAUHAULITY`).

## 1. Governance Model

TAUHAULITY follows a transparent **Lead Maintainer (BDFL) with Peer Review**
model:

- All technical proposals, bug reports, and feature requests are tracked
  publicly in GitHub Issues and Pull Requests.
- Changes to `main` are submitted via Pull Requests and validated by automated
  CI, security linting, Rust sanitizers (Miri and AddressSanitizer),
  ClusterFuzzLite, CodeQL, and OSV Scanner before merging.
- Security-sensitive decisions follow a strict **fail-closed, zero-runtime-dependency**
  engineering principle documented in `CONTRIBUTING.md`, `SECURITY.md`, and
  `docs/ASSURANCE_CASE.md`.
- Disagreements on design or priority are resolved publicly in the relevant
  Issue or Pull Request thread; the Lead Maintainer makes final binding
  decisions when consensus is not reached.

## 2. Roles and Responsibilities

| Role | GitHub Handle | Permissions | Responsibilities |
| --- | --- | --- | --- |
| **Lead Maintainer & Project Owner** | `@xTanTHaix` | Repository Admin | Architectural direction, security policy ownership, release authorization, final PR merge decisions, and Code of Conduct enforcement. |
| **Backup Maintainer & Review Collaborator** | `@Juang-Hyper` | Repository Write Collaborator | Code and security review on Pull Requests, CI/sanitizer triage, release continuity, and emergency issue/PR response during Lead Maintainer unavailability. |
| **Contributors** | Community | Fork / PR / Issues | Reporting bugs, proposing enhancements, submitting tested Pull Requests with DCO sign-off (`Signed-off-by`). |

## 3. Access Continuity Plan (7-Day SLA)

To prevent single-account operational lockouts and ensure that Issues, Pull
Requests, security patches, and releases can continue within **one week (7 days)**
if the Lead Maintainer becomes temporarily unavailable:

1. **Active Repository Collaborator Access:** `@Juang-Hyper` holds active
   collaborator write access on `xTanTHaix/TAUHAULITY`, enabling branch
   management, Pull Request review and merging, issue triage, Git tag creation,
   and GitHub Release publication without requiring intervention from
   `@xTanTHaix`.
2. **Automated Keyless Release Pipeline:** Official release artifacts (`.whl`,
   `.pyz`, CycloneDX 1.5 SBOM, `SHA256SUMS`, and Sigstore SLSA Build
   Provenance attestations) are built and attested automatically by GitHub
   Actions OIDC (`.github/workflows/release-attestation.yml`) with zero
   long-lived personal release signing secrets required.
3. **Contingency Escalation:** If `@xTanTHaix` becomes unavailable during an
   active security advisory or critical regression, `@Juang-Hyper` is
   authorized immediately (and within the 7-day continuity window) to triage
   issues, merge verified hotfix Pull Requests, cut a patch release tag, and
   coordinate security advisory publication.

## 4. Becoming a Maintainer

Contributors who demonstrate sustained high-quality contributions, adherence to
the zero-dependency and fail-closed security invariants, and constructive
adherence to `CODE_OF_CONDUCT.md` may be invited by the Lead Maintainer to join
as a Repository Collaborator.

### Pre-Grant Collaborator Security Review Checklist

Before granting `Write` or `Admin` permissions to any new collaborator, the
Lead Maintainer MUST complete and verify:

1. **Identity & MFA Verification:** Confirm the candidate's GitHub account has
   multi-factor authentication (2FA) enabled and a verifiable public commit/PR
   history.
2. **Track Record & DCO Compliance:** Review at least three prior merged
   contributions for adherence to zero-dependency rules, DCO 1.1
   (`Signed-off-by`), and fail-closed security testing.
3. **Least-Privilege Scoping:** Grant only the minimum repository permission
   required (`Triage` before `Write`; `Admin` reserved for continuity owners)
   and record the member in Section 2 (`Roles and Responsibilities`) via PR.
4. **Periodic Access Review:** Re-audit collaborator permissions every 180 days
   and revoke inactive or elevated access immediately when a role ends.

## 5. Related Documents

- [CONTRIBUTING.md](CONTRIBUTING.md) -- Contribution standards, DCO, and mandatory testing policy.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) -- Community behavior standards and enforcement.
- [SECURITY.md](SECURITY.md) -- Supported versions, private vulnerability reporting, and response SLA.
- [ROADMAP.md](ROADMAP.md) -- Planned 12-month public engineering milestones and non-goals.
- [docs/ASSURANCE_CASE.md](docs/ASSURANCE_CASE.md) -- Security assurance argument and CWE mitigations.
