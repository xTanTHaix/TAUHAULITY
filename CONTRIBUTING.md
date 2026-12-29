# Contributing to TAUHAULITY

Thank you for your interest in `TAUHAULITY`. This project is distributed under the **MIT** license (`LICENSES/MIT.txt`; `rust_silicon_shield/` is dual-licensed `Apache-2.0 OR MIT` via `LICENSES/Apache-2.0.txt` and `REUSE.toml`).

## Pull Request Policy (Approved Contributors Only)

To maintain strict security review standards and release discipline, **direct Pull Requests are restricted to approved contributors and repository collaborators**. Unsolicited external Pull Requests are closed by default.

Everyone is welcome to use, install, fork, and adapt `TAUHAULITY` under the terms of its open-source licenses:

- **Install from PyPI:** Run `pip install tauhaulity` (or use the signed `.pyz` zipapp, platform wheels, and GHCR container image published on [GitHub Releases](https://github.com/xTanTHaix/TAUHAULITY/releases)).
- **Fork and modify freely:** Fork this repository to inspect the code, customize it for your own needs, apply local modifications, or distribute your own version in accordance with the `MIT` / `Apache-2.0 OR MIT` license terms.
- **Discuss or request contributor status:** Use GitHub Issues to report bugs, share feedback, or request approval to contribute directly.

Approved contributors and collaborators must follow the requirements below.

## Requirements for Acceptable Contributions

1. **Zero Third-Party Runtime Dependencies:**
   - Python source under `tauhaulity/` and `scripts/` MUST use only the CPython `>=3.12` standard library (`dependencies = []` in `pyproject.toml`).
   - Rust code under `rust_silicon_shield/` MUST remain zero-crate (Rust standard library only in `Cargo.toml`).
2. **Pure English / Latin-Script Source & Docs:**
   - Code, identifiers, docstrings, comments, tests, and documentation (`.py`, `.md`, `.txt`, `.toml`) MUST use Latin-script English (enforced by `tests/test_scenarios.py::test_sources_and_docs_are_latin_script_only`).
3. **Mandatory Testing Policy (`test_policy`):**
   - Any major new feature, security boundary, or bugfix **MUST** include automated tests (positive, negative, and boundary/adversarial cases) under `tests/` (or Rust `#[test]` cases under `rust_silicon_shield/src/`) before merging.
   - Regression fixes must reproduce the defect and assert fail-closed behavior.
4. **Zero Placeholders & Static Safety:**
   - No stubs (`TODO`, `FIXME`, `NotImplementedError`, silent `except Exception: pass`, or non-CSPRNG `random` in security primitives).
   - Security-sensitive checks must pass both native/ctypes and pure-Python fallback verification where applicable.

## Local Verification Checklist Before Opening a PR

```console
# 1. Static checks (ruff S/F + Rust clippy/fmt)
python -m ruff check --select S,F tauhaulity scripts tests
cd rust_silicon_shield && cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test

# 2. Isolated zero-dependency stdlib import check
python -S -c "import tauhaulity, tauhaulity.br, tauhaulity.circuit, tauhaulity.bridge, tauhaulity.defense, tauhaulity.mcp, tauhaulity.realtime"

# 3. Full test suite and release artifact check
python -m pytest
python scripts/build_release.py
python scripts/make_demo.py --check
```

## Dependency Selection, Acquisition, and Tracking Policy

1. **Runtime Dependencies (Zero-Dependency Invariant):**
   - `tauhaulity` (`pyproject.toml` `dependencies = []`) and `rust_silicon_shield` (empty `[dependencies]` in `Cargo.toml`) accept **no third-party runtime dependencies**. Any proposal to add a runtime dependency requires an explicit architectural RFC and maintainer approval in a public Issue/PR.
2. **CI and Tooling Dependencies (Hash-Pinned):**
   - Every Python development, lint, test, and compliance tool installed in GitHub Actions is declared in a dedicated `.github/requirements-*.txt` file with exact version pins and verified PyPI SHA-256 digests (`pip install --require-hashes`).
   - Non-Python CI tooling such as `cargo-audit` is installed via `cargo install --locked` (not a hashed PyPI requirements file).
   - Every GitHub Action is pinned to a full 40-character commit SHA.
3. **Automated Tracking & Acquisition:**
   - **Dependabot** (`.github/dependabot.yml`) tracks updates to pinned `github-actions` weekly (grouped version parity is required for multi-action suites such as `github/codeql-action`). Hash-pinned `.github/requirements-*.txt` files are updated manually via PR review with verified PyPI SHA-256 digests.
   - **OSV Scanner** (`.github/workflows/osv.yml`), **Trivy** (`.github/workflows/security.yml`), and **`cargo audit`** scan on `push`, `pull_request`, and manual `workflow_dispatch`.
   - **CycloneDX 1.5 SBOM** (`sbom.cdx.json`) is generated deterministically by `scripts/generate_sbom.py`, attached to every GitHub Release, and attested via `actions/attest-sbom`.

## Developer Certificate of Origin (DCO)

All contributors must certify that they have the right to submit their work under the repository's MIT license by signing off every commit using the **Developer Certificate of Origin (DCO 1.1)** (`https://developercertificate.org/`):

```console
git commit -s -m "feat: describe your change"
```

This adds a `Signed-off-by: Your Name <you@example.com>` trailer to each commit message. Contributions must also adhere to [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and the decision-making process in [GOVERNANCE.md](GOVERNANCE.md).

## Reporting Issues & Security Bugs

- **General bugs & feature requests:** Open an issue at <https://github.com/xTanTHaix/TAUHAULITY/issues>.
- **Security vulnerabilities:** Follow [SECURITY.md](SECURITY.md) and submit privately via <https://github.com/xTanTHaix/TAUHAULITY/security/advisories/new>.
