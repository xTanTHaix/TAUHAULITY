# Contributing to TAUHAULITY

Thank you for helping strengthen `TAUHAULITY`. All contributions are welcome via GitHub Issues and Pull Requests under the repository's **MIT** license (`LICENSE`).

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
python -S -c "import tauhaulity, tauhaulity.br, tauhaulity.circuit, tauhaulity.bridge, tauhaulity.defense, tauhaulity.mcp"

# 3. Full test suite and release artifact check
python -m pytest
python scripts/build_release.py
python scripts/make_demo.py --check
```

## Reporting Issues & Security Bugs

- **General bugs & feature requests:** Open an issue at <https://github.com/xTanTHaix/TAUHAULITY/issues>.
- **Security vulnerabilities:** Follow [SECURITY.md](SECURITY.md) and submit privately via <https://github.com/xTanTHaix/TAUHAULITY/security/advisories/new>.
