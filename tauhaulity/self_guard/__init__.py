"""Fail-closed self-integrity verification package for TAUHAULITY.

Combines four independent verification layers:
1. Canonical dual-hash (SHA-512 + BLAKE2b-512) self-manifest verification
   with tiered fail-closed semantics (sealed packages and strict mode fail
   closed; unsealed dev checkouts report ``DEV_UNSEALED``).
2. Live bytecode, symbol ownership, cross-module binding, and C stdlib
   primitive integrity auditing against freshly compiled source.
3. Always-on in-memory adversarial negative controls across SSRF, verdict
   escalation, circuit downgrade policy, MCP hooks, filesystem containment,
   and secret pattern detection.
4. Optional out-of-process ``python -I -S`` isolated probe to defeat
   in-process monkey-patching of hashing or file I/O.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tauhaulity.self_guard.bytecode_audit import audit_live_bytecode
from tauhaulity.self_guard.isolated_probe import run_isolated_self_probe
from tauhaulity.self_guard.manifest import (
    MANIFEST_ENV_VAR,
    MANIFEST_FILENAME,
    MANIFEST_SCHEMA_VERSION,
    build_canonical_manifest,
    collect_package_files,
    verify_manifest_payload,
    verify_package_manifest,
)
from tauhaulity.self_guard.negative_control import run_negative_controls

VERDICT_VERIFIED: Final[str] = "VERIFIED"
VERDICT_DEV_UNSEALED: Final[str] = "DEV_UNSEALED"
VERDICT_SELF_COMPROMISED: Final[str] = "SELF_COMPROMISED"
EXIT_SELF_COMPROMISED: Final[int] = 5

_MANIFEST_CACHE_TTL_SECONDS: Final[float] = 5.0
_MANIFEST_CACHE_LOCK: Final[threading.Lock] = threading.Lock()
# Cached tuple: (expiry_monotonic, env_raw, env_stat_sig, manifest_mode, manifest_digest)
_manifest_cache: tuple[float, str, tuple[int, int] | None, str, str] | None = None

__all__ = [
    "EXIT_SELF_COMPROMISED",
    "MANIFEST_ENV_VAR",
    "MANIFEST_FILENAME",
    "MANIFEST_SCHEMA_VERSION",
    "VERDICT_DEV_UNSEALED",
    "VERDICT_SELF_COMPROMISED",
    "VERDICT_VERIFIED",
    "SelfIntegrityError",
    "SelfIntegrityReport",
    "audit_live_bytecode",
    "build_canonical_manifest",
    "collect_package_files",
    "enforce_self_integrity",
    "run_isolated_self_probe",
    "run_negative_controls",
    "verify_manifest_payload",
    "verify_package_manifest",
    "verify_self_integrity",
]


@dataclass(frozen=True, slots=True)
class SelfIntegrityReport:
    """Immutable structured result of a TAUHAULITY self-integrity check.

    Attributes:
        ok: True only when every enabled verification layer passed.
        verdict: One of ``VERIFIED``, ``DEV_UNSEALED``, or ``SELF_COMPROMISED``.
        manifest_mode: One of ``sealed``, ``dev-unsealed``, ``missing-strict``,
            or ``tampered``.
        manifest_digest: SHA-512 hex digest of the active manifest bytes, or empty
            string when running unsealed.
        checks: Tuple of ``(check_name, passed, detail)`` rows.
        failures: Tuple of human-readable failure descriptions.
        isolated_probe_ran: True when the ``python -I -S`` child probe executed.
    """

    ok: bool
    verdict: str
    manifest_mode: str
    manifest_digest: str
    checks: tuple[tuple[str, bool, str], ...]
    failures: tuple[str, ...]
    isolated_probe_ran: bool = False

    def to_dict(self) -> dict[str, object]:
        """Serialize this report into a JSON-compatible dictionary."""

        return {
            "ok": self.ok,
            "verdict": self.verdict,
            "manifest_mode": self.manifest_mode,
            "manifest_digest": self.manifest_digest,
            "checks": [
                {"name": name, "ok": passed, "detail": detail}
                for name, passed, detail in self.checks
            ],
            "failures": list(self.failures),
            "isolated_probe_ran": self.isolated_probe_ran,
        }


class SelfIntegrityError(RuntimeError):
    """Fail-closed exception raised whenever TAUHAULITY detects self-tampering.

    Attributes:
        report: The failing ``SelfIntegrityReport`` with every failure detail.
        verdict: Always ``"SELF_COMPROMISED"``.
        exit_code: Process exit code ``5`` reserved for self-integrity failures.
    """

    def __init__(self, report: SelfIntegrityReport) -> None:
        self.report: SelfIntegrityReport = report
        self.verdict: str = VERDICT_SELF_COMPROMISED
        self.exit_code: int = EXIT_SELF_COMPROMISED
        detail = "; ".join(report.failures) if report.failures else "self-integrity check failed"
        super().__init__(f"{VERDICT_SELF_COMPROMISED}: {detail}")


def _manifest_env_stat_signature(env_raw: str) -> tuple[int, int] | None:
    """Return ``(st_mtime_ns, st_size)`` for an explicit manifest path, or None."""

    if not env_raw:
        return None
    try:
        st = Path(env_raw).expanduser().stat()
    except OSError:
        return (-1, -1)
    return (st.st_mtime_ns, st.st_size)


def verify_self_integrity(
    *,
    strict: bool = False,
    run_isolated_probe: bool = False,
    lightweight: bool = False,
) -> SelfIntegrityReport:
    """Run all configured self-integrity verification layers without raising.

    Parameters:
        strict: Require a verified sealed manifest even in a source checkout.
        run_isolated_probe: Also spawn a ``python -I -S`` child process to
            independently hash the package tree or archive.
        lightweight: Keep repeated per-request checks low-latency via bounded-TTL
            disk manifest caching (when ``strict=False``) while always enforcing
            live bytecode and negative-control checks on every call.

    Returns:
        An immutable ``SelfIntegrityReport`` describing every check and failure.
    """

    global _manifest_cache

    checks: list[tuple[str, bool, str]] = []
    failures: list[str] = []

    env_raw = os.environ.get(MANIFEST_ENV_VAR, "").strip()
    env_stat = _manifest_env_stat_signature(env_raw)
    use_cache = lightweight and not strict
    cached_hit = False
    manifest_ok = False
    manifest_mode = "tampered"
    manifest_digest = ""
    manifest_failures: list[str] = []

    if use_cache:
        now = time.monotonic()
        with _MANIFEST_CACHE_LOCK:
            cached = _manifest_cache
            if (
                cached is not None
                and now < cached[0]
                and cached[1] == env_raw
                and cached[2] == env_stat
                and cached[3] in ("sealed", "dev-unsealed")
            ):
                manifest_ok = True
                manifest_mode = cached[3]
                manifest_digest = cached[4]
                cached_hit = True

    if not cached_hit:
        manifest_ok, manifest_mode, manifest_digest, manifest_failures = verify_package_manifest(
            strict=strict
        )
        if manifest_ok and manifest_mode in ("sealed", "dev-unsealed"):
            if use_cache:
                with _MANIFEST_CACHE_LOCK:
                    _manifest_cache = (
                        time.monotonic() + _MANIFEST_CACHE_TTL_SECONDS,
                        env_raw,
                        env_stat,
                        manifest_mode,
                        manifest_digest,
                    )
        else:
            with _MANIFEST_CACHE_LOCK:
                _manifest_cache = None

    if manifest_ok:
        manifest_detail = (
            f"sealed manifest verified ({manifest_digest[:16]}...)"
            if manifest_mode == "sealed"
            else "dev-unsealed checkout (no embedded manifest; strict mode off)"
        )
    else:
        manifest_detail = "; ".join(manifest_failures) if manifest_failures else manifest_mode
        failures.extend(manifest_failures)
    checks.append(("manifest", manifest_ok, manifest_detail))

    bytecode_ok, bytecode_failures, checked_symbols = audit_live_bytecode()
    if bytecode_ok:
        bytecode_detail = f"{checked_symbols} loaded critical symbol(s) match source bytecode"
    else:
        bytecode_detail = "; ".join(bytecode_failures)
        failures.extend(bytecode_failures)
    checks.append(("bytecode_audit", bytecode_ok, bytecode_detail))

    controls_ok, control_failures = run_negative_controls()
    if controls_ok:
        controls_detail = "all 5 adversarial negative controls enforced"
    else:
        controls_detail = "; ".join(control_failures)
        failures.extend(control_failures)
    checks.append(("negative_controls", controls_ok, controls_detail))

    probe_ran = False
    if run_isolated_probe:
        probe_ran = True
        probe_ok, probe_failures, probe_digest = run_isolated_self_probe()
        if probe_ok:
            probe_detail = f"isolated -I -S probe matched host tree ({probe_digest[:16]}...)"
        else:
            probe_detail = "; ".join(probe_failures)
            failures.extend(probe_failures)
        checks.append(("isolated_probe", probe_ok, probe_detail))

    all_ok = len(failures) == 0 and all(item[1] for item in checks)
    if not all_ok:
        verdict = VERDICT_SELF_COMPROMISED
    elif manifest_mode == "sealed":
        verdict = VERDICT_VERIFIED
    else:
        verdict = VERDICT_DEV_UNSEALED

    return SelfIntegrityReport(
        ok=all_ok,
        verdict=verdict,
        manifest_mode=manifest_mode,
        manifest_digest=manifest_digest,
        checks=tuple(checks),
        failures=tuple(failures),
        isolated_probe_ran=probe_ran,
    )


def enforce_self_integrity(
    *,
    strict: bool = False,
    run_isolated_probe: bool = False,
    lightweight: bool = False,
) -> SelfIntegrityReport:
    """Verify TAUHAULITY self-integrity and fail closed with ``SelfIntegrityError``.

    Parameters:
        strict: Require a verified sealed manifest even in a source checkout.
        run_isolated_probe: Also spawn an isolated ``python -I -S`` child probe.
        lightweight: Use lightweight verification for repeated request handlers.

    Returns:
        The verified ``SelfIntegrityReport`` when all checks succeed.

    Raises:
        SelfIntegrityError: Immediately when any verification layer fails.
    """

    report = verify_self_integrity(
        strict=strict,
        run_isolated_probe=run_isolated_probe,
        lightweight=lightweight,
    )
    if not report.ok:
        raise SelfIntegrityError(report)
    return report
