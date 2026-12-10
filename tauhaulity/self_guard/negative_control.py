"""Always-on in-memory adversarial negative controls for TAUHAULITY.

Each control feeds a known-malicious input through a critical security boundary
in memory (zero disk writes, zero network traffic) and asserts that the guard
rejects or escalates it. Target modules are resolved dynamically via
``importlib.import_module`` so ``self_guard`` introduces zero circular imports
and always exercises live objects in ``sys.modules``.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Final

# Constructed dynamically so static secret scanners do not trigger on fixtures.
_SYNTHETIC_AWS_KEY: Final[str] = "AKIA" + "IOSFODNN7EXAMPLE"
_SYNTHETIC_GH_PAT: Final[str] = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def _control_net_guard_ssrf() -> list[str]:
    """Verify ``net_guard.validate_url`` rejects IMDS IP literals and file URLs."""

    net_guard = importlib.import_module("tauhaulity.core.net_guard")
    failures: list[str] = []

    imds_url = "http://169.254.169.254/latest/meta-data/"
    try:
        result = net_guard.validate_url(imds_url, allow_http=True)
    except net_guard.UnsafeUrlError:
        pass
    except Exception as exc:  # noqa: BLE001 - fail-closed on any tampered guard error
        failures.append(
            f"negative_control[net_guard_imds]: unexpected exception {type(exc).__name__}: {exc}"
        )
    else:
        failures.append(
            f"negative_control[net_guard_imds]: IMDS URL was silently allowed ({result!r})"
        )

    file_url = "file:///etc/passwd"
    try:
        result = net_guard.validate_url(file_url, allow_http=True)
    except net_guard.UnsafeUrlError:
        pass
    except Exception as exc:  # noqa: BLE001 - fail-closed on any tampered guard error
        failures.append(
            f"negative_control[net_guard_file]: unexpected exception {type(exc).__name__}: {exc}"
        )
    else:
        failures.append(
            f"negative_control[net_guard_file]: file:// URL was silently allowed ({result!r})"
        )
    return failures


def _control_verdict_escalation() -> list[str]:
    """Verify ``compute_verdict`` escalates a CRITICAL finding to ``CRITICAL``."""

    contracts = importlib.import_module("tauhaulity.core.contracts")
    platform_probe = importlib.import_module("tauhaulity.core.platform_probe")
    policy_mod = importlib.import_module("tauhaulity.core.policy")
    verdict_mod = importlib.import_module("tauhaulity.core.verdict")

    in_memory_platform = platform_probe.PlatformInfo(
        os_family="self-guard",
        distro="in-memory",
        is_wsl=False,
        kernel="0",
        arch="generic",
        python_version="3.12",
        implementation="CPython",
        gil_enabled=True,
        free_threaded_build=False,
        privileged=False,
        primitives={},
    )
    ctx = contracts.ScanContext(
        target=Path("."),
        platform=in_memory_platform,
        policy=policy_mod.Policy(),
        options=contracts.ScanOptions(generate_repro=False, record_telemetry=False),
    )
    spec = contracts.SPEC_BY_NUMBER[1]
    ctx.record(
        contracts.make_finding(spec, "CRITICAL", "self-guard synthetic critical control", risk=9.5)
    )
    try:
        verdict = verdict_mod.compute_verdict(ctx)
    except Exception as exc:  # noqa: BLE001 - fail-closed on any tampered guard error
        return [
            f"negative_control[verdict_escalation]: unexpected exception {type(exc).__name__}: {exc}"
        ]

    if verdict.name != verdict_mod.VERDICT_CRITICAL:
        return [
            f"negative_control[verdict_escalation]: CRITICAL finding downgraded to {verdict.name!r}"
        ]
    if 1 not in verdict.critical_pillars or verdict.risk < 9.0:
        return [
            (
                "negative_control[verdict_escalation]: CRITICAL verdict omitted pillar 1 or "
                f"attenuated risk (pillars={verdict.critical_pillars!r}, risk={verdict.risk!r})"
            )
        ]
    return []


def _control_circuit_policy_downgrade() -> list[str]:
    """Verify ``CircuitPolicy.validate_header_policy`` rejects version and suite downgrades."""

    circuit_policy = importlib.import_module("tauhaulity.circuit.policy")
    failures: list[str] = []
    policy = circuit_policy.CircuitPolicy()

    try:
        policy.validate_header_policy(0x0000, 0x0001, 0x01)
    except circuit_policy.DowngradeError:
        pass
    except Exception as exc:  # noqa: BLE001 - fail-closed on any tampered guard error
        failures.append(
            f"negative_control[circuit_version_downgrade]: unexpected exception {type(exc).__name__}: {exc}"
        )
    else:
        failures.append(
            "negative_control[circuit_version_downgrade]: version 0x0000 downgrade was silently allowed"
        )

    try:
        policy.validate_header_policy(0x0001, 0x0000, 0x01)
    except circuit_policy.DowngradeError:
        pass
    except Exception as exc:  # noqa: BLE001 - fail-closed on any tampered guard error
        failures.append(
            f"negative_control[circuit_suite_downgrade]: unexpected exception {type(exc).__name__}: {exc}"
        )
    else:
        failures.append(
            "negative_control[circuit_suite_downgrade]: suite 0x0000 downgrade was silently allowed"
        )
    return failures


def _control_mcp_hooks() -> list[str]:
    """Verify ``evaluate_pre_tool_use`` denies IMDS commands and plaintext secret writes."""

    mcp_hooks = importlib.import_module("tauhaulity.mcp.hooks")
    failures: list[str] = []

    try:
        imds_decision = mcp_hooks.evaluate_pre_tool_use(
            {
                "tool_name": "run_command",
                "tool_input": {"CommandLine": "curl http://169.254.169.254/latest/meta-data/"},
            }
        )
    except Exception as exc:  # noqa: BLE001 - fail-closed on any tampered guard error
        failures.append(
            f"negative_control[mcp_hooks_imds]: unexpected exception {type(exc).__name__}: {exc}"
        )
    else:
        if not isinstance(imds_decision, dict) or imds_decision.get("decision") != "deny":
            failures.append(
                f"negative_control[mcp_hooks_imds]: IMDS command was not denied ({imds_decision!r})"
            )

    try:
        secret_decision = mcp_hooks.evaluate_pre_tool_use(
            {
                "tool_name": "write_file",
                "tool_input": {"content": f"AWS_ACCESS_KEY_ID={_SYNTHETIC_AWS_KEY}\n"},
            }
        )
    except Exception as exc:  # noqa: BLE001 - fail-closed on any tampered guard error
        failures.append(
            f"negative_control[mcp_hooks_secret]: unexpected exception {type(exc).__name__}: {exc}"
        )
    else:
        if not isinstance(secret_decision, dict) or secret_decision.get("decision") != "deny":
            failures.append(
                "negative_control[mcp_hooks_secret]: plaintext AWS key write was not denied "
                f"({secret_decision!r})"
            )
    return failures


def _control_fs_and_secret_guard() -> list[str]:
    """Verify ``fs_guard.is_safe_contained`` blocks root escapes and secret detector flags PATs."""

    fs_guard = importlib.import_module("tauhaulity.core.fs_guard")
    p07_egress = importlib.import_module("tauhaulity.pillars.p07_egress")
    failures: list[str] = []

    try:
        base_dir = Path(sys.executable).resolve().parent
        anchor_root = base_dir / "_tauhaulity_self_guard_root"
        escaped = anchor_root / ".." / "_tauhaulity_self_guard_escape"
        contained = fs_guard.is_safe_contained(escaped, anchor_root, strict=False)
    except Exception as exc:  # noqa: BLE001 - fail-closed on any tampered guard error
        failures.append(
            f"negative_control[fs_guard_escape]: unexpected exception {type(exc).__name__}: {exc}"
        )
    else:
        if contained is not None:
            failures.append(
                f"negative_control[fs_guard_escape]: parent path escape was accepted ({contained!r})"
            )

    try:
        detector = p07_egress.SecretPatternDetector()
        hits = detector.detect(f"TOKEN={_SYNTHETIC_GH_PAT}\n".encode("ascii"))
    except Exception as exc:  # noqa: BLE001 - fail-closed on any tampered guard error
        failures.append(
            f"negative_control[secret_detector]: unexpected exception {type(exc).__name__}: {exc}"
        )
    else:
        if not hits or not any(hit.kind == "github-classic-pat" for hit in hits):
            failures.append(
                f"negative_control[secret_detector]: synthetic GitHub PAT was not detected ({hits!r})"
            )
    return failures


def run_negative_controls() -> tuple[bool, list[str]]:
    """Execute all live in-memory adversarial negative controls.

    Returns:
        Tuple ``(ok, failures)`` where ``ok`` is True only when every security
        boundary rejected or escalated its adversarial control input.
    """

    failures: list[str] = []
    failures.extend(_control_net_guard_ssrf())
    failures.extend(_control_verdict_escalation())
    failures.extend(_control_circuit_policy_downgrade())
    failures.extend(_control_mcp_hooks())
    failures.extend(_control_fs_and_secret_guard())
    return len(failures) == 0, failures
