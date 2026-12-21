"""Interactive step-by-step guided remediation for TAUHAULITY.

Discovers concrete, reversible remediation actions and applies them only after
explicit per-action operator confirmation (``[y] apply / [n] skip / [a] abort``):

1. Tampered or unsigned control-plane state files (``policy.json``,
   ``allowlist.json``, ``suppressions.json``) -- re-seals clean fail-closed
   defaults only after explicit confirmation, never silently trusting tampered
   contents or overwriting symlinks.
2. Missing or outdated git pre-commit credential gate when a git repository is
   present -- installs via ``hook_installer.install_hook``.
3. Quarantine-eligible malicious artifacts (``pickle_unsafe``,
   ``pickle_malformed``, ``pyc_mismatch``, ``pyc_invalid``,
   ``install_time_execution``) -- moves out of the load path via
   ``QuarantineStore.quarantine``.
4. Stale suppressions (``STALE_SUPPRESSION``) -- prints exact runnable commands
   and refreshes only when the operator supplies an explicit non-empty reason.
5. Wildcard development port listeners detected via ``port_sweeper`` -- reports
   endpoint/PID and requires an extra ``YES`` confirmation before calling
   ``free_port`` (never auto-kills).

``--dry-run`` prints every planned action with zero filesystem or process
mutations. Non-TTY sessions refuse to apply automatically and emit runnable
CLI commands without blocking on input.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Final, Literal, TextIO

from tauhaulity.core.fs_guard import safe_resolve_dir
from tauhaulity.core.policy import Policy, PolicyError, policy_path
from tauhaulity.core.state_seal import (
    ALLOWLIST_STORE_NAME,
    POLICY_STORE_NAME,
    SUPPRESS_STORE_NAME,
    StateSealError,
    verify_state_file,
    write_sealed_json,
)
from tauhaulity.pillars.p09_ports import EXPOSURE_PORTS, _WILDCARD_ADDRESSES
from tauhaulity.tools.allowlist import (
    BASELINE_VERSION,
    GENERATOR as ALLOWLIST_GENERATOR,
    baseline_path,
)
from tauhaulity.tools.artifact_scan import scan_source_tree
from tauhaulity.tools.git_sentinel import git_dir
from tauhaulity.tools.hook_installer import HookError, hook_status, install_hook, render_hook_script
from tauhaulity.tools.port_sweeper import free_port, list_listening
from tauhaulity.tools.quarantine import ELIGIBLE_KINDS, QuarantineError, QuarantineStore
from tauhaulity.tools.suppress import (
    DEFAULT_TTL_DAYS,
    GENERATOR as SUPPRESS_GENERATOR,
    STALE_SUPPRESSION_CODE,
    SUPPRESS_VERSION,
    FindingKey,
    SuppressionError,
    SuppressionStore,
    suppression_path,
)

FixCategory = Literal[
    "state_seal",
    "git_hook",
    "quarantine",
    "stale_suppression",
    "wildcard_port",
]
PromptFn = Callable[[str], str]

EXIT_OK: Final[int] = 0
EXIT_PENDING: Final[int] = 1
EXIT_USAGE: Final[int] = 3

_SEVERITY_RANK: Final[dict[str, int]] = {"high": 0, "medium": 1, "low": 2}
_HEX_COMMIT_REF_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]{7,64}:")
_ANSI_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:"
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b[ -/]*[@-~]"
    r"|\x1b[@-Z\\\-_=>78]"
    r"|\x1b"
    r")"
)


@dataclass(frozen=True, slots=True)
class FixAction:
    """One concrete, reversible remediation step discovered under a project.

    Attributes:
        action_id: Stable identifier within the discovered plan.
        category: Remediation family.
        severity: Severity label (``high``, ``medium``, ``low``).
        title: One-line summary of the problem.
        detail: Explanation of what applying the step will actually do.
        command_hint: Standalone CLI command reproducing or resolving the item.
        target_path: Target file path when applicable.
        store_name: Logical state-seal store name for ``state_seal`` items.
        finding_kind: Scanner finding kind for ``quarantine`` / ``stale_suppression``.
        symbol: Enclosing AST symbol for ``stale_suppression`` items.
        port: TCP port number for ``wildcard_port`` items.
        pid: Owning PID for ``wildcard_port`` items.
        local_address: Bound address string for ``wildcard_port`` items.
    """

    action_id: str
    category: FixCategory
    severity: str
    title: str
    detail: str
    command_hint: str
    target_path: str = ""
    store_name: str = ""
    finding_kind: str = ""
    symbol: str = ""
    port: int = 0
    pid: int = 0
    local_address: str = ""


@dataclass(frozen=True, slots=True)
class FixOutcome:
    """Outcome summary returned by ``run_guided_fix``.

    Attributes:
        exit_code: ``0`` when clean, dry-run, or all actions applied; ``1`` when
            actions remain skipped, refused, failed, or aborted; ``3`` on bad root.
        mode: Execution mode (``dry_run``, ``json``, ``non_tty``, ``interactive``, ``clean``).
        planned: Total discovered actions.
        applied: Actions successfully applied.
        skipped: Actions skipped by operator choice.
        failed: Actions that failed or were refused safely.
        aborted: True when operator aborted or interrupted the session.
        messages: Concise status lines recorded per action.
    """

    exit_code: int
    mode: str
    planned: int
    applied: int = 0
    skipped: int = 0
    failed: int = 0
    aborted: bool = False
    messages: tuple[str, ...] = ()


def _utc_now_iso() -> str:
    """Return current UTC timestamp in ISO 8601 format."""

    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _stream_is_tty(stream: object) -> bool:
    """Safely inspect whether a stream is an interactive terminal."""

    if stream is None:
        return False
    isatty = getattr(stream, "isatty", None)
    if not callable(isatty):
        return False
    try:
        return bool(isatty())
    except (OSError, ValueError):
        return False


def _safe_write(stream: TextIO | None, text: str) -> None:
    """Write ASCII-safe text to a stream without crashing on closed or narrow pipes."""

    if stream is None:
        return
    try:
        stream.write(text)
    except UnicodeEncodeError:
        safe_text = text.encode("ascii", errors="replace").decode("ascii")
        with contextlib.suppress(OSError, ValueError):
            stream.write(safe_text)
    except (OSError, ValueError):
        return
    with contextlib.suppress(OSError, ValueError):
        stream.flush()


def _prompt(
    question: str,
    *,
    prompt_fn: PromptFn | None,
    in_stream: TextIO | None,
    out_stream: TextIO | None,
) -> str:
    """Prompt the operator for one line, returning empty string on EOF."""

    if prompt_fn is not None:
        return prompt_fn(question)
    _safe_write(out_stream, question)
    if in_stream is None:
        return ""
    try:
        line = in_stream.readline()
    except EOFError:
        return ""
    return line.rstrip("\r\n") if isinstance(line, str) else ""


def _is_windows_os() -> bool:
    """Return True on Windows; isolated so tests never monkeypatch ``os.name``."""

    return os.name == "nt"


def _sanitize_ascii(
    value: object,
    limit: int | None = None,
    *,
    single_line: bool = True,
) -> str:
    """Strip ANSI/OSC/CSI/DCS/APC escapes and C0/DEL/C1 control characters."""

    stripped = _ANSI_ESCAPE_RE.sub("", str(value))
    if single_line:
        cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in stripped)
    else:
        cleaned = "".join(ch if ch == "\n" or 32 <= ord(ch) < 127 else " " for ch in stripped)
    if limit is not None and len(cleaned) > limit:
        return cleaned[: limit - 3] + "..." if limit > 3 else cleaned[:limit]
    return cleaned


def _quote_cli_arg(value: Path | str) -> str:
    """Sanitize and shell-quote a path argument for display command hints."""

    clean = _sanitize_ascii(value, limit=None, single_line=True)
    if not _is_windows_os():
        return shlex.quote(clean)
    return "'" + clean.replace("'", "''") + "'"


def _is_junction_safe(path: Path) -> bool:
    """Return True when ``path`` is a Windows junction, failing closed on error."""

    checker = getattr(path, "is_junction", None)
    if not callable(checker):
        return False
    try:
        return bool(checker())
    except OSError:
        return True


def _is_safe_rel_path(rel_path: str) -> bool:
    """Reject empty, NUL, absolute, drive-prefixed, traversal, or history paths."""

    if not rel_path or "\x00" in rel_path:
        return False
    normalized = str(rel_path).replace(chr(92), "/")
    if _HEX_COMMIT_REF_RE.match(normalized):
        return False
    if normalized.startswith("/") or normalized.startswith("//"):
        return False
    if (
        len(normalized) >= 2
        and normalized[1] == ":"
        and normalized[0].isascii()
        and normalized[0].isalpha()
    ):
        return False
    parts = normalized.split("/")
    if ".." in parts:
        return False
    rel_obj = Path(normalized)
    return not (rel_obj.is_absolute() or ".." in rel_obj.parts or not rel_obj.parts)


def _discover_state_seal_actions(root: Path) -> list[FixAction]:
    """Detect unsigned, corrupt, or tampered `.tauhaulity/*.json` state files."""

    actions: list[FixAction] = []
    quoted_root = _quote_cli_arg(root)
    stores = (
        (
            policy_path(root),
            POLICY_STORE_NAME,
            "Re-seal fail-closed policy.json (enforce_active=True)",
            "discards untrusted contents and writes a sealed fail-closed Policy.tampered_defaults() (enforce_active=True)",
        ),
        (
            baseline_path(root),
            ALLOWLIST_STORE_NAME,
            "Re-seal clean empty allowlist.json",
            "discards untrusted entries; re-run 'tauhaulity baseline' for intentional fixtures",
        ),
        (
            suppression_path(root),
            SUPPRESS_STORE_NAME,
            "Re-seal clean empty suppressions.json",
            "discards untrusted grants; re-review findings via 'tauhaulity review'",
        ),
    )
    for path, store_name, title, reset_note in stores:
        result = verify_state_file(path, store_name)
        if not result.is_tampered:
            continue
        safe_name = _sanitize_ascii(path.name, 120)
        safe_reason = _sanitize_ascii(result.reason, 240)
        actions.append(
            FixAction(
                action_id=f"seal:{store_name}",
                category="state_seal",
                severity="high",
                title=f"{title} ({safe_name})",
                detail=f"STATE_TAMPERED: {safe_reason}; applying {reset_note}",
                command_hint=f"tauhaulity setup {quoted_root}",
                target_path=str(path),
                store_name=store_name,
            )
        )
    return actions


def _discover_hook_action(root: Path) -> list[FixAction]:
    """Detect missing or outdated git pre-commit gate inside a git repository."""

    if git_dir(root) is None:
        return []
    installed, hook_path = hook_status(root)
    quoted_root = _quote_cli_arg(root)
    safe_hook = _sanitize_ascii(hook_path, limit=None)
    if not installed:
        return [
            FixAction(
                action_id="hook:install",
                category="git_hook",
                severity="medium",
                title="Install missing git pre-commit secret gate",
                detail=f"will install blocking pre-commit gate at {safe_hook}",
                command_hint=f"tauhaulity hook install {quoted_root}",
                target_path=str(hook_path),
            )
        ]
    try:
        current_text = hook_path.read_text(encoding="utf-8", errors="replace")
        expected_block = render_hook_script(root, block=True)
        expected_warn = render_hook_script(root, block=False)
    except OSError:
        return []
    if current_text != expected_block and current_text != expected_warn:
        return [
            FixAction(
                action_id="hook:update",
                category="git_hook",
                severity="medium",
                title="Update outdated git pre-commit secret gate",
                detail=f"installed hook at {safe_hook} differs from current template",
                command_hint=f"tauhaulity hook install {quoted_root}",
                target_path=str(hook_path),
            )
        ]
    return []


def _discover_quarantine_actions(root: Path) -> list[FixAction]:
    """Detect quarantine-eligible malicious artifact files outside `.tauhaulity`."""

    root_resolved = safe_resolve_dir(root)
    if root_resolved is None:
        return []
    try:
        state_dir = (root_resolved / ".tauhaulity").resolve()
    except OSError:
        return []
    actions: list[FixAction] = []
    report = scan_source_tree(root_resolved)
    best_by_path: dict[str, tuple[int, str, str, Path]] = {}
    for finding in report.findings:
        if not finding.quarantine_eligible or finding.kind not in ELIGIBLE_KINDS:
            continue
        if not _is_safe_rel_path(finding.rel_path):
            continue
        rel_obj = Path(str(finding.rel_path).replace(chr(92), "/"))
        candidate = root_resolved
        unsafe_link = False
        for part in rel_obj.parts:
            if part in ("", "."):
                continue
            if part == "..":
                unsafe_link = True
                break
            candidate = candidate / part
            try:
                if candidate.is_symlink() or _is_junction_safe(candidate):
                    unsafe_link = True
                    break
            except OSError:
                unsafe_link = True
                break
        if unsafe_link or candidate == root_resolved:
            continue
        try:
            resolved = candidate.resolve(strict=True)
        except (OSError, QuarantineError):
            continue
        if not resolved.is_relative_to(root_resolved):
            continue
        if resolved == state_dir or resolved.is_relative_to(state_dir):
            continue
        if not resolved.is_file():
            continue
        rank = _SEVERITY_RANK.get(finding.severity, 3)
        key = str(resolved)
        existing = best_by_path.get(key)
        if existing is None or rank < existing[0]:
            best_by_path[key] = (rank, finding.kind, finding.severity, candidate)

    quoted_root = _quote_cli_arg(root_resolved)
    for _rank, kind, severity, candidate in sorted(best_by_path.values(), key=lambda row: str(row[3])):
        rel = candidate.relative_to(root_resolved).as_posix()
        safe_rel = _sanitize_ascii(rel, limit=None)
        safe_kind = _sanitize_ascii(kind, 80)
        actions.append(
            FixAction(
                action_id=f"quarantine:{rel}",
                category="quarantine",
                severity=severity,
                title=f"Quarantine {safe_kind} artifact: {safe_rel}",
                detail=f"moves {safe_rel} into reversible .tauhaulity/quarantine store with SHA-256 verification",
                command_hint=f"tauhaulity quarantine apply {quoted_root} --all --reason \"quarantine {safe_kind}\"",
                target_path=str(candidate),
                finding_kind=kind,
            )
        )
    return actions


def _discover_stale_suppression_actions(root: Path) -> list[FixAction]:
    """Detect expired, hashless, or AST-drifted suppression entries."""

    store = SuppressionStore(root)
    _active, stale_entries = store.inspect_staleness()
    quoted_root = _quote_cli_arg(root)
    actions: list[FixAction] = []
    for stale in stale_entries:
        entry = stale.entry
        symbol_label = entry.symbol or "<module>"
        safe_rel = _sanitize_ascii(entry.rel_path, limit=None)
        safe_symbol = _sanitize_ascii(symbol_label, 120)
        safe_kind = _sanitize_ascii(entry.kind, 80)
        safe_reason = _sanitize_ascii(stale.reason, 240)
        actions.append(
            FixAction(
                action_id=f"stale:{entry.rel_path}:{entry.kind}:{symbol_label}",
                category="stale_suppression",
                severity="medium",
                title=f"Refresh or clear {STALE_SUPPRESSION_CODE}: {safe_rel} ({safe_symbol})",
                detail=f"{safe_kind}: {safe_reason}; refreshing requires an explicit reason",
                command_hint=(
                    f"tauhaulity suppress list {quoted_root}  # then 'tauhaulity suppress add {quoted_root} "
                    "--index <N> --reason \"<why>\"' or 'tauhaulity suppress reset "
                    f"{quoted_root}'"
                ),
                target_path=entry.rel_path,
                finding_kind=entry.kind,
                symbol=entry.symbol,
            )
        )
    return actions


def _discover_wildcard_port_actions(root: Path) -> list[FixAction]:
    """Detect development ports bound on wildcard interfaces without signalling."""

    try:
        entries = list_listening()
    except (OSError, RuntimeError, ValueError):
        return []
    actions: list[FixAction] = []
    seen: set[tuple[int, str, int, str]] = set()
    protected = {0, 1, os.getpid(), os.getppid()}
    for entry in entries:
        address = (getattr(entry, "local_address", "") or "").strip()
        port = int(getattr(entry, "local_port", getattr(entry, "port", 0)) or 0)
        pid = int(getattr(entry, "pid", 0) or 0)
        protocol = str(getattr(entry, "protocol", "tcp") or "tcp")
        name = str(getattr(entry, "process_name", "") or "")
        if port not in EXPOSURE_PORTS or address not in _WILDCARD_ADDRESSES:
            continue
        key = (port, protocol, pid, address)
        if key in seen:
            continue
        seen.add(key)
        safe_address = _sanitize_ascii(address, 64)
        safe_protocol = _sanitize_ascii(protocol, 16)
        # Sanitize raw process name before extracting basename so escape sequences cannot inject slashes.
        safe_name = _sanitize_ascii(Path(_sanitize_ascii(name, 200)).name, 80) if name else ""
        owner = f"PID {pid} ({safe_name})" if pid > 0 and safe_name else (f"PID {pid}" if pid > 0 else "unknown PID")
        detail = (
            f"{safe_protocol} {safe_address}:{port} held by {owner}; rebind to 127.0.0.1:{port} "
            f"or confirm termination"
        )
        if pid in protected:
            detail += " (protected process: will not be terminated)"
        actions.append(
            FixAction(
                action_id=f"port:{protocol}:{port}:{pid}",
                category="wildcard_port",
                severity="medium",
                title=f"Wildcard dev port exposed: {safe_address}:{port} ({owner})",
                detail=detail,
                command_hint=f"tauhaulity free {port} --dry-run  # inspect before 'tauhaulity free {port}'",
                port=port,
                pid=pid,
                local_address=address,
            )
        )
    return actions


def discover_fix_actions(root: Path | str = ".") -> list[FixAction]:
    """Discover all concrete guided-fix actions under ``root`` without mutating state."""

    root_path = Path(root).resolve()
    if not root_path.is_dir():
        return []
    actions: list[FixAction] = []
    actions.extend(_discover_state_seal_actions(root_path))
    actions.extend(_discover_hook_action(root_path))
    actions.extend(_discover_quarantine_actions(root_path))
    actions.extend(_discover_stale_suppression_actions(root_path))
    actions.extend(_discover_wildcard_port_actions(root_path))
    return actions


def _apply_action(
    root: Path,
    action: FixAction,
    *,
    prompt_fn: PromptFn | None,
    in_stream: TextIO | None,
    out_stream: TextIO | None,
) -> tuple[bool, str]:
    """Execute one explicitly confirmed remediation action and report honest outcome."""

    if action.category == "state_seal":
        target = Path(action.target_path)
        safe_target = _sanitize_ascii(target, limit=None)
        try:
            if action.store_name == POLICY_STORE_NAME:
                Policy.tampered_defaults().save(target)
                return True, f"re-sealed fail-closed policy (enforce_active=True) at {safe_target}"
            if action.store_name == ALLOWLIST_STORE_NAME:
                payload: dict[str, object] = {
                    "version": BASELINE_VERSION,
                    "generator": ALLOWLIST_GENERATOR,
                    "created_at": _utc_now_iso(),
                    "entries": [],
                }
                write_sealed_json(target, ALLOWLIST_STORE_NAME, payload)
                return True, f"re-sealed clean empty allowlist at {safe_target}"
            if action.store_name == SUPPRESS_STORE_NAME:
                payload = {
                    "version": SUPPRESS_VERSION,
                    "generator": SUPPRESS_GENERATOR,
                    "created_at": _utc_now_iso(),
                    "entries": [],
                }
                write_sealed_json(target, SUPPRESS_STORE_NAME, payload)
                return True, f"re-sealed clean empty suppressions at {safe_target}"
            return False, f"unknown state store: {_sanitize_ascii(action.store_name, 64)}"
        except (PolicyError, StateSealError, OSError, ValueError) as exc:
            return False, f"failed to re-seal {safe_target}: {_sanitize_ascii(exc, 240)}"

    if action.category == "git_hook":
        try:
            installed_path = install_hook(root, block=True)
            return True, f"installed blocking pre-commit gate at {_sanitize_ascii(installed_path, limit=None)}"
        except HookError as exc:
            return False, f"hook install failed: {_sanitize_ascii(exc, 240)}"

    if action.category == "quarantine":
        target = Path(action.target_path)
        safe_name = _sanitize_ascii(target.name, 160)
        safe_kind = _sanitize_ascii(action.finding_kind, 80)
        store = QuarantineStore(root)
        default_reason = f"guided-fix quarantine of {safe_kind}"
        entered = _prompt(
            f"Quarantine reason [Enter for '{default_reason}']: ",
            prompt_fn=prompt_fn,
            in_stream=in_stream,
            out_stream=out_stream,
        ).strip()
        reason = entered or default_reason
        try:
            if target.is_symlink() or _is_junction_safe(target):
                return False, f"quarantine refused: symlink or junction {safe_name}"
            resolved_target = target.resolve(strict=True)
            root_resolved = safe_resolve_dir(root)
            if root_resolved is None or not resolved_target.is_relative_to(root_resolved):
                return False, f"quarantine refused: target escapes project root {safe_name}"
            report = store.quarantine(
                [target],
                reason=reason,
                kinds={str(resolved_target): action.finding_kind},
            )
        except (QuarantineError, OSError) as exc:
            return False, f"quarantine refused: {_sanitize_ascii(exc, 240)}"
        if not report.items:
            detail = "; ".join(report.skipped) if report.skipped else report.detail
            return False, f"quarantine skipped: {_sanitize_ascii(detail, 240)}"
        return True, f"quarantined {safe_name} -> {_sanitize_ascii(report.items[0].stored_path, limit=None)}"

    if action.category == "stale_suppression":
        quoted_root = _quote_cli_arg(root)
        safe_hint = _sanitize_ascii(action.command_hint, limit=None)
        reason = _prompt(
            "Reason to re-pin this stale suppression (blank to skip): ",
            prompt_fn=prompt_fn,
            in_stream=in_stream,
            out_stream=out_stream,
        ).strip()
        if not reason:
            return False, f"skipped stale suppression refresh (no reason supplied); run: {safe_hint}"
        store = SuppressionStore(root)
        key = FindingKey(
            rel_path=action.target_path,
            kind=action.finding_kind,
            line_no=None,
            symbol=action.symbol,
        )
        try:
            added = store.add([key], reason, ttl_days=DEFAULT_TTL_DAYS)
        except SuppressionError as exc:
            return (
                False,
                f"could not refresh stale suppression: {_sanitize_ascii(exc, 240)}; "
                f"run: tauhaulity suppress reset {quoted_root}",
            )
        if added == 0:
            return (
                False,
                "no suppression entry was refreshed (already active or unmatched); "
                f"run: {safe_hint}",
            )
        _active, remaining_stale = store.inspect_staleness()
        still_stale = any(
            item.entry.rel_path == action.target_path
            and item.entry.kind == action.finding_kind
            and item.entry.symbol == action.symbol
            for item in remaining_stale
        )
        msg = f"refreshed {added} AST-pinned suppression entry(ies) (TTL {DEFAULT_TTL_DAYS}d)"
        if still_stale:
            msg += (
                "; prior stale fingerprint retained -- run "
                f"'tauhaulity suppress reset {quoted_root}' to prune old records"
            )
        return True, msg

    if action.category == "wildcard_port":
        protected = {0, 1, os.getpid(), os.getppid()}
        safe_addr = _sanitize_ascii(action.local_address, 64)
        if action.pid <= 0 or action.pid in protected:
            return False, f"refused to signal protected or unknown PID {action.pid} on port {action.port}"
        confirm = _prompt(
            f"Type YES to terminate PID {action.pid} holding {safe_addr}:{action.port}: ",
            prompt_fn=prompt_fn,
            in_stream=in_stream,
            out_stream=out_stream,
        ).strip()
        if confirm != "YES":
            return False, f"left port {action.port} untouched; rebind service to 127.0.0.1:{action.port}"
        try:
            result = free_port(
                action.port,
                dry_run=False,
                expected_pid=action.pid,
                expected_local_address=action.local_address or None,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            return False, f"failed to free port {action.port}: {_sanitize_ascii(exc, 240)}"
        return result.released, _sanitize_ascii(result.message, 240)

    return False, f"unsupported fix category: {_sanitize_ascii(action.category, 64)}"


def _render_plan(root: Path, actions: list[FixAction], *, header: str) -> str:
    """Format discovered actions with runnable commands for dry-run and non-TTY output."""

    lines = [f"{_sanitize_ascii(header, 80)} - {_sanitize_ascii(root, limit=None)} ({len(actions)} action(s))"]
    if not actions:
        lines.append("  No guided fixes needed.")
        return "\n".join(lines) + "\n"
    for idx, action in enumerate(actions, start=1):
        lines.append(f"  [{idx}] [{_sanitize_ascii(action.severity, 32).upper()}] {_sanitize_ascii(action.title, limit=None)}")
        lines.append(f"      detail : {_sanitize_ascii(action.detail, limit=None)}")
        lines.append(f"      command: {_sanitize_ascii(action.command_hint, limit=None)}")
    return "\n".join(lines) + "\n"


def run_guided_fix(
    root: Path | str = ".",
    *,
    dry_run: bool = False,
    as_json: bool = False,
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
    err_stream: TextIO | None = None,
    is_tty: bool | None = None,
    prompt_fn: PromptFn | None = None,
) -> FixOutcome:
    """Discover and interactively apply reversible remediations under ``root``.

    Parameters:
        root: Project root directory to inspect and remediate.
        dry_run: When True, print every planned action with zero mutations.
        as_json: Emit machine-readable JSON plan without mutating disk or processes.
        in_stream: Input stream override (defaults to ``sys.stdin``).
        out_stream: Output stream override (defaults to ``sys.stdout``).
        err_stream: Error stream override (defaults to ``sys.stderr``).
        is_tty: Explicit TTY override for deterministic tests.
        prompt_fn: Optional input prompt callback for interactive tests.

    Returns:
        ``FixOutcome`` detailing counts, mode, and exit code.
    """

    active_in = sys.stdin if in_stream is None else in_stream
    active_out = sys.stdout if out_stream is None else out_stream
    active_err = sys.stderr if err_stream is None else err_stream

    root_path = Path(root).resolve()
    if not root_path.is_dir():
        _safe_write(active_err, f"tauhaulity: fix target is not a directory: {_sanitize_ascii(root_path, limit=None)}\n")
        return FixOutcome(exit_code=EXIT_USAGE, mode="error", planned=0)

    actions = discover_fix_actions(root_path)
    planned = len(actions)

    if as_json:
        payload = {
            "root": str(root_path),
            "mode": "dry_run" if dry_run else "json",
            "dry_run": bool(dry_run),
            "planned": planned,
            "actions": [asdict(action) for action in actions],
        }
        _safe_write(active_out, json.dumps(payload, indent=2, ensure_ascii=True) + "\n")
        exit_code = EXIT_OK if (dry_run or planned == 0) else EXIT_PENDING
        return FixOutcome(exit_code=exit_code, mode=str(payload["mode"]), planned=planned)

    if dry_run:
        _safe_write(active_out, _render_plan(root_path, actions, header="tauhaulity fix (dry-run)"))
        _safe_write(active_out, "dry run: no files or processes were modified\n")
        return FixOutcome(exit_code=EXIT_OK, mode="dry_run", planned=planned)

    detected_tty = (
        bool(is_tty)
        if is_tty is not None
        else (_stream_is_tty(active_in) and _stream_is_tty(active_out))
    )
    if not detected_tty:
        _safe_write(active_out, _render_plan(root_path, actions, header="tauhaulity fix (non-TTY)"))
        if planned > 0:
            _safe_write(
                active_out,
                "non-interactive session: refusing to apply changes automatically; "
                "run the commands above explicitly or re-run interactively\n",
            )
            return FixOutcome(exit_code=EXIT_PENDING, mode="non_tty", planned=planned)
        return FixOutcome(exit_code=EXIT_OK, mode="non_tty", planned=0)

    if planned == 0:
        _safe_write(active_out, "No guided fixes needed.\n")
        return FixOutcome(exit_code=EXIT_OK, mode="clean", planned=0)

    applied = 0
    skipped = 0
    failed = 0
    aborted = False
    messages: list[str] = []

    try:
        for idx, action in enumerate(actions, start=1):
            safe_title = _sanitize_ascii(action.title, limit=None)
            _safe_write(
                active_out,
                f"\n[{idx}/{planned}] [{_sanitize_ascii(action.severity, 32).upper()}] {safe_title}\n"
                f"  detail : {_sanitize_ascii(action.detail, limit=None)}\n"
                f"  command: {_sanitize_ascii(action.command_hint, limit=None)}\n",
            )
            choice = _prompt(
                "Action [y] apply / [n] skip / [a] abort: ",
                prompt_fn=prompt_fn,
                in_stream=active_in,
                out_stream=active_out,
            ).strip().lower()
            if choice in {"a", "abort", "q"}:
                aborted = True
                messages.append("aborted by operator")
                _safe_write(active_out, "aborted; remaining actions untouched\n")
                break
            if choice not in {"y", "yes"}:
                skipped += 1
                note = f"skipped: {safe_title}"
                messages.append(note)
                _safe_write(active_out, note + "\n")
                continue
            ok, msg = _apply_action(
                root_path,
                action,
                prompt_fn=prompt_fn,
                in_stream=active_in,
                out_stream=active_out,
            )
            messages.append(msg)
            _safe_write(active_out, msg + "\n")
            if ok:
                applied += 1
            else:
                failed += 1
    except KeyboardInterrupt:
        aborted = True
        messages.append("interrupted by operator")
        _safe_write(active_out, "\nguided fix interrupted; completed changes remain sealed\n")

    _safe_write(
        active_out,
        f"guided fix summary: {applied} applied, {skipped} skipped, "
        f"{failed} failed, aborted={aborted}\n",
    )
    exit_code = EXIT_OK if (skipped == 0 and failed == 0 and not aborted) else EXIT_PENDING
    return FixOutcome(
        exit_code=exit_code,
        mode="interactive",
        planned=planned,
        applied=applied,
        skipped=skipped,
        failed=failed,
        aborted=aborted,
        messages=tuple(messages),
    )


__all__ = [
    "EXIT_OK",
    "EXIT_PENDING",
    "EXIT_USAGE",
    "FixAction",
    "FixOutcome",
    "discover_fix_actions",
    "run_guided_fix",
]
