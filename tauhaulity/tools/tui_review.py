"""Zero-dependency interactive ANSI terminal reviewer for TAUHAULITY findings.

Collects active artifact findings (with taint confidence and trace), stale
suppression entries (``STALE_SUPPRESSION``), and active credential candidates
(filtered by the sealed allowlist), then renders one item at a time with a
bounded ``+-3`` line snippet and single-key remediation actions.

Pure standard library only: ``msvcrt`` handles raw single-key reads on Windows
and ``termios``/``tty`` handles cbreak single-key reads on POSIX/Linux. Both
adapters and streams are injectable for deterministic cross-platform testing.
Terminal cursor visibility, echo, and saved ``termios`` attributes are always
restored inside ``try ... finally`` even on exceptions or ``KeyboardInterrupt``.
Non-TTY sessions (pipes, CI, or missing streams) fall back immediately to a
deterministic plain-text summary without blocking on input.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import stat
import sys
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final, Literal, TextIO

from tauhaulity.core.contracts import ScanOptions
from tauhaulity.core.fs_guard import is_safe_contained, safe_resolve_dir
from tauhaulity.core.state_seal import (
    ALLOWLIST_STORE_NAME,
    POLICY_STORE_NAME,
    SUPPRESS_STORE_NAME,
    format_remediation_message,
    verify_state_file,
)
from tauhaulity.tools.allowlist import (
    PREVIEW_LIMIT,
    REMOTE_CREDENTIAL_KIND,
    REMOTE_CREDENTIAL_PATH,
    AllowlistError,
    _scan_candidates,
    baseline_path,
    fingerprint_hit,
    write_baseline,
)
from tauhaulity.tools.artifact_scan import scan_source_tree
from tauhaulity.tools.git_sentinel import (
    REDACTED_MARKER,
    _classify_line,
    inspect_repository,
)
from tauhaulity.tools.quarantine import ELIGIBLE_KINDS, QuarantineError, QuarantineStore
from tauhaulity.tools.suppress import (
    DEFAULT_TTL_DAYS,
    STALE_SUPPRESSION_CODE,
    FindingKey,
    SuppressionError,
    SuppressionStore,
    suppression_path,
)

ReviewCategory = Literal["artifact", "stale_suppression", "credential"]
AdapterMode = Literal["auto", "windows", "posix"]
KeyReader = Callable[[], str]
LineReader = Callable[[str], str]

CURSOR_HIDE: Final[str] = "\x1b[?25l"
CURSOR_SHOW: Final[str] = "\x1b[?25h"
ANSI_BOLD_YELLOW: Final[str] = "\x1b[1;33m"
ANSI_BOLD_RED: Final[str] = "\x1b[1;31m"
ANSI_BOLD_CYAN: Final[str] = "\x1b[1;36m"
ANSI_DIM: Final[str] = "\x1b[2m"
ANSI_RESET: Final[str] = "\x1b[0m"

EXIT_OK: Final[int] = 0
EXIT_REVIEW_REQUIRED: Final[int] = 1
EXIT_USAGE: Final[int] = 3

SNIPPET_CONTEXT_LINES: Final[int] = 3
_MAX_SNIPPET_FILE_BYTES: Final[int] = 2 * 1024 * 1024
_MAX_SNIPPET_LINE_LEN: Final[int] = 200
_HEX_COMMIT_REF_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]{7,64}:")
# Linear single-line assignment matcher allowing leading comments and arbitrary LHS lengths.
_ASSIGNMENT_VALUE_RE: Final[re.Pattern[str]] = re.compile(
    r"^(\s*(?:(?:#|//)\s*)?[^:=\r\n]+?[:=]\s*)(.+)$"
)
_HIGH_ENTROPY_RUN_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9+/=_\-]{16,}")
_QUOTED_LITERAL_RE: Final[re.Pattern[str]] = re.compile(
    r'"(?:\\.|[^"\\\r\n]){8,}"|\'(?:\\.|[^\'\\\r\n]){8,}\''
)
_BEARER_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"(?i)(\bbearer\s+)[^\s'\"]+")
_SECRET_LINE_KEYWORD_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|passw(?:or)?d|credential|private[_-]?key|"
    r"access[_-]?key|client[_-]?secret|authorization|bearer)"
)
_PEM_BEGIN_RE: Final[re.Pattern[str]] = re.compile(
    r"-----BEGIN (?:(?:ENCRYPTED |OPENSSH |RSA |EC |DSA |PGP )?PRIVATE KEY(?: BLOCK)?|"
    r"[A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*)-----"
)
_PEM_END_RE: Final[re.Pattern[str]] = re.compile(
    r"-----END (?:(?:ENCRYPTED |OPENSSH |RSA |EC |DSA |PGP )?PRIVATE KEY(?: BLOCK)?|"
    r"[A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*)-----"
)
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
class ReviewItem:
    """One reviewable finding presented by the interactive reviewer.

    Attributes:
        index: One-based index within the collected queue.
        category: Source category (``artifact``, ``stale_suppression``, or ``credential``).
        kind: Detector family name.
        severity: Normalized severity label (``high``, ``medium``, ``low``).
        confidence: Taint confidence or category badge string.
        rel_path: Project-relative forward-slash path (or history commit ref).
        line_no: One-based source line number when known, else ``None``.
        symbol: Enclosing AST symbol name when available.
        detail: Concise description safe for terminal display.
        taint_trace: Optional source-to-sink taint lineage string.
        quarantine_eligible: True only when quarantining the file neutralizes the artifact.
        masked: Masked credential preview (empty for non-credential items).
        stale_reason: Staleness reason for ``STALE_SUPPRESSION`` entries.
        snippet: Bounded ``+-3`` line preview with secrets redacted for credentials.
        resolved_action: Action taken in this session (``""`` if unresolved).
    """

    index: int
    category: ReviewCategory
    kind: str
    severity: str
    confidence: str
    rel_path: str
    line_no: int | None
    symbol: str
    detail: str
    taint_trace: str = ""
    quarantine_eligible: bool = False
    masked: str = ""
    stale_reason: str = ""
    snippet: tuple[str, ...] = ()
    resolved_action: str = ""


@dataclass(frozen=True, slots=True)
class ReviewOutcome:
    """Summary returned after a review session finishes or falls back.

    Attributes:
        exit_code: ``0`` when clean/resolved, ``1`` when items remain, ``3`` on bad root.
        mode: Execution mode (``interactive``, ``plain``, ``non_tty``, ``json``, or ``empty``).
        total: Total items initially collected.
        unresolved: Items still unresolved when the session exited.
        suppressed: Count of items suppressed in this session.
        quarantined: Count of items quarantined in this session.
        baselined: Count of credential items baselined in this session.
        tampered_states: Any ``STATE_TAMPERED`` remediation messages detected.
    """

    exit_code: int
    mode: str
    total: int
    unresolved: int
    suppressed: int = 0
    quarantined: int = 0
    baselined: int = 0
    tampered_states: tuple[str, ...] = ()


def _is_windows_os() -> bool:
    """Return True on Windows; isolated so tests never monkeypatch ``os.name``."""

    return os.name == "nt"


def _resolve_adapter(
    adapter: AdapterMode,
    *,
    msvcrt_module: Any = None,
    termios_module: Any = None,
) -> Literal["windows", "posix"]:
    """Select the single-key reader adapter without mutating global OS state."""

    if adapter == "windows":
        return "windows"
    if adapter == "posix":
        return "posix"
    if termios_module is not None:
        return "posix"
    if msvcrt_module is not None:
        return "windows"
    return "windows" if _is_windows_os() else "posix"


def _stream_is_tty(stream: object) -> bool:
    """Safely check whether a stream object represents an interactive TTY."""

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
    """Write text to a stream while tolerating encoding limits and closed pipes."""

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


def _normalize_rel_path(rel_path: str) -> str:
    """Normalize path separators to forward slashes for display and checks."""

    return str(rel_path or "").replace(chr(92), "/")


def _is_safe_rel_path(rel_path: str) -> bool:
    """Reject empty, NUL, absolute, drive-prefixed, traversal, or history paths."""

    if not rel_path or "\x00" in rel_path:
        return False
    normalized = _normalize_rel_path(rel_path)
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


def _is_junction_safe(path: Path) -> bool:
    """Return True when ``path`` is a Windows junction, failing closed on error."""

    checker = getattr(path, "is_junction", None)
    if not callable(checker):
        return False
    try:
        return bool(checker())
    except OSError:
        return True


def _should_use_color() -> bool:
    """Return True only when ANSI SGR color sequences are permitted by env settings."""

    if os.environ.get("NO_COLOR", ""):
        return False
    return os.environ.get("TERM", "").strip().lower() != "dumb"


def _quote_cli_arg(value: Path | str) -> str:
    """Sanitize and shell-quote a path argument for display command hints."""

    clean = _sanitize_ascii(value, limit=None, single_line=True)
    if not _is_windows_os():
        return shlex.quote(clean)
    return "'" + clean.replace("'", "''") + "'"


def _safe_read_snippet_bytes(root: Path, rel_path: str) -> bytes | None:
    """Read bounded bytes for ``rel_path`` contained inside ``root`` without symlink follows."""

    if not _is_safe_rel_path(rel_path):
        return None
    root_resolved = safe_resolve_dir(root)
    if root_resolved is None:
        return None
    rel_obj = Path(_normalize_rel_path(rel_path))
    current = root_resolved
    for part in rel_obj.parts:
        if part in ("", "."):
            continue
        if part == "..":
            return None
        current = current / part
        try:
            if current.is_symlink() or _is_junction_safe(current):
                return None
        except OSError:
            return None
    if current == root_resolved:
        return None
    resolved = is_safe_contained(current, root_resolved, strict=True)
    if resolved is None:
        return None

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(resolved), flags)
    except OSError:
        return None
    try:
        try:
            st = os.fstat(fd)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_SNIPPET_FILE_BYTES:
            return None
        handle = os.fdopen(fd, "rb")
        fd = -1
        with handle:
            data = handle.read(_MAX_SNIPPET_FILE_BYTES + 1)
    except OSError:
        return None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
    if len(data) > _MAX_SNIPPET_FILE_BYTES:
        return None
    return data


def _sanitize_ascii(
    value: object,
    limit: int | None = _MAX_SNIPPET_LINE_LEN,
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


def _mask_snippet_line(
    line: str,
    *,
    is_target: bool,
    is_credential: bool = False,
) -> str:
    """Mask every detected credential span and suspicious value in a snippet line."""

    hits = _classify_line(line)
    masked_line = line
    if hits:
        non_overlapping: list[tuple[str, str, int, int]] = []
        occupied: list[tuple[int, int]] = []
        for hit in sorted(hits, key=lambda item: (item[2], -(item[3] - item[2]))):
            _kind, _masked, start, end = hit
            if not (0 <= start <= end <= len(masked_line)):
                continue
            if any(start < stop and end > begin for begin, stop in occupied):
                continue
            non_overlapping.append(hit)
            occupied.append((start, end))
        for _kind, masked, start, end in sorted(
            non_overlapping, key=lambda item: item[2], reverse=True
        ):
            masked_line = masked_line[:start] + masked + masked_line[end:]
    if "://" in masked_line and "@" in masked_line:
        masked_line = re.sub(
            r"(://[^/\s:@]+:)[^@\s/]+(@)",
            r"\g<1>" + REDACTED_MARKER + r"\g<2>",
            masked_line,
        )
    if is_target or _SECRET_LINE_KEYWORD_RE.search(line) or _SECRET_LINE_KEYWORD_RE.search(masked_line):
        if "bearer" in masked_line.lower():
            masked_line = _BEARER_TOKEN_RE.sub(
                r"\g<1>" + REDACTED_MARKER, masked_line
            )
        assign = _ASSIGNMENT_VALUE_RE.match(masked_line)
        if assign is not None:
            # Always replace the full RHS so partial markers never preserve secret tails.
            masked_line = assign.group(1) + REDACTED_MARKER
        elif is_target or is_credential:
            masked_line = _HIGH_ENTROPY_RUN_RE.sub(REDACTED_MARKER, masked_line)
    if is_credential:
        if is_target:
            if _ASSIGNMENT_VALUE_RE.match(masked_line) is None and masked_line.strip():
                return REDACTED_MARKER
            if REDACTED_MARKER not in masked_line and masked_line.strip():
                return REDACTED_MARKER
        else:
            # Redact continuation literals and long opaque runs adjacent to credential hits.
            masked_line = _QUOTED_LITERAL_RE.sub(
                lambda match: match.group(0)[0] + REDACTED_MARKER + match.group(0)[0],
                masked_line,
            )
            masked_line = _HIGH_ENTROPY_RUN_RE.sub(REDACTED_MARKER, masked_line)
    return masked_line


def _read_code_snippet(
    root: Path,
    rel_path: str,
    line_no: int | None,
    *,
    kind: str = "",
    mask_secrets: bool = True,
    is_credential: bool = False,
    context_lines: int = SNIPPET_CONTEXT_LINES,
) -> tuple[str, ...]:
    """Return a safe, bounded ``+-context_lines`` snippet with secret redaction."""

    normalized = _normalize_rel_path(rel_path)
    if _HEX_COMMIT_REF_RE.match(normalized):
        return ("(history commit reference; snippet omitted)",)
    if mask_secrets and kind == "private_key":
        label = line_no if line_no and line_no > 0 else 1
        return (f"> {label:4d} | {REDACTED_MARKER} (private key material omitted)",)
    if mask_secrets and normalized == REMOTE_CREDENTIAL_PATH:
        return ("(git remote configuration; masked preview shown above)",)

    raw = _safe_read_snippet_bytes(root, normalized)
    if raw is None:
        return ("(snippet unavailable: file missing, symlinked, outside root, or oversize)",)
    if b"\x00" in raw[:4096]:
        return ("(binary artifact; snippet omitted)",)

    text = raw.decode("utf-8-sig", errors="replace")
    lines = text.splitlines()
    if not lines:
        return ("(empty file)",)

    target = line_no if (line_no is not None and 1 <= line_no <= len(lines)) else 1
    start = max(1, target - context_lines)
    end = min(len(lines), target + context_lines)

    # Track PEM block state from line 1 through window end so keys starting above
    # the context window or adjacent to non-PEM findings never leak body lines.
    pem_lines: set[int] = set()
    if mask_secrets:
        in_pem = False
        for idx in range(1, end + 1):
            raw_line = lines[idx - 1]
            events: list[tuple[int, bool]] = []
            for match in _PEM_BEGIN_RE.finditer(raw_line):
                events.append((match.start(), True))
            for match in _PEM_END_RE.finditer(raw_line):
                events.append((match.start(), False))
            if in_pem or events:
                if idx >= start:
                    pem_lines.add(idx)
            if events:
                events.sort(key=lambda pair: (pair[0], 0 if pair[1] else 1))
                for _pos, is_begin in events:
                    in_pem = is_begin

    rendered: list[str] = []
    for current_no in range(start, end + 1):
        content = lines[current_no - 1]
        is_target = line_no is not None and current_no == line_no
        if mask_secrets and current_no in pem_lines:
            content = f"{REDACTED_MARKER} (private key material omitted)"
        elif mask_secrets:
            content = _mask_snippet_line(
                content,
                is_target=is_target,
                is_credential=is_credential,
            )
        marker = ">" if is_target else " "
        rendered.append(f"{marker} {current_no:4d} | {_sanitize_ascii(content)}")
    return tuple(rendered)


def _check_tampered_states(root: Path) -> tuple[str, ...]:
    """Verify state-seal health across the three control-plane JSON stores."""

    state_dir = root / ".tauhaulity"
    checks = (
        (state_dir / "policy.json", POLICY_STORE_NAME),
        (baseline_path(root), ALLOWLIST_STORE_NAME),
        (suppression_path(root), SUPPRESS_STORE_NAME),
    )
    alerts: list[str] = []
    for path, store_name in checks:
        result = verify_state_file(path, store_name)
        if result.is_tampered:
            alerts.append(format_remediation_message(result))
    return tuple(alerts)


def collect_review_items(root: Path) -> tuple[list[ReviewItem], tuple[str, ...]]:
    """Collect active artifact findings, stale suppressions, and credential candidates.

    Parameters:
        root: Project root directory to inspect.

    Returns:
        Tuple ``(items, tampered_state_alerts)`` ordered deterministically.
    """

    root_path = Path(root).resolve()
    tampered_states = _check_tampered_states(root_path)
    store = SuppressionStore(root_path)

    raw_items: list[ReviewItem] = []
    artifact_report = scan_source_tree(root_path, suppress=store)
    for finding in artifact_report.findings:
        rel_path = _normalize_rel_path(finding.rel_path)
        confidence = finding.confidence or finding.severity.upper()
        snippet = _read_code_snippet(
            root_path,
            rel_path,
            finding.line_no,
            kind=finding.kind,
            mask_secrets=True,
            is_credential=False,
        )
        raw_items.append(
            ReviewItem(
                index=0,
                category="artifact",
                kind=finding.kind,
                severity=finding.severity,
                confidence=confidence,
                rel_path=rel_path,
                line_no=finding.line_no,
                symbol=finding.symbol,
                detail=_sanitize_ascii(finding.detail, 240),
                taint_trace=_sanitize_ascii(finding.taint_trace, 240) if finding.taint_trace else "",
                quarantine_eligible=bool(finding.quarantine_eligible and finding.kind in ELIGIBLE_KINDS),
                snippet=snippet,
            )
        )

    _active_suppressions, stale_suppressions = store.inspect_staleness()
    for stale in stale_suppressions:
        entry = stale.entry
        rel_path = _normalize_rel_path(entry.rel_path)
        snippet = _read_code_snippet(
            root_path,
            rel_path,
            None,
            kind=entry.kind,
            mask_secrets=True,
            is_credential=False,
        )
        raw_items.append(
            ReviewItem(
                index=0,
                category="stale_suppression",
                kind=entry.kind,
                severity="medium",
                confidence=STALE_SUPPRESSION_CODE,
                rel_path=rel_path,
                line_no=None,
                symbol=entry.symbol,
                detail=_sanitize_ascii(f"{STALE_SUPPRESSION_CODE}: {stale.reason}", 240),
                stale_reason=_sanitize_ascii(stale.reason, 200),
                snippet=snippet,
            )
        )

    git_report = inspect_repository(
        root_path,
        check_hook=False,
        use_baseline=True,
        history=True,
    )
    for hit in list(git_report.secrets) + list(git_report.history_secrets):
        rel_path = _normalize_rel_path(hit.rel_path)
        snippet = _read_code_snippet(
            root_path,
            rel_path,
            hit.line_no if hit.line_no > 0 else None,
            kind=hit.kind,
            mask_secrets=True,
            is_credential=True,
        )
        raw_items.append(
            ReviewItem(
                index=0,
                category="credential",
                kind=hit.kind,
                severity="high",
                confidence="CREDENTIAL",
                rel_path=rel_path,
                line_no=hit.line_no if hit.line_no > 0 else None,
                symbol="",
                detail=_sanitize_ascii(f"{hit.kind} candidate: {hit.masked} ({hit.revocation_hint})", 240),
                masked=_sanitize_ascii(hit.masked, 200),
                snippet=snippet,
            )
        )
    for masked_url in git_report.remote_credentials:
        raw_items.append(
            ReviewItem(
                index=0,
                category="credential",
                kind=REMOTE_CREDENTIAL_KIND,
                severity="high",
                confidence="CREDENTIAL",
                rel_path=REMOTE_CREDENTIAL_PATH,
                line_no=None,
                symbol="",
                detail=_sanitize_ascii(f"remote URL credential: {masked_url}", 240),
                masked=_sanitize_ascii(masked_url, 200),
                snippet=("(git remote configuration; masked preview shown above)",),
            )
        )

    indexed = [
        ReviewItem(
            index=pos,
            category=item.category,
            kind=item.kind,
            severity=item.severity,
            confidence=item.confidence,
            rel_path=item.rel_path,
            line_no=item.line_no,
            symbol=item.symbol,
            detail=item.detail,
            taint_trace=item.taint_trace,
            quarantine_eligible=item.quarantine_eligible,
            masked=item.masked,
            stale_reason=item.stale_reason,
            snippet=item.snippet,
            resolved_action=item.resolved_action,
        )
        for pos, item in enumerate(raw_items, start=1)
    ]
    return indexed, tampered_states


def _load_msvcrt(injected: Any = None) -> Any:
    """Import ``msvcrt`` lazily on Windows unless injected by a test."""

    if injected is not None:
        return injected
    import msvcrt

    return msvcrt


def _load_termios_and_tty(
    termios_injected: Any = None,
    tty_injected: Any = None,
) -> tuple[Any, Any]:
    """Import POSIX ``termios`` and ``tty`` lazily unless injected by a test."""

    if termios_injected is not None and tty_injected is not None:
        return termios_injected, tty_injected
    if termios_injected is None:
        import termios as real_termios

        termios_mod: Any = real_termios
    else:
        termios_mod = termios_injected
    if tty_injected is None:
        import tty as real_tty

        tty_mod: Any = real_tty
    else:
        tty_mod = tty_injected
    return termios_mod, tty_mod


def _read_key_windows(msvcrt_mod: Any) -> str:
    """Read one normalized action key using a Windows ``msvcrt``-compatible module."""

    getter = getattr(msvcrt_mod, "getwch", None)
    if callable(getter):
        raw = getter()
        ch = raw if isinstance(raw, str) else raw.decode("utf-8", errors="ignore")
    else:
        raw_bytes = msvcrt_mod.getch()
        ch = raw_bytes.decode("utf-8", errors="ignore") if isinstance(raw_bytes, bytes) else str(raw_bytes)
    if ch in ("\x00", "\xe0"):
        code_raw = getter() if callable(getter) else msvcrt_mod.getch()
        code = code_raw.decode("utf-8", errors="ignore") if isinstance(code_raw, bytes) else str(code_raw)
        if code == "K":
            return "p"
        if code == "M":
            return "n"
        return ""
    if ch == "\x03":
        raise KeyboardInterrupt
    if ch == "\x04":
        return "x"
    return ch.lower()


def _read_key_posix(
    fd: int,
    read_fn: Callable[[int, int], bytes] = os.read,
    *,
    select_fn: Callable[..., Any] | None = None,
) -> str:
    """Read one normalized action key from a POSIX cbreak descriptor."""

    data = read_fn(fd, 1)
    if not data:
        return "x"
    if data == b"\x03":
        raise KeyboardInterrupt
    if data == b"\x04":
        return "x"
    if data == b"\x1b":
        # Avoid blocking indefinitely on a bare Escape keypress; only consume
        # ANSI arrow sequences when follow-up bytes are already ready.
        if select_fn is None:
            import select

            select_fn = select.select
        try:
            ready, _w, _e = select_fn([fd], [], [], 0.05)
        except (OSError, ValueError, TypeError):
            ready = []
        if ready:
            nxt = read_fn(fd, 1)
            if nxt == b"[":
                ready2, _w2, _e2 = select_fn([fd], [], [], 0.05)
                if ready2:
                    final = read_fn(fd, 1)
                    if final == b"D":
                        return "p"
                    if final == b"C":
                        return "n"
        return ""
    return data.decode("utf-8", errors="ignore").lower()


def _termios_error_types(termios_mod: Any) -> tuple[type[BaseException], ...]:
    """Return safe exception types for ``termios`` operations including mock modules."""

    termios_err = getattr(termios_mod, "error", None)
    if isinstance(termios_err, type) and issubclass(termios_err, BaseException):
        return (OSError, ValueError, termios_err)
    return (OSError, ValueError)


@dataclass(slots=True)
class _TerminalSession:
    """Tracks saved POSIX terminal state so line prompts can briefly restore echo."""

    in_stream: TextIO | None
    out_stream: TextIO | None
    adapter: Literal["windows", "posix"]
    fd: int | None = None
    termios_mod: Any = None
    tty_mod: Any = None
    old_attrs: Any = None

    def set_cbreak(self) -> None:
        """Enter POSIX cbreak mode (echo off, ISIG preserved) and hide cursor."""

        if self.adapter == "posix" and self.fd is not None and self.termios_mod is not None:
            caught = _termios_error_types(self.termios_mod)
            try:
                if self.tty_mod is not None and callable(getattr(self.tty_mod, "setcbreak", None)):
                    self.tty_mod.setcbreak(self.fd)
                else:
                    attrs = self.termios_mod.tcgetattr(self.fd)
                    attrs[3] &= ~(self.termios_mod.ECHO | self.termios_mod.ICANON)
                    self.termios_mod.tcsetattr(self.fd, self.termios_mod.TCSADRAIN, attrs)
            except caught:
                self.old_attrs = None
        _safe_write(self.out_stream, CURSOR_HIDE)

    def restore(self) -> None:
        """Restore original terminal attributes, echo, and cursor visibility."""

        if (
            self.adapter == "posix"
            and self.fd is not None
            and self.termios_mod is not None
            and self.old_attrs is not None
        ):
            with contextlib.suppress(*_termios_error_types(self.termios_mod)):
                self.termios_mod.tcsetattr(self.fd, self.termios_mod.TCSADRAIN, self.old_attrs)
        _safe_write(self.out_stream, CURSOR_SHOW)


@contextlib.contextmanager
def terminal_guard(
    in_stream: TextIO | None,
    out_stream: TextIO | None,
    *,
    adapter: Literal["windows", "posix"],
    termios_module: Any = None,
    tty_module: Any = None,
) -> Iterator[_TerminalSession]:
    """Configure terminal mode safely and unconditionally restore it on exit."""

    session = _TerminalSession(
        in_stream=in_stream,
        out_stream=out_stream,
        adapter=adapter,
    )
    if adapter == "posix" and in_stream is not None:
        termios_mod, tty_mod = _load_termios_and_tty(termios_module, tty_module)
        fileno_fn = getattr(in_stream, "fileno", None)
        if callable(fileno_fn):
            caught = _termios_error_types(termios_mod)
            try:
                fd = fileno_fn()
                attrs = termios_mod.tcgetattr(fd)
            except caught:
                fd = None
                attrs = None
            if fd is not None and attrs is not None:
                session.fd = fd
                session.termios_mod = termios_mod
                session.tty_mod = tty_mod
                session.old_attrs = attrs
    try:
        session.set_cbreak()
        yield session
    finally:
        session.restore()


def _prompt_line(
    prompt: str,
    *,
    session: _TerminalSession,
    line_reader: LineReader | None,
    in_stream: TextIO | None,
    out_stream: TextIO | None,
) -> str:
    """Temporarily restore canonical echo to read a single response line."""

    session.restore()
    try:
        if line_reader is not None:
            return line_reader(prompt)
        _safe_write(out_stream, prompt)
        if in_stream is None:
            return ""
        raw = in_stream.readline()
        return raw.rstrip("\r\n") if isinstance(raw, str) else ""
    except EOFError:
        return ""
    finally:
        session.set_cbreak()


def _format_item_card(
    item: ReviewItem,
    *,
    position: int,
    total: int,
    resolved_count: int,
    color: bool,
) -> str:
    """Render one review finding card with snippet, confidence, and key hints."""

    severity_clean = _sanitize_ascii(item.severity, 32)
    confidence_clean = _sanitize_ascii(item.confidence, 64)
    kind_clean = _sanitize_ascii(item.kind, 80)
    rel_clean = _sanitize_ascii(item.rel_path, limit=None)
    symbol_clean = _sanitize_ascii(item.symbol, 120)
    detail_clean = _sanitize_ascii(item.detail, 240)
    taint_clean = _sanitize_ascii(item.taint_trace, 240) if item.taint_trace else ""
    stale_clean = _sanitize_ascii(item.stale_reason, 200) if item.stale_reason else ""
    masked_clean = _sanitize_ascii(item.masked, 200) if item.masked else ""
    action_clean = _sanitize_ascii(item.resolved_action, 48) if item.resolved_action else ""

    badge_raw = f"[{severity_clean.upper()} | {confidence_clean}]"
    if color:
        badge_color = ANSI_BOLD_RED if item.severity == "high" else ANSI_BOLD_CYAN
        badge = f"{badge_color}{badge_raw}{ANSI_RESET}"
    else:
        badge = badge_raw
    location = f"{rel_clean}:{item.line_no}" if item.line_no is not None else rel_clean
    if symbol_clean:
        location = f"{location} ({symbol_clean})"
    status = f" [RESOLVED: {action_clean}]" if action_clean else ""
    lines = [
        "",
        f"=== Review {position}/{total} (resolved {resolved_count}/{total}){status} ===",
        f"{badge}  {kind_clean}  {location}",
        f"detail: {detail_clean}",
    ]
    if taint_clean:
        lines.append(f"taint : {taint_clean}")
    if stale_clean:
        lines.append(f"stale : {stale_clean}")
    if masked_clean:
        lines.append(f"masked: {masked_clean}")
    lines.append("snippet:")
    for snippet_line in item.snippet:
        safe_snippet = _sanitize_ascii(snippet_line, limit=None)
        if color and safe_snippet.startswith(">"):
            lines.append(f"  {ANSI_BOLD_YELLOW}{safe_snippet}{ANSI_RESET}")
        elif color:
            lines.append(f"  {ANSI_DIM}{safe_snippet}{ANSI_RESET}")
        else:
            lines.append(f"  {safe_snippet}")
    actions = ["[s] suppress(90d)"] if item.category != "credential" else []
    if item.quarantine_eligible:
        actions.append("[q] quarantine")
    if item.category == "credential":
        actions.append("[b] baseline")
    actions.extend(["[n] next", "[p] prev", "[x] save & exit"])
    lines.append("actions: " + "  ".join(actions))
    return "\n".join(lines) + "\n"


def _render_plain_summary(
    root: Path,
    items: list[ReviewItem],
    tampered_states: tuple[str, ...],
) -> str:
    """Render deterministic plain-text fallback output without ANSI escapes."""

    root_clean = _sanitize_ascii(root, limit=None)
    quoted_root = _quote_cli_arg(root)
    lines = [f"tauhaulity review - {root_clean} ({len(items)} item(s) to review)"]
    for alert in tampered_states:
        lines.append(f"  [ALERT] {_sanitize_ascii(alert, limit=None)}")
    if not items and not tampered_states:
        lines.append("  No items require review.")
        return "\n".join(lines) + "\n"
    for item in items:
        severity_clean = _sanitize_ascii(item.severity, 32)
        confidence_clean = _sanitize_ascii(item.confidence, 64)
        kind_clean = _sanitize_ascii(item.kind, 80)
        rel_clean = _sanitize_ascii(item.rel_path, limit=None)
        symbol_clean = _sanitize_ascii(item.symbol, 120)
        detail_clean = _sanitize_ascii(item.detail, 240)
        taint_clean = _sanitize_ascii(item.taint_trace, 240) if item.taint_trace else ""
        stale_clean = _sanitize_ascii(item.stale_reason, 200) if item.stale_reason else ""
        masked_clean = _sanitize_ascii(item.masked, 200) if item.masked else ""
        location = f"{rel_clean}:{item.line_no}" if item.line_no is not None else rel_clean
        symbol = f" ({symbol_clean})" if symbol_clean else ""
        lines.append(
            f"  [{item.index}] [{severity_clean.upper()}|{confidence_clean}] "
            f"{kind_clean} {location}{symbol} -- {detail_clean}"
        )
        if taint_clean:
            lines.append(f"      taint: {taint_clean}")
        if stale_clean:
            lines.append(f"      stale: {stale_clean}")
        if masked_clean:
            lines.append(f"      masked: {masked_clean}")
    lines.append("next commands:")
    if tampered_states:
        lines.append(f"  tauhaulity fix {quoted_root} --dry-run")
    if any(item.category in {"artifact", "stale_suppression"} for item in items):
        lines.append(f"  tauhaulity suppress list {quoted_root}")
    if any(item.quarantine_eligible for item in items):
        lines.append(f"  tauhaulity quarantine list {quoted_root}")
    if any(item.category == "credential" for item in items):
        lines.append(f"  tauhaulity baseline {quoted_root}  # only for confirmed fixtures")
    return "\n".join(lines) + "\n"


def _render_scorecard_footer(root: Path) -> str:
    """Compute and render an updated scorecard summary without writing reports."""

    try:
        from tauhaulity.engine import run_scan

        result = run_scan(
            root,
            options=ScanOptions(generate_repro=False, record_telemetry=False),
            write_reports=False,
        )
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        return f"scorecard unavailable: {_sanitize_ascii(type(exc).__name__, 64)}: {_sanitize_ascii(exc, 240)}\n"
    card = result.scorecard
    verdict_name = _sanitize_ascii(result.verdict.name, 48)
    if card is None:
        return f"verdict: {verdict_name} (risk {result.verdict.risk:.2f}/10.00)\n"
    grade = _sanitize_ascii(card.grade, 16)
    band = _sanitize_ascii(card.band, 48)
    return (
        f"updated scorecard: {card.score}/{card.score_max} "
        f"(grade {grade}, {band}) | verdict {verdict_name}\n"
    )


def _with_action(item: ReviewItem, action: str) -> ReviewItem:
    """Return a copy of ``item`` marked with the session action taken."""

    return ReviewItem(
        index=item.index,
        category=item.category,
        kind=item.kind,
        severity=item.severity,
        confidence=item.confidence,
        rel_path=item.rel_path,
        line_no=item.line_no,
        symbol=item.symbol,
        detail=item.detail,
        taint_trace=item.taint_trace,
        quarantine_eligible=item.quarantine_eligible,
        masked=item.masked,
        stale_reason=item.stale_reason,
        snippet=item.snippet,
        resolved_action=action,
    )


def _advance_index(items: list[ReviewItem], current: int, step: int) -> int:
    """Move cursor to ``(current + step) % len(items)``, wrapping around at ends."""

    total = len(items)
    if total == 0:
        return 0
    candidate = (current + step) % total
    return candidate


def _handle_suppress(
    root: Path,
    item: ReviewItem,
    *,
    session: _TerminalSession,
    line_reader: LineReader | None,
    in_stream: TextIO | None,
    out_stream: TextIO | None,
) -> tuple[bool, str]:
    """Handle ``[s]`` suppression with mandatory non-empty reason and default 90d TTL."""

    if item.category == "credential":
        return False, "cannot suppress credential with [s]; use [b] to baseline or rotate the secret"
    reason = _prompt_line(
        "Suppress reason (required, blank to cancel; default TTL 90d): ",
        session=session,
        line_reader=line_reader,
        in_stream=in_stream,
        out_stream=out_stream,
    ).strip()
    if not reason:
        return False, "suppression cancelled: non-empty reason is required"
    store = SuppressionStore(root)
    key = FindingKey(
        rel_path=item.rel_path,
        kind=item.kind,
        line_no=item.line_no,
        symbol=item.symbol,
    )
    try:
        added = store.add([key], reason, ttl_days=DEFAULT_TTL_DAYS)
    except SuppressionError as exc:
        return False, f"suppression failed: {_sanitize_ascii(exc, 240)}"
    rel_clean = _sanitize_ascii(item.rel_path, limit=None)
    kind_clean = _sanitize_ascii(item.kind, 80)
    if added == 0:
        return True, f"already suppressed (active AST-pinned entry kept for {rel_clean})"
    msg = f"suppressed {rel_clean} ({kind_clean}, TTL {DEFAULT_TTL_DAYS}d)"
    if item.category == "stale_suppression":
        msg += (
            "; prior stale fingerprint retained -- run "
            f"'tauhaulity suppress reset {_quote_cli_arg(root)}' to prune old records"
        )
    return True, msg


def _handle_quarantine(
    root: Path,
    item: ReviewItem,
    *,
    session: _TerminalSession,
    line_reader: LineReader | None,
    in_stream: TextIO | None,
    out_stream: TextIO | None,
) -> tuple[bool, str]:
    """Handle ``[q]`` quarantine, refusing any non-eligible code call site."""

    kind_clean = _sanitize_ascii(item.kind, 80)
    rel_clean = _sanitize_ascii(item.rel_path, limit=None)
    if not item.quarantine_eligible:
        return (
            False,
            f"refused: {kind_clean} is not quarantine-eligible "
            "(only artifact files such as pickle_unsafe, pyc_mismatch, or install_time_execution may be quarantined)",
        )
    if not _is_safe_rel_path(item.rel_path):
        return False, f"quarantine refused: unsafe relative path {rel_clean}"
    reason = _prompt_line(
        "Quarantine reason (required, blank to cancel): ",
        session=session,
        line_reader=line_reader,
        in_stream=in_stream,
        out_stream=out_stream,
    ).strip()
    if not reason:
        return False, "quarantine cancelled: non-empty reason is required"
    root_resolved = safe_resolve_dir(root)
    if root_resolved is None:
        return False, f"quarantine refused: invalid project root {_sanitize_ascii(root, limit=None)}"
    current = root_resolved
    for part in Path(_normalize_rel_path(item.rel_path)).parts:
        if part in ("", "."):
            continue
        if part == "..":
            return False, f"quarantine refused: traversal path {rel_clean}"
        current = current / part
        try:
            if current.is_symlink() or _is_junction_safe(current):
                return False, f"quarantine refused: symlink or junction {rel_clean}"
        except OSError as exc:
            return False, f"quarantine refused: {_sanitize_ascii(exc, 240)}"
    try:
        resolved_target = current.resolve(strict=True)
    except (OSError, QuarantineError) as exc:
        return False, f"quarantine refused: {_sanitize_ascii(exc, 240)}"
    if not resolved_target.is_relative_to(root_resolved):
        return False, f"quarantine refused: path escapes project root {rel_clean}"
    kinds = {str(resolved_target): item.kind}
    store = QuarantineStore(root)
    try:
        report = store.quarantine([current], reason=reason, kinds=kinds)
    except (QuarantineError, OSError) as exc:
        return False, f"quarantine refused: {_sanitize_ascii(exc, 240)}"
    if not report.items:
        detail = "; ".join(report.skipped) if report.skipped else report.detail
        return False, f"quarantine refused: {_sanitize_ascii(detail, 240)}"
    return True, f"quarantined {rel_clean} -> {_sanitize_ascii(report.items[0].stored_path, limit=None)}"


def _handle_baseline(
    root: Path,
    item: ReviewItem,
    *,
    session: _TerminalSession,
    line_reader: LineReader | None,
    in_stream: TextIO | None,
    out_stream: TextIO | None,
) -> tuple[bool, str]:
    """Handle ``[b]`` credential baselining after previewing every candidate."""

    if item.category != "credential":
        return False, "baseline [b] applies only to credential hits; use [s] or [q] for this item"
    try:
        candidates = _scan_candidates(root)
    except AllowlistError as exc:
        return False, f"baseline preview failed: {_sanitize_ascii(exc, 240)}"
    unique: dict[str, tuple[str, str, str]] = {}
    for hit in candidates:
        fp = fingerprint_hit(hit)
        if fp in unique:
            continue
        unique[fp] = (
            _sanitize_ascii(str(getattr(hit, "kind", "") or ""), 64),
            _sanitize_ascii(str(getattr(hit, "masked", "") or ""), 120),
            _sanitize_ascii(_normalize_rel_path(str(getattr(hit, "rel_path", "") or "")), 160),
        )
    ordered = sorted(unique.values(), key=lambda row: (row[2], row[0], row[1]))
    total_count = len(ordered)
    preview_lines = [f"baseline will accept {total_count} credential candidate(s):"]
    for kind_label, masked_label, rel_label in ordered[:PREVIEW_LIMIT]:
        preview_lines.append(f"  - {kind_label} {masked_label} in {rel_label}")
    if total_count > PREVIEW_LIMIT:
        preview_lines.append(f"  ... and {total_count - PREVIEW_LIMIT} more")
    _safe_write(out_stream, "\n".join(preview_lines) + "\n")
    answer = _prompt_line(
        f"Record all {total_count} credential candidate(s) in sealed .tauhaulity/allowlist.json? [y/N]: ",
        session=session,
        line_reader=line_reader,
        in_stream=in_stream,
        out_stream=out_stream,
    ).strip().lower()
    if answer not in {"y", "yes"}:
        return False, "baseline cancelled"
    try:
        report = write_baseline(root)
    except AllowlistError as exc:
        return False, f"baseline failed: {_sanitize_ascii(exc, 240)}"
    return (
        True,
        f"baselined credential candidates ({report.total} total, {report.added} added) "
        f"in {_sanitize_ascii(report.path, limit=None)}",
    )


def run_review(
    root: Path | str = ".",
    *,
    as_json: bool = False,
    plain: bool = False,
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
    err_stream: TextIO | None = None,
    is_tty: bool | None = None,
    key_reader: KeyReader | None = None,
    line_reader: LineReader | None = None,
    adapter: AdapterMode = "auto",
    msvcrt_module: Any = None,
    termios_module: Any = None,
    tty_module: Any = None,
) -> ReviewOutcome:
    """Run the finding review queue in interactive TUI, plain-text, or JSON mode.

    Parameters:
        root: Project root directory to review.
        as_json: Emit machine-readable JSON without interactive prompts.
        plain: Force deterministic plain-text summary even on a TTY.
        in_stream: Input stream override (defaults to ``sys.stdin``).
        out_stream: Output stream override (defaults to ``sys.stdout``).
        err_stream: Error stream override (defaults to ``sys.stderr``).
        is_tty: Explicit TTY override for deterministic tests.
        key_reader: Optional single-key callback replacing raw terminal reads.
        line_reader: Optional line-prompt callback for reasons and confirmations.
        adapter: ``"auto"``, ``"windows"``, or ``"posix"`` single-key backend.
        msvcrt_module: Optional injected ``msvcrt``-compatible module.
        termios_module: Optional injected ``termios``-compatible module.
        tty_module: Optional injected ``tty``-compatible module.

    Returns:
        ``ReviewOutcome`` summarizing exit code, mode, and session counts.
    """

    active_in = sys.stdin if in_stream is None else in_stream
    active_out = sys.stdout if out_stream is None else out_stream
    active_err = sys.stderr if err_stream is None else err_stream

    root_path = Path(root).resolve()
    if not root_path.is_dir():
        _safe_write(active_err, f"tauhaulity: review target is not a directory: {_sanitize_ascii(root_path, limit=None)}\n")
        return ReviewOutcome(exit_code=EXIT_USAGE, mode="error", total=0, unresolved=0)

    items, tampered_states = collect_review_items(root_path)
    total = len(items)

    if as_json:
        payload = {
            "root": str(root_path),
            "mode": "json",
            "total": total,
            "tampered_states": list(tampered_states),
            "items": [asdict(item) for item in items],
        }
        _safe_write(active_out, json.dumps(payload, indent=2, ensure_ascii=True) + "\n")
        exit_code = EXIT_OK if (total == 0 and not tampered_states) else EXIT_REVIEW_REQUIRED
        return ReviewOutcome(
            exit_code=exit_code,
            mode="json",
            total=total,
            unresolved=total,
            tampered_states=tampered_states,
        )

    detected_tty = (
        bool(is_tty)
        if is_tty is not None
        else (_stream_is_tty(active_in) and _stream_is_tty(active_out))
    )
    if plain or not detected_tty:
        mode = "plain" if plain else "non_tty"
        _safe_write(active_out, _render_plain_summary(root_path, items, tampered_states))
        exit_code = EXIT_OK if (total == 0 and not tampered_states) else EXIT_REVIEW_REQUIRED
        return ReviewOutcome(
            exit_code=exit_code,
            mode=mode,
            total=total,
            unresolved=total,
            tampered_states=tampered_states,
        )

    if total == 0:
        if tampered_states:
            for alert in tampered_states:
                _safe_write(active_out, f"[ALERT] {_sanitize_ascii(alert, limit=None)}\n")
        _safe_write(active_out, "No items require review.\n")
        _safe_write(active_out, _render_scorecard_footer(root_path))
        exit_code = EXIT_OK if not tampered_states else EXIT_REVIEW_REQUIRED
        return ReviewOutcome(
            exit_code=exit_code,
            mode="empty",
            total=0,
            unresolved=0,
            tampered_states=tampered_states,
        )

    chosen_adapter = _resolve_adapter(
        adapter,
        msvcrt_module=msvcrt_module,
        termios_module=termios_module,
    )
    suppressed = 0
    quarantined = 0
    baselined = 0
    current = 0
    interrupted = False

    with terminal_guard(
        active_in,
        active_out,
        adapter=chosen_adapter,
        termios_module=termios_module,
        tty_module=tty_module,
    ) as session:
        if key_reader is not None:
            next_key: KeyReader = key_reader
        elif chosen_adapter == "windows":
            msvcrt_mod = _load_msvcrt(msvcrt_module)

            def _next_win_key() -> str:
                return _read_key_windows(msvcrt_mod)

            next_key = _next_win_key
        else:
            posix_fd = session.fd if session.fd is not None else 0

            def _next_posix_key() -> str:
                return _read_key_posix(posix_fd)

            next_key = _next_posix_key

        if tampered_states:
            for alert in tampered_states:
                _safe_write(active_out, f"[ALERT] {_sanitize_ascii(alert, limit=None)}\n")

        use_color = _should_use_color()
        try:
            while True:
                resolved_count = sum(1 for entry in items if entry.resolved_action)
                _safe_write(
                    active_out,
                    _format_item_card(
                        items[current],
                        position=current + 1,
                        total=total,
                        resolved_count=resolved_count,
                        color=use_color,
                    ),
                )
                key = next_key()
                key_norm = key.lower() if isinstance(key, str) else ""
                if key_norm == "x":
                    break
                if key_norm == "n":
                    current = _advance_index(items, current, 1)
                    continue
                if key_norm == "p":
                    current = _advance_index(items, current, -1)
                    continue
                if key_norm == "s":
                    ok, msg = _handle_suppress(
                        root_path,
                        items[current],
                        session=session,
                        line_reader=line_reader,
                        in_stream=active_in,
                        out_stream=active_out,
                    )
                    _safe_write(active_out, msg + "\n")
                    if ok:
                        if not items[current].resolved_action:
                            suppressed += 1
                        items[current] = _with_action(items[current], "suppressed")
                        current = _advance_index(items, current, 1)
                    continue
                if key_norm == "q":
                    ok, msg = _handle_quarantine(
                        root_path,
                        items[current],
                        session=session,
                        line_reader=line_reader,
                        in_stream=active_in,
                        out_stream=active_out,
                    )
                    _safe_write(active_out, msg + "\n")
                    if ok:
                        if not items[current].resolved_action:
                            quarantined += 1
                        items[current] = _with_action(items[current], "quarantined")
                        current = _advance_index(items, current, 1)
                    continue
                if key_norm == "b":
                    ok, msg = _handle_baseline(
                        root_path,
                        items[current],
                        session=session,
                        line_reader=line_reader,
                        in_stream=active_in,
                        out_stream=active_out,
                    )
                    _safe_write(active_out, msg + "\n")
                    if ok:
                        for idx, entry in enumerate(items):
                            if entry.category == "credential" and not entry.resolved_action:
                                items[idx] = _with_action(entry, "baselined")
                                baselined += 1
                        current = _advance_index(items, current, 1)
                    continue
                _safe_write(
                    active_out,
                    "unknown key; valid actions: [s] suppress, [q] quarantine, [b] baseline, "
                    "[n] next, [p] prev, [x] save & exit\n",
                )
        except KeyboardInterrupt:
            interrupted = True
            _safe_write(active_out, "\nreview interrupted; saved decisions remain sealed\n")

    unresolved = sum(1 for entry in items if not entry.resolved_action)
    _safe_write(
        active_out,
        f"review complete: {suppressed} suppressed, {quarantined} quarantined, "
        f"{baselined} baselined, {unresolved} unresolved\n",
    )
    _safe_write(active_out, _render_scorecard_footer(root_path))
    exit_code = EXIT_OK if (unresolved == 0 and not interrupted and not tampered_states) else EXIT_REVIEW_REQUIRED
    return ReviewOutcome(
        exit_code=exit_code,
        mode="interactive",
        total=total,
        unresolved=unresolved,
        suppressed=suppressed,
        quarantined=quarantined,
        baselined=baselined,
        tampered_states=tampered_states,
    )


__all__ = [
    "EXIT_OK",
    "EXIT_REVIEW_REQUIRED",
    "EXIT_USAGE",
    "ReviewItem",
    "ReviewOutcome",
    "collect_review_items",
    "run_review",
    "terminal_guard",
]
