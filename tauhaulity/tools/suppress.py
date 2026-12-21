"""Reviewable, AST-pinned, and expiring finding suppression for the artifact scanner.

A scanner that cannot be run on its own codebase is not shippable, but a blanket
exemption for the tool's own files would be dishonest. This module implements the
narrow middle ground: an operator reviews the current findings, records a written
reason for the ones that are intentional, and every other finding keeps firing.
Five properties make that decision reviewable instead of silent:

* the unit of suppression is a fingerprint over kind, rel_path, symbol and
  ast_body_sha256, where symbol is the enclosing function or class resolved from
  the AST and ast_body_sha256 hashes ``ast.dump(node, include_attributes=False)``
  (or raw file bytes for non-Python artifacts). Whitespace, comments, blank lines,
  and line-number shifts keep the hash unchanged; any AST/logic mutation inside the
  enclosing scope immediately invalidates the grant as ``STALE_SUPPRESSION``;
* every suppression expires after a bounded TTL (default 90 days, range 1..365)
  unless the operator explicitly records ``no_expiry=True`` with confirmation.
  Expired records and legacy v1 hashless entries never silently suppress;
* every entry carries the reviewer's reason and add() refuses an empty one, so a
  suppression can never be an anonymous mute;
* the file is cryptographically sealed with an embedded ``_seal`` object and
  fails closed on read: a missing file yields an empty store, while an
  unsigned, corrupt, hand-edited, symlinked, or wrong-key store reports
  ``STATE_TAMPERED`` and degrades to "no suppressions", never to a crash and
  never to a silent acceptance;
* the file is written atomically with 0600 permissions and carries a schema
  version plus generator stamp, mirroring .tauhaulity/allowlist.json.

The store lives at <project>/.tauhaulity/suppressions.json. The artifact scanner
imports filter_findings lazily, and this module imports the scanner lazily too, so
neither module creates an import cycle or breaks a partial checkout.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import hmac
import os
import re
import stat
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Final, Protocol

from tauhaulity.core.fs_guard import is_safe_contained, safe_resolve_dir
from tauhaulity.core.state_seal import (
    STATUS_TAMPERED,
    SUPPRESS_STORE_NAME,
    HybridVerifyKey,
    StateSealError,
    StateVerificationResult,
    format_remediation_message,
    verify_state_file,
    write_sealed_json,
)

SUPPRESS_DIRNAME = ".tauhaulity"
SUPPRESS_FILENAME = "suppressions.json"
SUPPRESS_VERSION = 2
GENERATOR = "tauhaulity.tools.suppress"

DEFAULT_TTL_DAYS: Final[int] = 90
MIN_TTL_DAYS: Final[int] = 1
MAX_TTL_DAYS: Final[int] = 365
STALE_SUPPRESSION_CODE: Final[str] = "STALE_SUPPRESSION"

_MAX_HASH_FILE_BYTES: Final[int] = 16 * 1024 * 1024
_HEX_DIGEST_LEN: Final[int] = 64
_HEX_CHARS_LOWER: Final[frozenset[str]] = frozenset("0123456789abcdef")
_TTL_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[0-9]+[dD]?$")
_MAX_TTL_DIGITS: Final[int] = 10
_UNSET: Final[object] = object()


class SuppressionError(ValueError):
    """Raised when a suppression, TTL specification, or the store is invalid."""


class SuppressibleFinding(Protocol):
    """Structural type shared by ArtifactFinding and FindingKey."""

    rel_path: str
    kind: str
    symbol: str


def _utc_now_dt() -> datetime:
    """Return the current UTC instant."""

    return datetime.now(timezone.utc)


def _format_utc(moment: datetime) -> str:
    """Format a timezone-aware datetime as ISO 8601 UTC with second precision."""

    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def _normalize_now(now: datetime | None) -> datetime:
    """Validate and normalize an injected clock instant to UTC.

    Raises:
        SuppressionError: When ``now`` is not a timezone-aware datetime.
    """

    if now is None:
        return _utc_now_dt()
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise SuppressionError("suppression clock timestamp must be a timezone-aware datetime")
    return now.astimezone(timezone.utc)


def _parse_iso_utc(raw: object) -> datetime | None:
    """Parse a timezone-aware ISO 8601 timestamp into UTC, or return None."""

    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _is_valid_sha256_hex(value: object) -> bool:
    """Return True only for a 64-character lowercase hexadecimal SHA-256 digest."""

    return (
        isinstance(value, str)
        and len(value) == _HEX_DIGEST_LEN
        and all(ch in _HEX_CHARS_LOWER for ch in value)
    )


def _normalize_rel_path(value: object) -> str:
    """Render a path as forward slash separated text without raising."""

    return str(value or "").replace(chr(92), "/")


def _validate_ttl_days(ttl_days: object) -> int:
    """Validate an integer TTL bound, rejecting booleans and out-of-range values."""

    if isinstance(ttl_days, bool) or not isinstance(ttl_days, int):
        raise SuppressionError(
            f"TTL days must be an integer between {MIN_TTL_DAYS} and {MAX_TTL_DAYS}"
        )
    if not MIN_TTL_DAYS <= ttl_days <= MAX_TTL_DAYS:
        raise SuppressionError(
            f"TTL days must be between {MIN_TTL_DAYS} and {MAX_TTL_DAYS}, got {ttl_days}"
        )
    return ttl_days


def parse_ttl_days(spec: str) -> int:
    """Parse a suppression TTL string such as ``"90d"`` or ``"30"`` into days.

    Parameters:
        spec: ASCII digits optionally suffixed with ``d`` or ``D``.

    Returns:
        Validated integer day count in ``MIN_TTL_DAYS..MAX_TTL_DAYS``.

    Raises:
        SuppressionError: When ``spec`` is non-string, bool, empty, malformed,
            float-like, zero, negative, or exceeds ``MAX_TTL_DAYS``.
    """

    if isinstance(spec, bool) or not isinstance(spec, str):
        raise SuppressionError("TTL must be a string such as '90d'")
    stripped = spec.strip()
    if not stripped or len(stripped) > _MAX_TTL_DIGITS + 1 or not _TTL_PATTERN.fullmatch(stripped):
        raise SuppressionError(
            f"invalid TTL specification; expected integer days in {MIN_TTL_DAYS}d-{MAX_TTL_DAYS}d"
        )
    digits = stripped[:-1] if stripped[-1] in ("d", "D") else stripped
    if len(digits) > _MAX_TTL_DIGITS:
        raise SuppressionError(
            f"invalid TTL specification; expected integer days in {MIN_TTL_DAYS}d-{MAX_TTL_DAYS}d"
        )
    days = int(digits, 10)
    return _validate_ttl_days(days)


def _is_safe_rel_path(rel_path: str) -> bool:
    """Return True only for a non-empty relative path without traversal or drive prefixes."""

    if not rel_path or "\x00" in rel_path:
        return False
    normalized = _normalize_rel_path(rel_path)
    if normalized.startswith("/") or normalized.startswith("//"):
        return False
    if (
        len(normalized) >= 2
        and normalized[1] == ":"
        and normalized[0].isascii()
        and normalized[0].isalpha()
    ):
        return False
    if ".." in normalized.split("/"):
        return False
    rel_obj = Path(normalized)
    return not (rel_obj.is_absolute() or ".." in rel_obj.parts or not rel_obj.parts)


def _safe_read_contained_bytes(root: Path, rel_path: str) -> tuple[Path, bytes] | None:
    """Read bounded bytes for ``rel_path`` inside ``root`` without following symlinks."""

    if not isinstance(rel_path, str) or not _is_safe_rel_path(rel_path):
        return None
    normalized = _normalize_rel_path(rel_path)
    rel_obj = Path(normalized)
    root_resolved = safe_resolve_dir(root)
    if root_resolved is None:
        return None

    # Walk every path segment so an in-root directory symlink or junction cannot redirect reads.
    current = root_resolved
    for part in rel_obj.parts:
        if part in ("", "."):
            continue
        if part == "..":
            return None
        current = current / part
        try:
            if current.is_symlink() or current.is_junction():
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
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_HASH_FILE_BYTES:
            return None
        handle = os.fdopen(fd, "rb")
        fd = -1  # Ownership transferred to handle.
        with handle:
            # Read one extra byte to fail closed if the file grows past the cap after fstat.
            data = handle.read(_MAX_HASH_FILE_BYTES + 1)
    except OSError:
        return None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
    if len(data) > _MAX_HASH_FILE_BYTES:
        return None
    return resolved, data


def _find_ast_symbol_nodes(tree: ast.AST, symbol: str) -> tuple[ast.AST, ...]:
    """Return matching FunctionDef, AsyncFunctionDef, or ClassDef AST nodes.

    Exact qualified-name matches (for example ``"Foo.bar"`` or top-level ``"bar"``)
    take priority. When ``symbol`` is a bare identifier with no dot and no
    top-level match exists, nested definitions are returned only when they all
    live in a single enclosing scope; ambiguous matches across distinct scopes
    fail closed by returning ``()``. Iterative traversal avoids recursion
    limits on deep syntax trees.
    """

    exact_matches: list[ast.AST] = []
    bare_matches: list[ast.AST] = []
    bare_scope_nodes: set[ast.AST] = set()
    is_bare = "." not in symbol
    stack: list[tuple[ast.AST, tuple[str, ...], ast.AST]] = [(tree, (), tree)]
    while stack:
        node, scope, enclosing = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            qual_parts = scope + (node.name,)
            qualname = ".".join(qual_parts)
            if qualname == symbol:
                exact_matches.append(node)
            elif is_bare and node.name == symbol:
                bare_matches.append(node)
                bare_scope_nodes.add(enclosing)
            for child in reversed(list(ast.iter_child_nodes(node))):
                stack.append((child, qual_parts, node))
        else:
            for child in reversed(list(ast.iter_child_nodes(node))):
                stack.append((child, scope, enclosing))
    if exact_matches:
        return tuple(exact_matches)
    if is_bare and len(bare_scope_nodes) > 1:
        return ()
    return tuple(bare_matches)


def compute_ast_body_sha256(root: Path, rel_path: str, symbol: str) -> str:
    """Compute a format-invariant AST SHA-256 digest for one finding location.

    For Python files (``.py``), source is decoded with ``utf-8-sig`` so a UTF-8
    BOM never breaks parsing. When ``symbol`` is non-empty, matching enclosing
    functions, async functions, or classes are dumped via
    ``ast.dump(node, include_attributes=False)``, keeping hashes invariant across
    comments, blank lines, formatting reflows, and line-number shifts while
    invalidating immediately on any AST/logic mutation. File-level Python findings
    (``symbol == ""``) hash the dumped module tree; non-Python artifacts hash
    their bounded raw bytes.

    Parameters:
        root: Project root containing ``rel_path``.
        rel_path: Project-relative path to the file.
        symbol: Enclosing qualified or bare symbol name, or empty for file level.

    Returns:
        64-character lowercase hexadecimal SHA-256 digest, or ``""`` when the
        file is missing, symlinked, escapes ``root``, exceeds the size cap, or
        the requested symbol no longer exists in the AST.
    """

    loaded = _safe_read_contained_bytes(root, rel_path)
    if loaded is None:
        return ""
    resolved, raw = loaded
    symbol_text = str(symbol or "")

    # Non-Python artifacts (such as .pkl, .pyc, pyproject.toml, requirements.txt)
    # cannot be AST-parsed; dependency findings may also carry a package name in symbol.
    if resolved.suffix.lower() != ".py":
        return hashlib.sha256(raw).hexdigest()

    try:
        source = raw.decode("utf-8-sig")
        tree = ast.parse(source, filename=_normalize_rel_path(rel_path))
    except (UnicodeDecodeError, SyntaxError, ValueError, RecursionError):
        # Syntax-broken files can still emit regex file-level findings, whereas a
        # symbol-scoped finding cannot be verified without a valid AST.
        if not symbol_text:
            return hashlib.sha256(raw).hexdigest()
        return ""

    try:
        if not symbol_text:
            dumped = ast.dump(tree, include_attributes=False)
            return hashlib.sha256(dumped.encode("utf-8")).hexdigest()
        matches = _find_ast_symbol_nodes(tree, symbol_text)
        if not matches:
            return ""
        if len(matches) == 1:
            dumped = ast.dump(matches[0], include_attributes=False)
        else:
            # Combining duplicate definitions guarantees mutating any branch invalidates the pin.
            dumped = "\n".join(ast.dump(node, include_attributes=False) for node in matches)
    except RecursionError:
        return ""
    return hashlib.sha256(dumped.encode("utf-8")).hexdigest()


def suppression_path(root: Path) -> Path:
    """Return the conventional suppression store path for a project root."""

    return Path(root) / SUPPRESS_DIRNAME / SUPPRESS_FILENAME


def fingerprint_finding(
    rel_path: str,
    kind: str,
    symbol: str,
    ast_body_sha256: str = "",
) -> str:
    """Return the stable fingerprint of one suppressible finding.

    When ``ast_body_sha256`` is non-empty, the fingerprint hashes NUL-delimited
    ``kind\x00rel_path\x00symbol\x00ast_body_sha256``. Leaving ``ast_body_sha256``
    empty uses the NUL-delimited ``kind\x00rel_path\x00symbol`` form solely for
    compatibility and v1 record lookup; empty-hash records never authorize
    silent suppression.

    Parameters:
        rel_path: Project relative path, forward slash separated.
        kind: Finding family such as dangerous_api or pickle_unsafe.
        symbol: Enclosing function or class name, empty for file level findings.
        ast_body_sha256: Optional 64-char SHA-256 AST/content digest.

    Returns:
        Lower case hexadecimal SHA-256 digest, 64 characters wide.
    """

    parts = [
        str(kind or ""),
        _normalize_rel_path(rel_path),
        str(symbol or ""),
    ]
    digest_pin = str(ast_body_sha256 or "").lower()
    if digest_pin:
        parts.append(digest_pin)
    material = "\x00".join(parts)
    return hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()


@dataclass(frozen=True, slots=True)
class FindingKey:
    """Identity of one finding as a reviewer sees it.

    Attributes:
        rel_path: Project relative path, forward slash separated.
        kind: Finding family reported by the scanner.
        line_no: One based source line, or None for file level findings.
        symbol: Enclosing function or class name, empty for file level findings.
        ast_body_sha256: Format-invariant AST body or raw content SHA-256 hex digest.
    """

    rel_path: str
    kind: str
    line_no: int | None
    symbol: str
    ast_body_sha256: str = ""

    @property
    def fingerprint(self) -> str:
        """Stable suppression fingerprint; independent of line_no."""

        return fingerprint_finding(
            self.rel_path,
            self.kind,
            self.symbol,
            self.ast_body_sha256,
        )


@dataclass(frozen=True, slots=True)
class SuppressionEntry:
    """One reviewed suppression recorded in the store.

    Attributes:
        fingerprint: Stored SHA-256 hex digest, recomputed on load.
        kind: Finding family this entry accepts.
        rel_path: Project relative path, forward slash separated.
        symbol: Enclosing function or class name, empty for file level findings.
        reason: Reviewer supplied justification; never empty.
        created_at: UTC ISO timestamp of the acceptance.
        ast_body_sha256: Pinned 64-char lowercase hex AST/content SHA-256 digest.
        expires_at: UTC ISO 8601 expiration timestamp, empty only for legacy or no-expiry entries.
        no_expiry: Explicit opt-out from TTL expiration.
    """

    fingerprint: str
    kind: str
    rel_path: str
    symbol: str
    reason: str
    created_at: str
    ast_body_sha256: str = ""
    expires_at: str = ""
    no_expiry: bool = False


@dataclass(frozen=True, slots=True)
class StaleSuppression:
    """A stored suppression that can no longer silence findings.

    Attributes:
        entry: Stored suppression entry that failed freshness validation.
        reason: Human-readable explanation for why the grant is stale.
        code: Stable machine-readable status code (``STALE_SUPPRESSION``).
    """

    entry: SuppressionEntry
    reason: str
    code: str = STALE_SUPPRESSION_CODE


def _entry_from(raw: object, fallback_stamp: str) -> SuppressionEntry | None:
    """Coerce one JSON record into a SuppressionEntry, or None when unusable.

    The fingerprint is recomputed from kind, rel_path, symbol, and ast_body_sha256
    instead of being trusted from the file. Strict field types are enforced for
    ``no_expiry`` (exact bool), ``expires_at`` (timezone-aware ISO 8601 when
    non-empty), and ``ast_body_sha256`` (64 lowercase hex chars when non-empty).
    Legacy v1 records missing those optional fields remain readable so callers
    can report them explicitly as ``STALE_SUPPRESSION`` rather than dropping them
    without explanation.
    """

    if not isinstance(raw, Mapping):
        return None
    kind = raw.get("kind")
    rel_path = raw.get("rel_path")
    reason = raw.get("reason")
    symbol = raw.get("symbol")
    if not isinstance(kind, str) or not kind:
        return None
    if not isinstance(rel_path, str) or not _is_safe_rel_path(rel_path):
        return None
    if not isinstance(reason, str) or not reason.strip():
        return None
    if symbol is not None and not isinstance(symbol, str):
        return None

    ast_hash = ""
    if "ast_body_sha256" in raw:
        raw_hash = raw.get("ast_body_sha256")
        if not isinstance(raw_hash, str):
            return None
        if raw_hash:
            if not _is_valid_sha256_hex(raw_hash):
                return None
            ast_hash = raw_hash

    no_expiry = False
    if "no_expiry" in raw:
        raw_no_expiry = raw.get("no_expiry")
        if not isinstance(raw_no_expiry, bool):
            return None
        no_expiry = raw_no_expiry

    expires_at = ""
    if "expires_at" in raw:
        raw_expires = raw.get("expires_at")
        if not isinstance(raw_expires, str):
            return None
        if raw_expires:
            if _parse_iso_utc(raw_expires) is None:
                return None
            expires_at = raw_expires.strip()

    normalized_path = _normalize_rel_path(rel_path)
    symbol_text = symbol if isinstance(symbol, str) else ""
    stamp = raw.get("created_at")
    created_at = stamp if isinstance(stamp, str) and stamp else fallback_stamp
    return SuppressionEntry(
        fingerprint=fingerprint_finding(normalized_path, kind, symbol_text, ast_hash),
        kind=kind,
        rel_path=normalized_path,
        symbol=symbol_text,
        reason=reason.strip(),
        created_at=created_at,
        ast_body_sha256=ast_hash,
        expires_at=expires_at,
        no_expiry=no_expiry,
    )


def _evaluate_entry_staleness(
    entry: SuppressionEntry,
    root: Path,
    now_dt: datetime,
    live_hash_cache: dict[tuple[str, str], str],
) -> StaleSuppression | None:
    """Validate one suppression entry against clock and live disk AST hash."""

    if not _is_valid_sha256_hex(entry.ast_body_sha256):
        return StaleSuppression(
            entry=entry,
            reason="missing AST body hash (legacy v1 record)",
        )
    if not entry.no_expiry:
        if not entry.expires_at:
            return StaleSuppression(
                entry=entry,
                reason="missing expiry timestamp",
            )
        expires_dt = _parse_iso_utc(entry.expires_at)
        if expires_dt is None or now_dt >= expires_dt:
            return StaleSuppression(
                entry=entry,
                reason="suppression expired",
            )
    cache_key = (entry.rel_path, entry.symbol)
    if cache_key not in live_hash_cache:
        live_hash_cache[cache_key] = compute_ast_body_sha256(
            root,
            entry.rel_path,
            entry.symbol,
        )
    live_hash = live_hash_cache[cache_key]
    if not live_hash or not hmac.compare_digest(live_hash, entry.ast_body_sha256):
        return StaleSuppression(
            entry=entry,
            reason="AST body hash mismatch -- enclosing code changed",
        )
    return None


def _is_time_expired(entry: SuppressionEntry, now_dt: datetime) -> bool:
    """Return True when an entry lacks a valid unexpired TTL and is not no_expiry."""

    if entry.no_expiry:
        return False
    expires_dt = _parse_iso_utc(entry.expires_at)
    return expires_dt is None or now_dt >= expires_dt


def _sort_entries(entries: Iterable[SuppressionEntry]) -> list[SuppressionEntry]:
    """Order entries deterministically for a reviewable diff."""

    return sorted(
        entries,
        key=lambda entry: (entry.rel_path, entry.kind, entry.symbol, entry.fingerprint),
    )


class SuppressionStore:
    """Read and write the reviewed suppression list of one project.

    Attributes:
        path: Conventional store path, even when the file is absent.
    """

    def __init__(self, root: Path) -> None:
        self._root = Path(root)
        self._path = suppression_path(self._root)

    @property
    def root(self) -> Path:
        """Project root this store belongs to."""

        return self._root

    @property
    def path(self) -> Path:
        """Conventional suppression file path, even when the file is absent."""

        return self._path

    def load_with_status(
        self,
        *,
        key: bytes | None = None,
        hybrid_verify_key: HybridVerifyKey | None = None,
    ) -> tuple[list[SuppressionEntry], StateVerificationResult]:
        """Verify and load every structurally valid suppression alongside seal status.

        Absent files return ``([], status="absent")``. Unsigned, bare-list,
        malformed, duplicate-key, symlinked, wrong-key, or tampered files return
        ``([], status="STATE_TAMPERED")`` so no untrusted entry can ever silence
        a finding.
        """

        result = verify_state_file(
            self._path,
            SUPPRESS_STORE_NAME,
            key=key,
            hybrid_verify_key=hybrid_verify_key,
        )
        if result.is_absent:
            return [], result
        if result.is_tampered or result.payload is None:
            return [], result
        payload = result.payload
        stamp = payload.get("created_at")
        fallback_stamp = stamp if isinstance(stamp, str) else ""
        raw_entries = payload.get("entries")
        if not isinstance(raw_entries, list):
            return (
                [],
                StateVerificationResult(
                    status=STATUS_TAMPERED,
                    store_name=SUPPRESS_STORE_NAME,
                    path=self._path,
                    reason="suppressions 'entries' must be a list",
                    payload=None,
                    key_source=result.key_source,
                ),
            )
        entries: dict[str, SuppressionEntry] = {}
        for raw in raw_entries:
            entry = _entry_from(raw, fallback_stamp)
            if entry is None or entry.fingerprint in entries:
                continue
            entries[entry.fingerprint] = entry
        return _sort_entries(entries.values()), result

    def load(
        self,
        *,
        key: bytes | None = None,
        hybrid_verify_key: HybridVerifyKey | None = None,
    ) -> list[SuppressionEntry]:
        """Load every cryptographically verified suppression for the project.

        Every failure path (including unsigned or tampered files) returns an
        empty list rather than raising: the scanner must not crash because the
        store is unreadable, and it must not suppress anything it could not
        verify.
        """

        entries, _status = self.load_with_status(
            key=key,
            hybrid_verify_key=hybrid_verify_key,
        )
        return entries

    def inspect_staleness(
        self,
        *,
        now: datetime | None = None,
        key: bytes | None = None,
        hybrid_verify_key: HybridVerifyKey | None = None,
    ) -> tuple[list[SuppressionEntry], list[StaleSuppression]]:
        """Partition stored entries into active grants and stale suppressions."""

        now_dt = _normalize_now(now)
        entries = self.load(key=key, hybrid_verify_key=hybrid_verify_key)
        live_hash_cache: dict[tuple[str, str], str] = {}
        active: list[SuppressionEntry] = []
        stale: list[StaleSuppression] = []
        for entry in entries:
            verdict = _evaluate_entry_staleness(entry, self._root, now_dt, live_hash_cache)
            if verdict is not None:
                stale.append(verdict)
            else:
                active.append(entry)
        return active, stale

    def add(
        self,
        entries: Iterable[SuppressibleFinding],
        reason: str,
        *,
        key: bytes | None = None,
        ttl_days: int | None | object = _UNSET,
        no_expiry: bool = False,
        now: datetime | None = None,
    ) -> int:
        """Record reviewed AST-pinned suppressions, keeping active grants intact.

        An active ``no_expiry=True`` entry may be tightened to a finite TTL by
        re-adding it with ``no_expiry=False``.

        Parameters:
            entries: Findings the reviewer accepted, usually produced by
                list_suppression_candidates().
            reason: Non-empty justification stored on every new entry.
            key: Optional explicit root signing key overriding env/machine key.
            ttl_days: Expiration window in days (``1..365``; default ``90``).
                Omit or pass ``None`` when ``no_expiry=True``.
            no_expiry: When True, record a non-expiring suppression.
            now: Optional timezone-aware UTC instant for deterministic timestamps.

        Returns:
            Number of fingerprints added, renewed, or tightened in this call.

        Raises:
            SuppressionError: When the reason is empty, expiry options conflict or
                are out of range, ``now`` is naive, or a finding's AST body hash
                cannot be computed from disk.
        """

        clean_reason = " ".join(str(reason or "").split())
        if not clean_reason:
            raise SuppressionError("a suppression requires a non-empty reason")
        if not isinstance(no_expiry, bool):
            raise SuppressionError("no_expiry must be a boolean")
        if no_expiry:
            if ttl_days is not _UNSET and ttl_days is not None:
                if isinstance(ttl_days, bool) or not isinstance(ttl_days, int):
                    raise SuppressionError("cannot combine no_expiry=True with invalid ttl_days")
                raise SuppressionError(
                    "cannot combine no_expiry=True with an explicit ttl_days"
                )
            expires_at = ""
            now_dt = _normalize_now(now)
        else:
            effective_ttl = (
                DEFAULT_TTL_DAYS
                if ttl_days is _UNSET or ttl_days is None
                else _validate_ttl_days(ttl_days)
            )
            now_dt = _normalize_now(now)
            expires_at = _format_utc(now_dt + timedelta(days=effective_ttl))

        existing, status = self.load_with_status(key=key)
        if status.is_tampered:
            print(format_remediation_message(status), file=sys.stderr)
        previous = {entry.fingerprint: entry for entry in existing}
        created_at = _format_utc(now_dt)
        added = 0
        for item in entries:
            rel_path = _normalize_rel_path(getattr(item, "rel_path", ""))
            kind = str(getattr(item, "kind", "") or "")
            symbol = str(getattr(item, "symbol", "") or "")
            if not rel_path or not kind:
                raise SuppressionError("a suppression requires a kind and a relative path")
            # Always recompute from disk so callers cannot pin forged or nonexistent code.
            ast_hash = compute_ast_body_sha256(self._root, rel_path, symbol)
            if not ast_hash:
                raise SuppressionError(
                    f"cannot compute AST body hash for {rel_path} ({symbol or '<module>'})"
                )
            fingerprint = fingerprint_finding(rel_path, kind, symbol, ast_hash)
            existing_entry = previous.get(fingerprint)
            if existing_entry is not None and not _is_time_expired(existing_entry, now_dt):
                # Allow tightening an active non-expiring grant down to a finite TTL.
                if not (existing_entry.no_expiry and not no_expiry):
                    continue
            previous[fingerprint] = SuppressionEntry(
                fingerprint=fingerprint,
                kind=kind,
                rel_path=rel_path,
                symbol=symbol,
                reason=clean_reason,
                created_at=created_at,
                ast_body_sha256=ast_hash,
                expires_at=expires_at,
                no_expiry=no_expiry,
            )
            added += 1
        if added:
            self._write(_sort_entries(previous.values()), key=key, now_iso=created_at)
        return added

    def remove_all(self) -> bool:
        """Delete the stored suppression list.

        Returns:
            True when a file was removed, False when nothing was there.
        """

        try:
            if (
                self._path.is_symlink()
                or self._path.is_junction()
                or not self._path.is_file()
            ):
                return False
            self._path.unlink()
            return True
        except OSError:
            return False

    def _write(
        self,
        entries: list[SuppressionEntry],
        *,
        key: bytes | None = None,
        now_iso: str | None = None,
    ) -> None:
        """Write the sealed v2 store atomically with owner-only permissions.

        Raises:
            SuppressionError: When the directory or the file cannot be written.
        """

        payload: dict[str, object] = {
            "version": SUPPRESS_VERSION,
            "generator": GENERATOR,
            "created_at": now_iso if now_iso is not None else _format_utc(_utc_now_dt()),
            "entries": [
                {
                    "fingerprint": entry.fingerprint,
                    "kind": entry.kind,
                    "rel_path": entry.rel_path,
                    "symbol": entry.symbol,
                    "ast_body_sha256": entry.ast_body_sha256,
                    "reason": entry.reason,
                    "created_at": entry.created_at,
                    "expires_at": entry.expires_at,
                    "no_expiry": entry.no_expiry,
                }
                for entry in entries
            ],
        }
        try:
            write_sealed_json(self._path, SUPPRESS_STORE_NAME, payload, key=key)
        except (OSError, StateSealError, TypeError, ValueError) as exc:
            raise SuppressionError(
                "cannot write suppression store " + str(self._path) + ": " + str(exc)
            ) from exc


def filter_findings_detailed(
    findings: Iterable[Any],
    store: SuppressionStore,
    *,
    now: datetime | None = None,
    key: bytes | None = None,
    hybrid_verify_key: HybridVerifyKey | None = None,
) -> tuple[list[Any], int, list[StaleSuppression]]:
    """Split findings into active items, suppressed count, and stale suppressions.

    Every stored entry is validated against both the injected/current UTC clock
    and the live disk ``ast_body_sha256`` so legacy v1, expired, or drifted
    grants are never honored silently and are always returned for review.

    Parameters:
        findings: ArtifactFinding objects, or anything with rel_path, kind, and
            an optional symbol attribute.
        store: Reviewed suppression store for the scanned project.
        now: Optional timezone-aware UTC instant for deterministic evaluation.
        key: Optional explicit root signing key overriding env/machine key.
        hybrid_verify_key: Optional hybrid verification key bundle for sealed reads.

    Returns:
        A ``(active_findings, suppressed_count, stale_suppressions)`` tuple.
    """

    now_dt = _normalize_now(now)
    loaded = store.load(key=key, hybrid_verify_key=hybrid_verify_key)
    findings_list = list(findings)
    if not loaded:
        return findings_list, 0, []

    live_hash_cache: dict[tuple[str, str], str] = {}
    accepted_entries: dict[str, SuppressionEntry] = {}
    accepted_keys: set[tuple[str, str, str]] = set()
    stale: list[StaleSuppression] = []
    for entry in loaded:
        verdict = _evaluate_entry_staleness(entry, store.root, now_dt, live_hash_cache)
        if verdict is not None:
            stale.append(verdict)
            continue
        accepted_entries[entry.fingerprint] = entry
        accepted_keys.add((entry.rel_path, entry.kind, entry.symbol))

    if not accepted_entries:
        return findings_list, 0, stale

    active: list[Any] = []
    suppressed = 0
    for finding in findings_list:
        try:
            rel_path = _normalize_rel_path(getattr(finding, "rel_path", ""))
            kind = str(getattr(finding, "kind", "") or "")
            symbol = str(getattr(finding, "symbol", "") or "")
        except (TypeError, ValueError, AttributeError):
            active.append(finding)
            continue
        if (rel_path, kind, symbol) not in accepted_keys:
            active.append(finding)
            continue
        cache_key = (rel_path, symbol)
        if cache_key not in live_hash_cache:
            live_hash_cache[cache_key] = compute_ast_body_sha256(
                store.root,
                rel_path,
                symbol,
            )
        live_hash = live_hash_cache[cache_key]
        if not live_hash:
            active.append(finding)
            continue
        fingerprint = fingerprint_finding(rel_path, kind, symbol, live_hash)
        if fingerprint in accepted_entries:
            suppressed += 1
        else:
            active.append(finding)
    return active, suppressed, stale


def filter_findings(
    findings: Iterable[Any],
    store: SuppressionStore,
    *,
    key: bytes | None = None,
    hybrid_verify_key: HybridVerifyKey | None = None,
) -> tuple[list[Any], int]:
    """Split findings into the ones still active and the reviewed suppressions.

    Delegates directly to :func:`filter_findings_detailed` so every caller gets
    fail-closed AST-body hash and TTL enforcement.
    """

    active, suppressed, _stale = filter_findings_detailed(
        findings,
        store,
        key=key,
        hybrid_verify_key=hybrid_verify_key,
    )
    return active, suppressed


def list_suppression_candidates(root: Path) -> list[FindingKey]:
    """Return the current scanner findings as reviewable suppression keys.

    This is the CLI hook: call it, show the keys (path, kind, line, symbol) to the
    operator, then pass the accepted subset to SuppressionStore.add() with a
    reason. Keys are deduplicated by fingerprint because the fingerprint excludes
    the line number, so two call sites inside the same function share one review
    decision.

    Raises:
        SuppressionError: When the artifact scanner is unavailable or the tree
            cannot be scanned.
    """

    try:
        from tauhaulity.tools import artifact_scan
    except ImportError as exc:
        raise SuppressionError("artifact scanner is unavailable: " + str(exc)) from exc
    root = Path(root)
    try:
        report = artifact_scan.scan_source_tree(root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise SuppressionError("cannot scan " + str(root) + ": " + str(exc)) from exc
    seen: set[str] = set()
    keys: list[FindingKey] = []
    hash_cache: dict[tuple[str, str], str] = {}
    for finding in report.findings:
        rel_path = _normalize_rel_path(getattr(finding, "rel_path", "") or "")
        kind = str(getattr(finding, "kind", "") or "")
        symbol = str(getattr(finding, "symbol", "") or "")
        cache_key = (rel_path, symbol)
        if cache_key not in hash_cache:
            hash_cache[cache_key] = compute_ast_body_sha256(root, rel_path, symbol)
        key = FindingKey(
            rel_path=rel_path,
            kind=kind,
            line_no=getattr(finding, "line_no", None),
            symbol=symbol,
            ast_body_sha256=hash_cache[cache_key],
        )
        if key.fingerprint in seen:
            continue
        seen.add(key.fingerprint)
        keys.append(key)
    keys.sort(key=lambda item: (item.rel_path, item.kind, item.symbol, item.line_no or 0))
    return keys
