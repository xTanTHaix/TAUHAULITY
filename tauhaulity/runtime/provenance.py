"""Content-hash project provenance for the PEP-578 runtime guard.

Replaces path-only ``site-packages`` checks with strict Allow-by-Hash
classification:

1. ``"stdlib"``: interpreter standard library modules, verified frozen stdlib
   modules, and interpreter-bundled ``lib-dynload`` / ``DLLs`` extensions that
   do not resolve under ``site-packages`` or ``dist-packages``.
2. ``"project"``: regular non-symlink Python source files under an armed
   project root whose canonical path AND live SHA-256 digest match the
   immutable ``ProjectSnapshot`` captured before untrusted code runs.
3. ``"untrusted_external"``: everything else, including ``site-packages``,
   ``dist-packages``, ``vendor/``, ``/tmp``, files dropped or mutated after
   snapshot creation (even with restored ``mtime``/size), third-party
   ``.so``/``.pyd`` extensions, spoofed ``<frozen ...>`` filenames, and
   unattributed dynamic ``<string>`` frames.

Why ``hashlib.sha256`` instead of ``tauhaulity.primitives.loader``:
    This module runs inside early ``sitecustomize`` bootstrap and inside the
    PEP-578 audit hook. Importing the ctypes/native loader there would risk
    import cycles, extra filesystem probes, and recursive audit events, while
    CPython's C-backed ``hashlib.sha256`` is already fast enough for Python
    source trees.

Why live SHA-256 on enforcement checks:
    Enforcement paths (``socket.connect``, ``socket.getaddrinfo``,
    ``subprocess.Popen``, ``os.system``/``os.exec``/``os.spawn``, and reads of
    sensitive credential files) are cold syscall paths compared to dormant or
    watch-mode events. Re-hashing candidate snapshot files on those checks
    closes same-second and ``os.utime``-preserving TOCTOU edits completely.
    Non-snapshot files (``site-packages``, ``/tmp``, ``vendor/``) fail in
    one O(1) dictionary lookup with zero file I/O.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.machinery
import json
import os
import secrets
import site
import stat
import sys
import sysconfig
import threading
import time
import types
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Final

from tauhaulity.core.fs_guard import safe_walk_files

__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_FILE_BYTES",
    "ORIGIN_PROJECT",
    "ORIGIN_STDLIB",
    "ORIGIN_UNTRUSTED",
    "SKIP_DIRS",
    "SNAPSHOT_DIGEST_ENV",
    "SNAPSHOT_ENV",
    "SNAPSHOT_FILENAME",
    "SNAPSHOT_VERSION",
    "TRUSTED_SOURCE_EXTENSIONS",
    "UNTRUSTED_SUBDIRS",
    "ProjectSnapshot",
    "RuntimeRoots",
    "build_project_snapshot",
    "classify_origin_strict",
    "collect_runtime_roots",
    "is_dynamic_filename",
    "is_verified_frozen_stdlib",
    "load_snapshot_from_env",
    "normalize_real_path",
    "snapshot_to_env_file",
    "verify_file_provenance",
]

ORIGIN_STDLIB: Final[str] = "stdlib"
ORIGIN_PROJECT: Final[str] = "project"
ORIGIN_UNTRUSTED: Final[str] = "untrusted_external"

SNAPSHOT_ENV: Final[str] = "TAUHAULITY_PROJECT_SNAPSHOT"
SNAPSHOT_DIGEST_ENV: Final[str] = "TAUHAULITY_SNAPSHOT_DIGEST"
SNAPSHOT_FILENAME: Final[str] = ".tauhaulity_snapshot.json"
SNAPSHOT_VERSION: Final[int] = 1

DEFAULT_MAX_FILES: Final[int] = 5000
DEFAULT_MAX_BYTES: Final[int] = 64 * 1024 * 1024
DEFAULT_MAX_FILE_BYTES: Final[int] = 4 * 1024 * 1024
_MAX_SNAPSHOT_MANIFEST_BYTES: Final[int] = 16 * 1024 * 1024
_HASH_CHUNK_BYTES: Final[int] = 65536

TRUSTED_SOURCE_EXTENSIONS: Final[frozenset[str]] = frozenset({".py", ".pyw"})

#: Directory names that hold third-party or vendored code and must never be
#: hashed into the trusted project snapshot.
UNTRUSTED_SUBDIRS: Final[frozenset[str]] = frozenset(
    {
        "vendor",
        "vendored",
        "third_party",
        "third-party",
        "site-packages",
        "dist-packages",
        ".venv",
        "venv",
        "virtualenv",
        "node_modules",
    }
)

#: Directories excluded when walking project roots for snapshotting (VCS,
#: build outputs, caches, and untrusted third-party subtrees).
SKIP_DIRS: Final[frozenset[str]] = UNTRUSTED_SUBDIRS | frozenset(
    {
        ".git",
        "__pycache__",
        ".tauhaulity",
        "target",
        "build",
        "dist",
        ".tooling",
        ".tox",
        ".nox",
    }
)

_THIRD_PARTY_SEGMENTS: Final[frozenset[str]] = frozenset(
    {"site-packages", "dist-packages"}
)
_EXTENSION_SUFFIXES: Final[tuple[str, ...]] = tuple(
    suffix.lower() for suffix in importlib.machinery.EXTENSION_SUFFIXES
)
_HEX_CHARS: Final[frozenset[str]] = frozenset("0123456789abcdef")

_FROZEN_BOOTSTRAP_MODULES: Final[frozenset[str]] = frozenset(
    {
        "_frozen_importlib",
        "_frozen_importlib_external",
        "importlib._bootstrap",
        "importlib._bootstrap_external",
    }
)
_FROZEN_MODULE_ALIASES: Final[dict[str, str]] = {
    "importlib._bootstrap": "_frozen_importlib",
    "importlib._bootstrap_external": "_frozen_importlib_external",
}
_MAX_FROZEN_CODE_CACHE: Final[int] = 128
_MAX_FROZEN_CODE_ITEMS: Final[int] = 4096
_MAX_FROZEN_CODE_DEPTH: Final[int] = 4
_FROZEN_CODES_LOCK = threading.Lock()
_FROZEN_CODES_CACHE: dict[str, tuple[object, frozenset[types.CodeType]]] = {}

_MAX_JSON_DEPTH: Final[int] = 64

_ROOTS_LOCK = threading.Lock()
_RUNTIME_ROOTS_CACHE: RuntimeRoots | None = None
_RUNTIME_ROOTS_KEY: tuple[str, ...] | None = None


def normalize_real_path(
    path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
) -> str | None:
    """Resolve symlinks/8.3 aliases and normalize drive/case for comparisons.

    Returns ``None`` when ``path`` is empty or cannot be normalized.
    """

    try:
        text = os.fspath(path)
    except (TypeError, ValueError):
        return None
    if isinstance(text, bytes):
        try:
            text = text.decode(sys.getfilesystemencoding(), "replace")
        except (UnicodeDecodeError, LookupError):
            return None
    if not text:
        return None
    try:
        return os.path.normcase(os.path.realpath(text))
    except (OSError, ValueError):
        return None


def _is_link_or_junction(path: str) -> bool:
    """Return True if ``path`` itself is a symlink or Windows NTFS junction."""

    try:
        if os.path.islink(path):
            return True
        is_junction = getattr(os.path, "isjunction", None)
        if callable(is_junction) and is_junction(path):
            return True
    except (OSError, ValueError):
        return True
    return False


def _path_is_under(candidate: str, root: str) -> bool:
    """Return True when normalized ``candidate`` equals ``root`` or lies inside it."""

    if not candidate or not root:
        return False
    if candidate == root:
        return True
    try:
        return os.path.commonpath([candidate, root]) == root
    except (OSError, ValueError):
        return False


def _has_segment(path: str, segments: frozenset[str]) -> bool:
    """Return True if any exact path component matches ``segments``."""

    parts = path.replace("\\", "/").lower().split("/")
    return any(part in segments for part in parts if part)


def _is_hex_digest(value: object, length: int = 64) -> bool:
    """Return True when ``value`` is a lowercase hexadecimal string of ``length``."""

    return (
        isinstance(value, str)
        and len(value) == length
        and all(ch in _HEX_CHARS for ch in value)
    )


def _hash_regular_file_status(
    path: str, *, max_bytes: int
) -> tuple[str, int] | str:
    """Hash a regular non-symlink file using ``O_NOFOLLOW`` where available.

    Returns ``(sha256_hex, size_bytes)`` on success, or a status token:
    ``"symlink"`` (explicitly skipped), ``"too_large"`` (exceeds ``max_bytes``),
    ``"not_regular"``, or ``"error"`` (I/O failure).
    """

    if max_bytes < 0:
        return "too_large"
    if _is_link_or_junction(path):
        return "symlink"
    flags = os.O_RDONLY
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return "error"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "not_regular"
        if st.st_size > max_bytes:
            return "too_large"
        hasher = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=True) as handle:
            # Ownership of fd transferred to the file object.
            fd = -1
            while True:
                chunk = handle.read(_HASH_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return "too_large"
                hasher.update(chunk)
        return hasher.hexdigest(), total
    except (OSError, ValueError):
        return "error"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _sha256_regular_file(path: str, *, max_bytes: int) -> tuple[str, int] | None:
    """Hash a regular non-symlink file using ``O_NOFOLLOW`` where available.

    Returns ``(sha256_hex, size_bytes)`` or ``None`` if the path is not a
    readable regular file within ``max_bytes``.
    """

    result = _hash_regular_file_status(path, max_bytes=max_bytes)
    return result if isinstance(result, tuple) else None


def is_dynamic_filename(filename: str) -> bool:
    """Return True for synthetic dynamic code origins (``<string>``, ``<exec>``).

    Legitimate interpreter helpers such as ``collections.namedtuple`` and
    ``dataclasses`` compile helper methods with ``<string>``, while untrusted
    packages also use ``exec()`` to obscure network or file calls. Enforcement
    walks past dynamic frames to attribute them to their real caller and fails
    closed when no verified caller exists.
    """

    if not filename:
        return True
    return filename in {"<string>", "<stdin>", "<console>", "<exec>", "<input>"}


def _collect_module_codes(
    module: object, *, modname: str = ""
) -> frozenset[types.CodeType]:
    """Iteratively gather code objects owned by a loaded frozen stdlib module.

    Traversal is bounded in depth and count so inspection never stalls or
    recurses deeply. Nested ``CodeType`` constants (inner helpers, closures,
    comprehensions) are included so legitimate frozen stdlib callbacks match.
    CPython frozen bootstrap modules and ``os.path`` expose alias names across
    ``__name__``, ``__spec__.name``, and class ``__module__`` attributes (for
    example ``importlib._bootstrap_external`` vs ``_frozen_importlib_external``),
    so all verified names for the module object are accepted.
    """

    mod_dict = getattr(module, "__dict__", None)
    if not isinstance(mod_dict, dict):
        return frozenset()
    allowed_mod_names: set[str] = set()
    if modname:
        allowed_mod_names.add(modname)
    actual_name = getattr(module, "__name__", None)
    if isinstance(actual_name, str) and actual_name:
        allowed_mod_names.add(actual_name)
    alias = _FROZEN_MODULE_ALIASES.get(modname)
    if alias:
        allowed_mod_names.add(alias)
    spec = getattr(module, "__spec__", None)
    spec_name = getattr(spec, "name", None)
    if isinstance(spec_name, str) and spec_name:
        allowed_mod_names.add(spec_name)

    codes: set[types.CodeType] = set()
    seen_ids: set[int] = {id(mod_dict)}
    stack: list[tuple[object, int]] = [(val, 0) for val in list(mod_dict.values())]
    processed = 0
    while stack and processed < _MAX_FROZEN_CODE_ITEMS:
        item, depth = stack.pop()
        processed += 1
        if isinstance(item, types.CodeType):
            if item in codes:
                continue
            codes.add(item)
            if depth < _MAX_FROZEN_CODE_DEPTH:
                for const in item.co_consts:
                    if isinstance(const, types.CodeType) and const not in codes:
                        stack.append((const, depth + 1))
            continue
        if isinstance(item, types.FunctionType):
            fn_code = getattr(item, "__code__", None)
            if isinstance(fn_code, types.CodeType) and fn_code not in codes:
                stack.append((fn_code, depth))
            continue
        if isinstance(item, (classmethod, staticmethod)):
            func = getattr(item, "__func__", None)
            if func is not None:
                stack.append((func, depth))
            continue
        if isinstance(item, property):
            for accessor in (item.fget, item.fset, item.fdel):
                if accessor is not None:
                    stack.append((accessor, depth))
            continue
        if isinstance(item, type) and depth < _MAX_FROZEN_CODE_DEPTH:
            item_id = id(item)
            if item_id in seen_ids:
                continue
            seen_ids.add(item_id)
            if getattr(item, "__module__", None) not in allowed_mod_names:
                continue
            cls_dict = getattr(item, "__dict__", None)
            if cls_dict is not None:
                for val in list(cls_dict.values()):
                    stack.append((val, depth + 1))
    return frozenset(codes)


def _frozen_module_codes(modname: str, loaded: object) -> frozenset[types.CodeType]:
    """Return cached verified code objects for ``loaded`` frozen module."""

    with _FROZEN_CODES_LOCK:
        cached = _FROZEN_CODES_CACHE.get(modname)
        if cached is not None and cached[0] is loaded:
            return cached[1]
    collected = _collect_module_codes(loaded, modname=modname)
    with _FROZEN_CODES_LOCK:
        if len(_FROZEN_CODES_CACHE) >= _MAX_FROZEN_CODE_CACHE:
            _FROZEN_CODES_CACHE.clear()
        _FROZEN_CODES_CACHE[modname] = (loaded, collected)
    return collected


def _resolve_frozen_module(modname: str) -> object | None:
    """Resolve a genuinely frozen stdlib module object by exact name."""

    alias = _FROZEN_MODULE_ALIASES.get(modname)
    loaded = sys.modules.get(modname)
    if loaded is None and alias is not None:
        loaded = sys.modules.get(alias)
    if loaded is None:
        return None
    spec = getattr(loaded, "__spec__", None)
    if getattr(spec, "origin", None) != "frozen":
        return None
    return loaded


def is_verified_frozen_stdlib(
    filename: str,
    code: types.CodeType | None = None,
) -> bool:
    """Return True only when ``<frozen NAME>`` matches a genuine frozen stdlib module.

    Prevents ``exec(compile(payload, '<frozen evil>', 'exec'))``, prefix spoofs
    such as ``'<frozen importlib._bootstrap_evil>'``, and forged code objects
    claiming ``'<frozen os>'`` from spoofing stdlib provenance.
    """

    if not isinstance(filename, str):
        return False
    if not (filename.startswith("<frozen ") and filename.endswith(">")):
        return False
    modname = filename[8:-1]
    if not modname or modname != modname.strip():
        return False
    is_bootstrap = modname in _FROZEN_BOOTSTRAP_MODULES
    if not is_bootstrap:
        stdlib_names: frozenset[str] = getattr(sys, "stdlib_module_names", frozenset())
        top_level = modname.split(".", 1)[0]
        if top_level not in stdlib_names:
            return False
    loaded = _resolve_frozen_module(modname)
    if loaded is None:
        return False
    if code is not None:
        if not isinstance(code, types.CodeType):
            return False
        return code in _frozen_module_codes(modname, loaded)
    return True


@dataclass(frozen=True, slots=True)
class RuntimeRoots:
    """Canonical interpreter roots separated into stdlib, dynload, and third-party."""

    stdlib_roots: tuple[str, ...]
    dynload_roots: tuple[str, ...]
    third_party_roots: tuple[str, ...]


def collect_runtime_roots(*, force_refresh: bool = False) -> RuntimeRoots:
    """Collect and cache canonical stdlib, dynload, and third-party roots.

    The cache key includes ``tuple(sys.path)`` so dynamic ``sys.path`` edits
    (such as tests inserting a synthetic ``site-packages`` directory) are
    observed immediately without risking stale classification. Holds
    ``_ROOTS_LOCK`` across lookup, computation, and store so concurrent
    ``sys.path`` mutations can never publish a stale entry.
    """

    global _RUNTIME_ROOTS_CACHE, _RUNTIME_ROOTS_KEY
    with _ROOTS_LOCK:
        path_key = tuple(sys.path)
        if (
            not force_refresh
            and _RUNTIME_ROOTS_CACHE is not None
            and _RUNTIME_ROOTS_KEY == path_key
        ):
            return _RUNTIME_ROOTS_CACHE

        stdlib_list: list[str] = []
        dynload_list: list[str] = []
        third_party_list: list[str] = []

        def _add_unique(bucket: list[str], raw: str | None) -> None:
            if not raw:
                return
            normalized = normalize_real_path(raw)
            if normalized and normalized not in bucket:
                bucket.append(normalized)

        base = getattr(sys, "base_prefix", sys.prefix)
        try:
            base_paths = sysconfig.get_paths(vars={"base": base, "platbase": base})
        except (OSError, ValueError, KeyError):
            base_paths = {}
        try:
            active_paths = sysconfig.get_paths()
        except (OSError, ValueError, KeyError):
            active_paths = {}

        for key in ("purelib", "platlib"):
            _add_unique(third_party_list, base_paths.get(key))
            _add_unique(third_party_list, active_paths.get(key))

        try:
            user_site = site.getusersitepackages()
        except (AttributeError, OSError, ValueError):
            user_site = None
        if isinstance(user_site, str):
            _add_unique(third_party_list, user_site)

        for entry in path_key:
            if not entry:
                continue
            if _has_segment(entry, _THIRD_PARTY_SEGMENTS) or _has_segment(
                entry, UNTRUSTED_SUBDIRS
            ):
                _add_unique(third_party_list, entry)

        for key in ("stdlib", "platstdlib"):
            raw = base_paths.get(key)
            _add_unique(stdlib_list, raw)
            if raw:
                _add_unique(dynload_list, os.path.join(raw, "lib-dynload"))

        os_file = getattr(os, "__file__", "") or ""
        if os_file and not os_file.startswith("<"):
            _add_unique(stdlib_list, os.path.dirname(os_file))

        if sys.platform == "win32":
            _add_unique(dynload_list, os.path.join(base, "DLLs"))
        else:
            _add_unique(dynload_list, os.path.join(base, "lib-dynload"))

        roots = RuntimeRoots(
            stdlib_roots=tuple(stdlib_list),
            dynload_roots=tuple(dynload_list),
            third_party_roots=tuple(third_party_list),
        )
        _RUNTIME_ROOTS_CACHE = roots
        _RUNTIME_ROOTS_KEY = path_key
        return roots


@dataclass(frozen=True, slots=True)
class ProjectSnapshot:
    """Immutable allow-by-hash snapshot of trusted project Python source files.

    Attributes:
        roots: Canonical resolved project roots scanned to build this snapshot.
        file_hashes: Immutable set of ``(canonical_path, sha256_hex)`` pairs.
        truncated: True when a file/byte budget was exceeded or manifest loading
            failed closed; unhashed files are never trusted.
        files_hashed: Count of source files recorded in ``file_hashes``.
        bytes_hashed: Total bytes hashed across ``file_hashes``.
    """

    roots: tuple[str, ...]
    file_hashes: frozenset[tuple[str, str]]
    truncated: bool = False
    files_hashed: int = 0
    bytes_hashed: int = 0
    _hash_map: Mapping[str, str] = field(
        init=False, repr=False, compare=False, hash=False
    )

    def __post_init__(self) -> None:
        lookup: dict[str, str] = {}
        for path, digest in self.file_hashes:
            lookup[path] = digest
        object.__setattr__(self, "_hash_map", MappingProxyType(lookup))

    def lookup_hash(self, canonical_path: str) -> str | None:
        """Return the expected SHA-256 hex digest for ``canonical_path``, or ``None``."""

        return self._hash_map.get(canonical_path)

    def contains_path(self, canonical_path: str) -> bool:
        """Return True when ``canonical_path`` lies under one of ``self.roots``."""

        return any(_path_is_under(canonical_path, root) for root in self.roots)

    def as_dict(self) -> dict[str, object]:
        """Serialize the snapshot deterministically for manifest export."""

        return {
            "version": SNAPSHOT_VERSION,
            "roots": list(self.roots),
            "files": sorted([path, digest] for path, digest in self.file_hashes),
            "truncated": bool(self.truncated),
            "files_hashed": int(self.files_hashed),
            "bytes_hashed": int(self.bytes_hashed),
        }


def _empty_fail_closed_snapshot() -> ProjectSnapshot:
    """Return an empty truncated snapshot that trusts zero project files."""

    return ProjectSnapshot(
        roots=(),
        file_hashes=frozenset(),
        truncated=True,
        files_hashed=0,
        bytes_hashed=0,
    )


def build_project_snapshot(
    roots: Iterable[str | os.PathLike[str]],
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    extensions: frozenset[str] = TRUSTED_SOURCE_EXTENSIONS,
    skip_dirs: frozenset[str] = SKIP_DIRS,
) -> ProjectSnapshot:
    """Build an immutable SHA-256 snapshot of Python files under ``roots``.

    Uses ``tauhaulity.core.fs_guard.safe_walk_files()`` so symlinks and
    junctions cannot escape project roots. Files inside ``UNTRUSTED_SUBDIRS``
    (including ``vendor/``, ``third_party/``, ``.venv/``, and
    ``site-packages/``) are excluded so vendored code is always classified as
    ``untrusted_external``.

    Parameters:
        roots: Project directories ordered by priority (explicit roots first).
        max_files: Maximum number of files hashed across all roots.
        max_bytes: Maximum cumulative bytes hashed across all roots.
        max_file_bytes: Maximum size of a single hashed source file.
        extensions: Lowercased file extensions eligible for hashing.
        skip_dirs: Directory names skipped during traversal.

    Returns:
        Immutable ``ProjectSnapshot``; sets ``truncated=True`` when any budget
        limit prevents completing traversal.
    """

    if max_files < 0 or max_bytes < 0 or max_file_bytes < 0:
        raise ValueError("snapshot budgets must not be negative")

    canonical_roots: list[str] = []
    root_paths: list[Path] = []
    for raw in roots:
        if not raw:
            continue
        norm = normalize_real_path(raw)
        if norm is None or norm in canonical_roots:
            continue
        # Never treat a site-packages or dist-packages directory itself as a
        # trusted project root even if passed via cwd or env.
        if _has_segment(norm, _THIRD_PARTY_SEGMENTS):
            continue
        canonical_roots.append(norm)
        root_paths.append(Path(norm))

    pairs: set[tuple[str, str]] = set()
    seen_paths: set[str] = set()
    files_hashed = 0
    bytes_hashed = 0
    truncated = False
    ext_lower = frozenset(ext.lower() for ext in extensions)

    for root_norm, root_path in zip(canonical_roots, root_paths, strict=True):
        if files_hashed >= max_files or bytes_hashed >= max_bytes:
            truncated = True
            break
        remaining_files = max_files - files_hashed
        # Walk strictly without following symlinks; skip_dirs already excludes
        # VCS, caches, venvs, and vendor/third_party directories. Pass None for
        # max_files because non-.py files should not consume the Python budget.
        for candidate in safe_walk_files(root_path, skip_dirs=skip_dirs):
            suffix = candidate.suffix.lower()
            if suffix not in ext_lower:
                continue
            cand_norm = normalize_real_path(candidate)
            if cand_norm is None or cand_norm in seen_paths:
                continue
            if not _path_is_under(cand_norm, root_norm):
                continue
            try:
                rel = os.path.relpath(cand_norm, root_norm)
            except ValueError:
                continue
            if _has_segment(rel, UNTRUSTED_SUBDIRS):
                continue
            if remaining_files <= 0 or bytes_hashed >= max_bytes:
                truncated = True
                break
            file_budget = min(max_file_bytes, max_bytes - bytes_hashed)
            digest_info = _hash_regular_file_status(cand_norm, max_bytes=file_budget)
            if not isinstance(digest_info, tuple):
                # Budget-skipped (including remaining max_bytes) or unreadable
                # regular files fail closed and mark the snapshot truncated
                # without issuing an extra stat() syscall.
                if digest_info in ("too_large", "error"):
                    truncated = True
                continue
            digest_hex, size = digest_info
            seen_paths.add(cand_norm)
            pairs.add((cand_norm, digest_hex))
            files_hashed += 1
            remaining_files -= 1
            bytes_hashed += size
        if truncated:
            break

    return ProjectSnapshot(
        roots=tuple(canonical_roots),
        file_hashes=frozenset(pairs),
        truncated=truncated,
        files_hashed=files_hashed,
        bytes_hashed=bytes_hashed,
    )


def _verify_canonical_provenance(
    filename: str,
    canonical: str,
    snapshot: ProjectSnapshot | None,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> bool:
    """Verify pre-canonicalized ``canonical`` against ``snapshot`` with live SHA-256."""

    if snapshot is None or not snapshot.file_hashes:
        return False
    expected = snapshot.lookup_hash(canonical)
    if expected is None:
        return False
    try:
        abs_path = os.path.abspath(filename)
    except (OSError, ValueError):
        return False
    # Reject direct file symlinks/junctions even when targeting inside root.
    if _is_link_or_junction(abs_path):
        return False
    matching_root = next(
        (root for root in snapshot.roots if _path_is_under(canonical, root)), None
    )
    if matching_root is None:
        return False
    try:
        rel = os.path.relpath(canonical, matching_root)
    except ValueError:
        return False
    if _has_segment(rel, UNTRUSTED_SUBDIRS):
        return False
    actual = _sha256_regular_file(canonical, max_bytes=max_file_bytes)
    if actual is None:
        return False
    return hmac.compare_digest(actual[0], expected)


def verify_file_provenance(
    filename: str,
    snapshot: ProjectSnapshot | None,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> bool:
    """Verify ``filename`` exists in ``snapshot`` and matches its live SHA-256.

    Fails closed on empty names, synthetic ``<...>`` markers, symlinks or
    junctions pointing anywhere, paths outside ``snapshot.roots``, files in
    ``UNTRUSTED_SUBDIRS`` relative to their root, missing snapshot entries,
    unreadable files, or content digest mismatches.
    """

    if snapshot is None or not snapshot.file_hashes:
        return False
    if not isinstance(filename, str) or not filename or filename.startswith("<"):
        return False
    canonical = normalize_real_path(filename)
    if canonical is None:
        return False
    return _verify_canonical_provenance(
        filename, canonical, snapshot, max_file_bytes=max_file_bytes
    )


def classify_origin_strict(
    filename: str,
    snapshot: ProjectSnapshot | None,
    *,
    runtime_roots: RuntimeRoots | None = None,
    code: types.CodeType | None = None,
) -> str:
    """Classify a frame filename under strict Allow-by-Hash provenance rules.

    Returns one of ``"stdlib"``, ``"project"``, or ``"untrusted_external"``.
    """

    if not isinstance(filename, str) or not filename:
        return ORIGIN_UNTRUSTED
    if filename.startswith("<"):
        if is_verified_frozen_stdlib(filename, code=code):
            return ORIGIN_STDLIB
        return ORIGIN_UNTRUSTED

    canonical = normalize_real_path(filename)
    if canonical is None:
        return ORIGIN_UNTRUSTED

    roots = runtime_roots if runtime_roots is not None else collect_runtime_roots()

    # Check third-party locations BEFORE stdlib because virtual environments and
    # system site-packages often sit underneath the interpreter prefix.
    if _has_segment(canonical, _THIRD_PARTY_SEGMENTS):
        return ORIGIN_UNTRUSTED
    for third_root in roots.third_party_roots:
        if _path_is_under(canonical, third_root):
            return ORIGIN_UNTRUSTED

    # Compiled extensions (.so/.pyd) are trusted only from interpreter dynload
    # directories (lib-dynload / DLLs), never from project or third-party trees.
    lower_name = canonical.lower()
    if _EXTENSION_SUFFIXES and lower_name.endswith(_EXTENSION_SUFFIXES):
        for dyn_root in roots.dynload_roots:
            if _path_is_under(canonical, dyn_root):
                if not _is_link_or_junction(filename):
                    return ORIGIN_STDLIB
                return ORIGIN_UNTRUSTED
        return ORIGIN_UNTRUSTED

    # Stdlib files must resolve under the interpreter's base stdlib roots and
    # not be direct symlinks pointing outside or impersonating stdlib.
    for std_root in roots.stdlib_roots:
        if _path_is_under(canonical, std_root):
            if not _is_link_or_junction(filename):
                return ORIGIN_STDLIB
            return ORIGIN_UNTRUSTED

    if _verify_canonical_provenance(filename, canonical, snapshot):
        return ORIGIN_PROJECT

    return ORIGIN_UNTRUSTED


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """JSON object_pairs_hook that rejects duplicate keys."""

    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def snapshot_to_env_file(
    snapshot: ProjectSnapshot,
    target_dir: str | os.PathLike[str],
    *,
    filename: str = SNAPSHOT_FILENAME,
) -> tuple[Path, str]:
    """Atomically write ``snapshot`` JSON into ``target_dir`` and return ``(path, sha256)``.

    Uses ``O_CREAT | O_EXCL | O_NOFOLLOW`` with ``0o600`` mode on POSIX for the
    temporary file followed by ``os.fsync()`` and ``os.replace()``.
    """

    if not isinstance(snapshot, ProjectSnapshot):
        raise TypeError("snapshot must be a ProjectSnapshot")
    if not filename or os.sep in filename or "/" in filename or "\\" in filename:
        raise ValueError("filename must be a single path component")

    directory = Path(target_dir)
    if not directory.is_dir() or _is_link_or_junction(str(directory)):
        raise ValueError(f"snapshot target directory is invalid: {directory}")

    payload_bytes = json.dumps(
        snapshot.as_dict(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    digest_hex = hashlib.sha256(payload_bytes).hexdigest()

    dest = directory / filename
    if _is_link_or_junction(str(dest)):
        raise ValueError(f"refusing to overwrite symlink/junction: {dest}")

    tmp = (
        directory
        / f".{filename}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(6)}.tmp"
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0)
    fd = -1
    created = False
    replaced = False
    try:
        fd = os.open(str(tmp), flags, 0o600)
        created = True
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as handle:
            fd = -1
            handle.write(payload_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        max_attempts = 5 if sys.platform == "win32" else 1
        for attempt in range(max_attempts):
            try:
                os.replace(str(tmp), str(dest))
                replaced = True
                break
            except PermissionError as exc:
                if (
                    sys.platform != "win32"
                    or getattr(exc, "winerror", None) not in (5, 32)
                    or attempt + 1 >= max_attempts
                ):
                    raise
                time.sleep(0.005 * (attempt + 1) + secrets.randbelow(5) * 0.001)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if created and not replaced:
            try:
                tmp.unlink()
            except OSError:
                pass
        raise
    return dest, digest_hex


def _json_depth_within_limit(text: str, max_depth: int = _MAX_JSON_DEPTH) -> bool:
    """Return False when JSON container nesting exceeds ``max_depth``."""

    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                return False
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and not in_string


def _parse_snapshot_payload(raw_bytes: bytes) -> ProjectSnapshot | None:
    """Strictly parse and validate snapshot manifest bytes."""

    try:
        text = raw_bytes.decode("utf-8")
        if not _json_depth_within_limit(text):
            return None
        data = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    version = data.get("version")
    if isinstance(version, bool) or version != SNAPSHOT_VERSION:
        return None
    roots_raw = data.get("roots")
    files_raw = data.get("files")
    truncated = data.get("truncated")
    files_hashed = data.get("files_hashed")
    bytes_hashed = data.get("bytes_hashed")
    if not isinstance(roots_raw, list) or not isinstance(files_raw, list):
        return None
    if not isinstance(truncated, bool):
        return None
    if isinstance(files_hashed, bool) or not isinstance(files_hashed, int) or files_hashed < 0:
        return None
    if isinstance(bytes_hashed, bool) or not isinstance(bytes_hashed, int) or bytes_hashed < 0:
        return None

    roots: list[str] = []
    for entry in roots_raw:
        if not isinstance(entry, str) or not entry:
            return None
        norm = normalize_real_path(entry)
        if norm is None:
            return None
        if norm not in roots:
            roots.append(norm)

    pairs: set[tuple[str, str]] = set()
    seen_paths: set[str] = set()
    for item in files_raw:
        if not isinstance(item, list) or len(item) != 2:
            return None
        path_raw, digest_raw = item
        if not isinstance(path_raw, str) or not path_raw:
            return None
        if not _is_hex_digest(digest_raw, 64):
            return None
        path_key = os.path.normcase(path_raw)
        if path_key in seen_paths:
            return None
        seen_paths.add(path_key)
        pairs.add((path_raw, digest_raw))

    if files_hashed != len(pairs):
        return None

    return ProjectSnapshot(
        roots=tuple(roots),
        file_hashes=frozenset(pairs),
        truncated=truncated,
        files_hashed=files_hashed,
        bytes_hashed=bytes_hashed,
    )


def load_snapshot_from_env(
    env: Mapping[str, str] | None = None,
) -> ProjectSnapshot | None:
    """Load and verify a parent-sealed ``ProjectSnapshot`` from environment vars.

    Returns ``None`` when ``TAUHAULITY_PROJECT_SNAPSHOT`` is unset. If the
    manifest path variable IS set, any missing/invalid digest, symlink escape,
    tampered content, or malformed JSON fails closed by returning an empty
    truncated ``ProjectSnapshot`` that trusts zero project files.
    """

    source = os.environ if env is None else env
    try:
        manifest_path = str(source.get(SNAPSHOT_ENV, "") or "").strip()
        expected_digest = str(source.get(SNAPSHOT_DIGEST_ENV, "") or "").strip().lower()
    except (AttributeError, OSError, TypeError):
        return None
    if not manifest_path:
        return None
    if not _is_hex_digest(expected_digest, 64):
        return _empty_fail_closed_snapshot()
    if _is_link_or_junction(manifest_path):
        return _empty_fail_closed_snapshot()

    flags = os.O_RDONLY
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(manifest_path, flags)
    except OSError:
        return _empty_fail_closed_snapshot()
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_SNAPSHOT_MANIFEST_BYTES:
            return _empty_fail_closed_snapshot()
        with os.fdopen(fd, "rb", closefd=True) as handle:
            fd = -1
            raw = handle.read(_MAX_SNAPSHOT_MANIFEST_BYTES + 1)
    except (OSError, ValueError):
        return _empty_fail_closed_snapshot()
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw) > _MAX_SNAPSHOT_MANIFEST_BYTES:
        return _empty_fail_closed_snapshot()
    actual_digest = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(actual_digest, expected_digest):
        return _empty_fail_closed_snapshot()

    parsed = _parse_snapshot_payload(raw)
    if parsed is None:
        return _empty_fail_closed_snapshot()
    return parsed
