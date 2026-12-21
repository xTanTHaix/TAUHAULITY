"""Cryptographic self-manifest generation and fail-closed verification.

Provides deterministic dual-hash (SHA-512 + BLAKE2b-512) canonical manifests
with domain-separated HMAC-SHA-512 sealing so packaged artifacts (wheels and
single-file ``.pyz`` zipapps) verify every module byte-for-byte while
unsealed source checkouts remain usable unless strict verification is enabled.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.resources
import json
import os
import re
import zipfile
import zipimport
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Final

MANIFEST_FILENAME: Final[str] = "_self_manifest.json"
MANIFEST_SCHEMA_VERSION: Final[int] = 1
MANIFEST_ENV_VAR: Final[str] = "TAUHAULITY_SELF_MANIFEST"

_PACKAGE_NAME: Final[str] = "tauhaulity"
_SELF_MANIFEST_RELPATH: Final[str] = f"{_PACKAGE_NAME}/{MANIFEST_FILENAME}"
_SEAL_DOMAIN_PREFIX: Final[bytes] = b"TAUHAULITY-SELF-MANIFEST-V1\x00"
_HEX_CHARS: Final[frozenset[str]] = frozenset("0123456789abcdef")
_EXPECTED_TOP_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "version",
        "file_count",
        "entries",
        "tree_sha512",
        "tree_blake2b",
        "seal_hmac_sha512",
    }
)
_EXPECTED_ENTRY_KEYS: Final[frozenset[str]] = frozenset({"sha512", "blake2b", "size"})
_ZIP_SHADOW_EXTENSIONS: Final[tuple[str, ...]] = (
    ".pyc",
    ".pyo",
    ".so",
    ".dll",
    ".pyd",
    ".pth",
    ".exe",
    ".dylib",
)
_FS_SHADOW_EXTENSIONS: Final[tuple[str, ...]] = (
    ".so",
    ".dll",
    ".pyd",
    ".pth",
    ".exe",
    ".dylib",
)
_VERSIONED_SO_RE: Final[re.Pattern[str]] = re.compile(r"\.so\.\d+(?:\.\d+)*$", re.IGNORECASE)
_NATIVE_LIB_RELPATH_RE: Final[re.Pattern[str]] = re.compile(
    rf"^{_PACKAGE_NAME}/primitives/_native/"
    r"(?:tauhaulity_silicon_shield\.dll|libtauhaulity_silicon_shield\.so|tauhaulity_silicon_shield\.pyd)$"
)


def _is_shadow_extension(path: str, extensions: tuple[str, ...]) -> bool:
    """Return True for blocked shadow/executable extensions and versioned ``.so.<N>`` names."""

    lower = path.lower()
    return lower.endswith(extensions) or _VERSIONED_SO_RE.search(lower) is not None


def _is_allowed_native_binary_relpath(rel_path: str) -> bool:
    """Return True only for canonical single-level bundled native shield binaries."""

    return _NATIVE_LIB_RELPATH_RE.fullmatch(rel_path) is not None


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """JSON ``object_pairs_hook`` that fails closed on repeated keys at any nesting depth."""

    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _is_strict_int(value: object) -> bool:
    """Return True when value is an int instance and not a bool."""

    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex_digest(value: object, expected_len: int = 128) -> bool:
    """Return True when value is a lowercase hexadecimal digest of exact length."""

    return (
        isinstance(value, str)
        and len(value) == expected_len
        and all(ch in _HEX_CHARS for ch in value)
    )


def _normalize_relpath(raw_path: str) -> str:
    """Normalize a manifest path to canonical POSIX form and reject escapes.

    Parameters:
        raw_path: Relative file path using POSIX or Windows separators.

    Returns:
        Normalized POSIX relative path without leading slashes or dot segments.

    Raises:
        ValueError: When the path is empty, absolute, contains null bytes,
            drive prefixes, or parent directory traversal segments.
    """

    if not isinstance(raw_path, str):
        raise TypeError("manifest path must be a string")
    if "\x00" in raw_path:
        raise ValueError("manifest path contains NUL byte")
    replaced = raw_path.replace("\\", "/").strip()
    while replaced.startswith("./"):
        replaced = replaced[2:]
    if not replaced or replaced.startswith("/"):
        raise ValueError(f"manifest path must be relative and non-empty: {raw_path!r}")
    if len(replaced) >= 2 and replaced[1] == ":" and replaced[0].isalpha():
        raise ValueError(f"manifest path must not contain a drive prefix: {raw_path!r}")
    parts = replaced.split("/")
    cleaned: list[str] = []
    for part in parts:
        if part in {"", "."}:
            raise ValueError(f"manifest path contains empty or dot segment: {raw_path!r}")
        if part == "..":
            raise ValueError(f"manifest path contains parent traversal: {raw_path!r}")
        cleaned.append(part)
    return "/".join(cleaned)


def _canonical_json_bytes(payload: Mapping[str, object]) -> bytes:
    """Serialize a mapping into deterministic compact UTF-8 JSON bytes."""

    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _compute_tree_digests(entries: Mapping[str, Mapping[str, object]]) -> tuple[str, str]:
    """Compute deterministic aggregate SHA-512 and BLAKE2b-512 over sorted entries."""

    sha_ctx = hashlib.sha512()
    b2_ctx = hashlib.blake2b(digest_size=64)
    for rel_path in sorted(entries.keys()):
        entry = entries[rel_path]
        record = f"{rel_path}\x00{entry['size']}\x00{entry['sha512']}\x00{entry['blake2b']}\n".encode()
        sha_ctx.update(record)
        b2_ctx.update(record)
    return sha_ctx.hexdigest(), b2_ctx.hexdigest()


def _compute_seal_hmac(unsigned_body: Mapping[str, object], version: str) -> str:
    """Compute domain-separated deterministic HMAC-SHA-512 over the unsigned body."""

    try:
        version_bytes = version.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("manifest version must be strictly ASCII") from exc
    domain_key = _SEAL_DOMAIN_PREFIX + version_bytes
    return hmac.new(domain_key, _canonical_json_bytes(unsigned_body), hashlib.sha512).hexdigest()


def build_canonical_manifest(files: Sequence[tuple[str, bytes]], *, version: str) -> bytes:
    """Build a deterministic canonical self-manifest JSON payload.

    Parameters:
        files: Sequence of ``(relative_path, raw_bytes)`` pairs to seal.
            Any entry referring to ``_self_manifest.json`` itself is excluded.
        version: Package version string embedded in the manifest and seal domain.

    Returns:
        Canonical UTF-8 JSON bytes with sorted keys, compact separators, and a
        single trailing newline.

    Raises:
        TypeError: When file content is not bytes-like or version is not a string.
        ValueError: When version is empty/non-ASCII or duplicate/invalid paths exist.
    """

    if not isinstance(version, str) or not version.strip():
        raise ValueError("version must be a non-empty ASCII string")
    try:
        version.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("version must contain only ASCII characters") from exc

    entries: dict[str, dict[str, object]] = {}
    for raw_path, raw_bytes in files:
        norm_path = _normalize_relpath(raw_path)
        if norm_path in {_SELF_MANIFEST_RELPATH, MANIFEST_FILENAME}:
            continue
        if not isinstance(raw_bytes, bytes):
            raise TypeError(f"manifest content for {norm_path!r} must be bytes")
        if norm_path in entries:
            raise ValueError(f"duplicate manifest entry path: {norm_path!r}")
        entries[norm_path] = {
            "sha512": hashlib.sha512(raw_bytes).hexdigest(),
            "blake2b": hashlib.blake2b(raw_bytes, digest_size=64).hexdigest(),
            "size": len(raw_bytes),
        }

    ordered_entries: dict[str, dict[str, object]] = {
        key: entries[key] for key in sorted(entries.keys())
    }
    tree_sha512, tree_blake2b = _compute_tree_digests(ordered_entries)
    unsigned_body: dict[str, object] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "version": version,
        "file_count": len(ordered_entries),
        "entries": ordered_entries,
        "tree_sha512": tree_sha512,
        "tree_blake2b": tree_blake2b,
    }
    seal_hmac = _compute_seal_hmac(unsigned_body, version)
    full_manifest: dict[str, object] = {
        **unsigned_body,
        "seal_hmac_sha512": seal_hmac,
    }
    return _canonical_json_bytes(full_manifest) + b"\n"


def _parse_manifest_entries(
    raw_entries: object,
) -> tuple[dict[str, dict[str, object]] | None, list[str]]:
    """Validate manifest entries mapping structure and per-entry field types."""

    failures: list[str] = []
    if not isinstance(raw_entries, dict):
        return None, ["manifest 'entries' must be a JSON object"]
    if not raw_entries:
        return None, ["manifest 'entries' must not be empty"]

    parsed: dict[str, dict[str, object]] = {}
    for raw_key, raw_val in raw_entries.items():
        if not isinstance(raw_key, str):
            failures.append("manifest entry key must be a string")
            continue
        try:
            norm_key = _normalize_relpath(raw_key)
        except ValueError as exc:
            failures.append(f"invalid manifest entry path {raw_key!r}: {exc}")
            continue
        if norm_key != raw_key:
            failures.append(f"non-canonical manifest entry path: {raw_key!r}")
            continue
        if norm_key in {_SELF_MANIFEST_RELPATH, MANIFEST_FILENAME}:
            failures.append(f"manifest must not list itself: {norm_key!r}")
            continue
        if _is_shadow_extension(norm_key, _FS_SHADOW_EXTENSIONS) and not _is_allowed_native_binary_relpath(
            norm_key
        ):
            failures.append(
                f"manifest entry path is not an allowed native binary location: {norm_key!r}"
            )
            continue
        if not isinstance(raw_val, dict):
            failures.append(f"manifest entry {norm_key!r} must be a JSON object")
            continue
        if set(raw_val.keys()) != _EXPECTED_ENTRY_KEYS:
            failures.append(f"manifest entry {norm_key!r} has unexpected keys")
            continue
        sha512_val = raw_val.get("sha512")
        blake2b_val = raw_val.get("blake2b")
        size_val = raw_val.get("size")
        if not _is_hex_digest(sha512_val):
            failures.append(f"manifest entry {norm_key!r} has invalid sha512 digest")
            continue
        if not _is_hex_digest(blake2b_val):
            failures.append(f"manifest entry {norm_key!r} has invalid blake2b digest")
            continue
        if not _is_strict_int(size_val) or int(size_val) < 0:
            failures.append(f"manifest entry {norm_key!r} has invalid size")
            continue
        parsed[norm_key] = {
            "sha512": sha512_val,
            "blake2b": blake2b_val,
            "size": int(size_val),
        }
    return (parsed if not failures else None), failures


def verify_manifest_payload(
    manifest_bytes: bytes,
    file_reader: Callable[[str], bytes | None],
    *,
    expected_version: str | None = None,
) -> tuple[bool, list[str], str]:
    """Verify a raw manifest JSON payload against files returned by ``file_reader``.

    Parameters:
        manifest_bytes: Raw UTF-8 bytes of the self-manifest JSON document.
        file_reader: Callback accepting a canonical relative path and returning
            its raw bytes, or ``None`` when missing/unreadable.
        expected_version: Optional package version that the manifest must match.

    Returns:
        Tuple ``(ok, failures, manifest_digest)`` where ``manifest_digest`` is the
        SHA-512 hex digest of ``manifest_bytes``.
    """

    if not isinstance(manifest_bytes, bytes):
        return False, ["manifest payload must be bytes"], ""
    manifest_digest = hashlib.sha512(manifest_bytes).hexdigest()
    failures: list[str] = []

    try:
        decoded_text = manifest_bytes.decode("utf-8")
        document = json.loads(decoded_text, object_pairs_hook=_reject_duplicate_json_keys)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return False, [f"malformed self-manifest JSON: {exc}"], manifest_digest

    if not isinstance(document, dict):
        return False, ["self-manifest top-level JSON must be an object"], manifest_digest

    actual_keys = set(document.keys())
    if actual_keys != _EXPECTED_TOP_KEYS:
        missing = sorted(_EXPECTED_TOP_KEYS - actual_keys)
        extra = sorted(actual_keys - _EXPECTED_TOP_KEYS)
        return (
            False,
            [f"self-manifest schema keys mismatch (missing={missing}, extra={extra})"],
            manifest_digest,
        )

    schema_version = document.get("schema_version")
    if not _is_strict_int(schema_version) or int(schema_version) != MANIFEST_SCHEMA_VERSION:
        failures.append(
            f"unsupported self-manifest schema_version: {schema_version!r} "
            f"(expected {MANIFEST_SCHEMA_VERSION})"
        )

    version = document.get("version")
    if not isinstance(version, str) or not version.strip():
        failures.append("self-manifest 'version' must be a non-empty string")
        return False, failures, manifest_digest
    try:
        version.encode("ascii")
    except UnicodeEncodeError:
        failures.append("self-manifest 'version' must be strictly ASCII")
        return False, failures, manifest_digest

    if expected_version is not None:
        if not isinstance(expected_version, str):
            failures.append(
                f"self-manifest expected_version must be a string, got {type(expected_version).__name__}"
            )
        elif not hmac.compare_digest(
            version.encode("utf-8"),
            expected_version.encode("utf-8"),
        ):
            failures.append(
                f"self-manifest version mismatch: manifest={version!r}, runtime={expected_version!r}"
            )

    entries, entry_failures = _parse_manifest_entries(document.get("entries"))
    if entry_failures or entries is None:
        failures.extend(entry_failures)
        return False, failures, manifest_digest

    file_count = document.get("file_count")
    if not _is_strict_int(file_count) or int(file_count) != len(entries):
        failures.append(
            f"self-manifest file_count mismatch: declared={file_count!r}, actual={len(entries)}"
        )

    tree_sha512 = document.get("tree_sha512")
    tree_blake2b = document.get("tree_blake2b")
    seal_hmac = document.get("seal_hmac_sha512")
    if not _is_hex_digest(tree_sha512):
        failures.append("self-manifest 'tree_sha512' is not a valid 128-hex digest")
    if not _is_hex_digest(tree_blake2b):
        failures.append("self-manifest 'tree_blake2b' is not a valid 128-hex digest")
    if not _is_hex_digest(seal_hmac):
        failures.append("self-manifest 'seal_hmac_sha512' is not a valid 128-hex digest")
    if failures:
        return False, failures, manifest_digest

    if not isinstance(tree_sha512, str) or not isinstance(tree_blake2b, str) or not isinstance(seal_hmac, str):
        failures.append("self-manifest digest fields must be strings")
        return False, failures, manifest_digest

    unsigned_body: dict[str, object] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "version": version,
        "file_count": len(entries),
        "entries": entries,
        "tree_sha512": tree_sha512,
        "tree_blake2b": tree_blake2b,
    }
    expected_seal = _compute_seal_hmac(unsigned_body, version)
    if not hmac.compare_digest(seal_hmac, expected_seal):
        failures.append("self-manifest HMAC-SHA-512 seal verification failed")

    recomputed_sha512, recomputed_blake2b = _compute_tree_digests(entries)
    if not hmac.compare_digest(tree_sha512, recomputed_sha512):
        failures.append("self-manifest tree_sha512 digest mismatch")
    if not hmac.compare_digest(tree_blake2b, recomputed_blake2b):
        failures.append("self-manifest tree_blake2b digest mismatch")

    for rel_path in sorted(entries.keys()):
        expected = entries[rel_path]
        expected_sha512 = str(expected["sha512"])
        expected_blake2b = str(expected["blake2b"])
        expected_size = int(expected["size"])
        try:
            content = file_reader(rel_path)
        except OSError as exc:
            failures.append(f"failed reading manifested file {rel_path}: {exc}")
            continue
        if content is None:
            failures.append(f"manifested file missing or unreadable: {rel_path}")
            continue
        if not isinstance(content, bytes):
            failures.append(f"manifested file reader returned non-bytes for {rel_path}")
            continue
        if len(content) != expected_size:
            failures.append(
                f"file size mismatch for {rel_path}: expected={expected_size}, actual={len(content)}"
            )
            continue
        actual_sha512 = hashlib.sha512(content).hexdigest()
        actual_blake2b = hashlib.blake2b(content, digest_size=64).hexdigest()
        if not hmac.compare_digest(actual_sha512, expected_sha512):
            failures.append(f"SHA-512 digest mismatch for {rel_path}")
        if not hmac.compare_digest(actual_blake2b, expected_blake2b):
            failures.append(f"BLAKE2b-512 digest mismatch for {rel_path}")

    return len(failures) == 0, failures, manifest_digest


def collect_package_files(package_dir: Path | None = None) -> list[tuple[str, bytes]]:
    """Collect all Python source files under the ``tauhaulity`` package directory.

    Parameters:
        package_dir: Explicit ``tauhaulity`` package directory; defaults to the
            live imported ``tauhaulity`` package directory.

    Returns:
        Sorted list of ``("tauhaulity/...", raw_bytes)`` tuples.

    Raises:
        RuntimeError: When the package directory cannot be resolved or contains
            symlinked Python files.
    """

    if package_dir is None:
        import tauhaulity

        pkg_file = getattr(tauhaulity, "__file__", None)
        if not isinstance(pkg_file, str) or not pkg_file:
            raise RuntimeError("cannot resolve tauhaulity package directory from __file__")
        resolved_pkg = Path(pkg_file).resolve().parent
    else:
        resolved_pkg = Path(package_dir).resolve()

    if not resolved_pkg.is_dir():
        raise RuntimeError(f"package directory does not exist: {resolved_pkg}")

    collected: list[tuple[str, bytes]] = []
    for current, dirnames, filenames in os.walk(resolved_pkg, followlinks=False):
        base = Path(current)
        dirnames[:] = sorted(name for name in dirnames if name != "__pycache__")
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            candidate = base / filename
            if candidate.is_symlink() or candidate.is_junction():
                raise RuntimeError(f"refusing symlinked package source file: {candidate}")
            resolved = candidate.resolve(strict=True)
            if not resolved.is_relative_to(resolved_pkg):
                raise RuntimeError(f"package source file escapes package root: {candidate}")
            rel = resolved.relative_to(resolved_pkg).as_posix()
            collected.append((f"{_PACKAGE_NAME}/{rel}", resolved.read_bytes()))
    collected.sort(key=lambda item: item[0])
    return collected


def _build_filesystem_reader(
    pkg_dir: Path,
) -> tuple[Callable[[str], bytes | None], Callable[[], tuple[set[str], list[str]]]]:
    """Build a contained filesystem reader and unmanifested ``.py`` enumerator."""

    pkg_resolved = pkg_dir.resolve()

    def _read_file(rel_path: str) -> bytes | None:
        try:
            norm = _normalize_relpath(rel_path)
        except ValueError:
            return None
        if norm.startswith(f"{_PACKAGE_NAME}/"):
            subpath = norm[len(_PACKAGE_NAME) + 1 :]
        else:
            subpath = norm
        candidate = pkg_resolved / Path(subpath)
        try:
            if candidate.is_symlink() or candidate.is_junction():
                return None
            resolved = candidate.resolve(strict=True)
        except OSError:
            return None
        if not resolved.is_relative_to(pkg_resolved):
            return None
        if not resolved.is_file():
            return None
        try:
            return resolved.read_bytes()
        except OSError:
            return None

    def _list_py_files() -> tuple[set[str], list[str]]:
        discovered: set[str] = set()
        anomalies: list[str] = []
        for current, dirnames, filenames in os.walk(pkg_resolved, followlinks=False):
            base = Path(current)
            kept: list[str] = []
            for dname in sorted(dirnames):
                if dname == "__pycache__":
                    continue
                dpath = base / dname
                if dpath.is_symlink() or dpath.is_junction():
                    anomalies.append(f"unexpected symlink directory in sealed package: {dpath}")
                    continue
                kept.append(dname)
            dirnames[:] = kept
            for fname in sorted(filenames):
                if _is_shadow_extension(fname, _FS_SHADOW_EXTENSIONS):
                    fpath = base / fname
                    if fpath.is_symlink() or fpath.is_junction():
                        anomalies.append(
                            f"unexpected symlink executable file in sealed package: {fpath}"
                        )
                        continue
                    try:
                        resolved_bin = fpath.resolve(strict=True)
                    except OSError as exc:
                        anomalies.append(
                            f"unreadable executable file in sealed package {fpath}: {exc}"
                        )
                        continue
                    if not resolved_bin.is_relative_to(pkg_resolved):
                        anomalies.append(
                            f"executable file escapes sealed package root: {fpath}"
                        )
                        continue
                    rel_bin = f"{_PACKAGE_NAME}/{resolved_bin.relative_to(pkg_resolved).as_posix()}"
                    if _is_allowed_native_binary_relpath(rel_bin):
                        discovered.add(rel_bin)
                    else:
                        anomalies.append(
                            f"unexpected executable shadow file in sealed package: {fpath}"
                        )
                    continue
                if not fname.endswith(".py"):
                    continue
                fpath = base / fname
                if fpath.is_symlink() or fpath.is_junction():
                    anomalies.append(f"unexpected symlink .py file in sealed package: {fpath}")
                    continue
                try:
                    resolved = fpath.resolve(strict=True)
                except OSError as exc:
                    anomalies.append(f"unreadable .py file in sealed package {fpath}: {exc}")
                    continue
                if not resolved.is_relative_to(pkg_resolved):
                    anomalies.append(f".py file escapes sealed package root: {fpath}")
                    continue
                rel = resolved.relative_to(pkg_resolved).as_posix()
                discovered.add(f"{_PACKAGE_NAME}/{rel}")
        return discovered, anomalies

    return _read_file, _list_py_files


def _build_zip_reader(
    archive_path: Path,
    prefix: str,
) -> tuple[Callable[[str], bytes | None], Callable[[], tuple[set[str], list[str]]], bytes | None]:
    """Build a zipapp/zipped-wheel reader, unmanifested ``.py`` enumerator, and embedded manifest."""

    norm_prefix = prefix.replace("\\", "/")
    if norm_prefix and not norm_prefix.endswith("/"):
        norm_prefix += "/"
    pkg_prefix = f"{norm_prefix}{_PACKAGE_NAME}/"
    root_main_member = f"{norm_prefix}__main__.py"
    embedded_member = f"{pkg_prefix}{MANIFEST_FILENAME}"

    with zipfile.ZipFile(archive_path, "r") as zf:
        archive_members: dict[str, bytes] = {}
        py_files: set[str] = set()
        anomalies: list[str] = []
        seen_names: set[str] = set()
        manifest_bytes: bytes | None = None

        for info in zf.infolist():
            raw_name = info.filename.replace("\\", "/")
            if raw_name.endswith("/"):
                continue
            try:
                norm_name = _normalize_relpath(raw_name)
            except ValueError as exc:
                anomalies.append(f"invalid ZIP archive entry path {info.filename!r}: {exc}")
                continue
            if norm_name in seen_names:
                anomalies.append(f"duplicate ZIP archive entry: {norm_name!r}")
                continue
            seen_names.add(norm_name)

            if norm_name == embedded_member:
                manifest_bytes = zf.read(info)
                continue

            if norm_name.startswith(pkg_prefix):
                rel = norm_name[len(norm_prefix) :]
                if _is_shadow_extension(rel, _ZIP_SHADOW_EXTENSIONS):
                    if _is_allowed_native_binary_relpath(rel):
                        archive_members[rel] = zf.read(info)
                        py_files.add(rel)
                    else:
                        anomalies.append(
                            f"unmanifested executable shadow file in ZIP archive: {rel}"
                        )
                    continue
                archive_members[rel] = zf.read(info)
                if rel.endswith(".py"):
                    py_files.add(rel)
                continue

            if not norm_prefix or norm_name.startswith(norm_prefix):
                rel_root = norm_name[len(norm_prefix) :]
                if norm_name == root_main_member:
                    archive_members[rel_root] = zf.read(info)
                    py_files.add(rel_root)
                elif _is_shadow_extension(rel_root, _ZIP_SHADOW_EXTENSIONS):
                    anomalies.append(
                        f"unmanifested executable shadow file in ZIP archive: {rel_root}"
                    )
                elif rel_root.endswith(".py"):
                    archive_members[rel_root] = zf.read(info)
                    py_files.add(rel_root)

    def _read_file(rel_path: str) -> bytes | None:
        try:
            norm = _normalize_relpath(rel_path)
        except ValueError:
            return None
        if norm in archive_members:
            return archive_members[norm]
        prefixed = f"{_PACKAGE_NAME}/{norm}"
        return archive_members.get(prefixed)

    def _list_py_files() -> tuple[set[str], list[str]]:
        return set(py_files), list(anomalies)

    return _read_file, _list_py_files, manifest_bytes


def _check_unmanifested_py_files(
    manifest_bytes: bytes,
    list_py_files: Callable[[], tuple[set[str], list[str]]] | None,
) -> list[str]:
    """Flag any ``.py`` files present in the sealed package that are not in the manifest."""

    if list_py_files is None:
        return []
    discovered, anomalies = list_py_files()
    failures: list[str] = list(anomalies)

    try:
        doc = json.loads(
            manifest_bytes.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return failures
    raw_entries = doc.get("entries") if isinstance(doc, dict) else None
    if not isinstance(raw_entries, dict):
        return failures

    manifested_norm: set[str] = set()
    for key in raw_entries:
        if not isinstance(key, str):
            continue
        if key == "__main__.py" or key.startswith(f"{_PACKAGE_NAME}/"):
            manifested_norm.add(key)
        else:
            manifested_norm.add(f"{_PACKAGE_NAME}/{key}")

    extra_files = sorted(discovered - manifested_norm)
    for extra in extra_files:
        if _is_allowed_native_binary_relpath(extra):
            failures.append(f"unmanifested native binary injected into sealed package: {extra}")
        else:
            failures.append(f"unmanifested Python file injected into sealed package: {extra}")
    return failures


def _load_package_accessors() -> tuple[
    Callable[[str], bytes | None],
    Callable[[], tuple[set[str], list[str]]] | None,
    bytes | None,
    str,
]:
    """Resolve file reader, ``.py`` lister, embedded manifest bytes, and runtime version."""

    import tauhaulity

    runtime_version = str(getattr(tauhaulity, "__version__", ""))
    spec = getattr(tauhaulity, "__spec__", None)
    loader = getattr(spec, "loader", None)

    if isinstance(loader, zipimport.zipimporter):
        archive_path = Path(loader.archive).resolve()
        prefix = str(getattr(loader, "prefix", ""))
        reader, lister, embedded = _build_zip_reader(archive_path, prefix)
        return reader, lister, embedded, runtime_version

    pkg_file = getattr(tauhaulity, "__file__", None)
    if isinstance(pkg_file, str) and pkg_file:
        pkg_dir = Path(pkg_file).resolve().parent
        if pkg_dir.is_dir():
            reader, lister = _build_filesystem_reader(pkg_dir)
            manifest_path = pkg_dir / MANIFEST_FILENAME
            embedded_bytes: bytes | None = None
            if manifest_path.exists() or manifest_path.is_symlink() or manifest_path.is_junction():
                if manifest_path.is_symlink() or manifest_path.is_junction() or not manifest_path.is_file():
                    embedded_bytes = b""
                else:
                    try:
                        embedded_bytes = manifest_path.read_bytes()
                    except OSError:
                        embedded_bytes = b""
            return reader, lister, embedded_bytes, runtime_version

    # Fallback for custom PEP 451 resource loaders.
    pkg_traversable = importlib.resources.files(_PACKAGE_NAME)
    embedded_res: bytes | None = None
    candidate = pkg_traversable.joinpath(MANIFEST_FILENAME)
    if candidate.is_file():
        embedded_res = candidate.read_bytes()

    def _resource_reader(rel_path: str) -> bytes | None:
        try:
            norm = _normalize_relpath(rel_path)
        except ValueError:
            return None
        subpath = norm[len(_PACKAGE_NAME) + 1 :] if norm.startswith(f"{_PACKAGE_NAME}/") else norm
        node = pkg_traversable
        for part in subpath.split("/"):
            node = node.joinpath(part)
        if not node.is_file():
            return None
        try:
            return node.read_bytes()
        except OSError:
            return None

    return _resource_reader, None, embedded_res, runtime_version


def verify_package_manifest(*, strict: bool = False) -> tuple[bool, str, str, list[str]]:
    """Verify the installed ``tauhaulity`` package against its self-manifest.

    Precedence:
        1. Explicit ``TAUHAULITY_SELF_MANIFEST`` environment variable path: must
           exist and verify strictly (fail-closed if missing or invalid).
        2. Embedded ``tauhaulity/_self_manifest.json`` inside the installed
           package directory or zip archive: always verified strictly.
        3. Unsealed checkout (no explicit or embedded manifest): fails closed
           when ``strict=True``, otherwise returns ``dev-unsealed``.

    Parameters:
        strict: When True, require a verified manifest even in a dev checkout.

    Returns:
        Tuple ``(ok, manifest_mode, manifest_digest, failures)`` where
        ``manifest_mode`` is one of ``"sealed"``, ``"dev-unsealed"``,
        ``"missing-strict"``, or ``"tampered"``.
    """

    try:
        reader, lister, embedded_bytes, runtime_version = _load_package_accessors()
    except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
        return False, "tampered", "", [f"failed accessing package files for manifest check: {exc}"]

    env_raw = os.environ.get(MANIFEST_ENV_VAR, "").strip()
    if env_raw:
        env_path = Path(env_raw).expanduser()
        if not env_path.is_file():
            return (
                False,
                "missing-strict",
                "",
                [f"{MANIFEST_ENV_VAR} file does not exist: {env_path}"],
            )
        try:
            manifest_bytes = env_path.read_bytes()
        except OSError as exc:
            return (
                False,
                "tampered",
                "",
                [f"cannot read {MANIFEST_ENV_VAR} at {env_path}: {exc}"],
            )
        ok, failures, digest = verify_manifest_payload(
            manifest_bytes,
            reader,
            expected_version=runtime_version or None,
        )
        extra_failures = _check_unmanifested_py_files(manifest_bytes, lister)
        failures.extend(extra_failures)
        if ok and not extra_failures:
            return True, "sealed", digest, []
        return False, "tampered", digest, failures

    if embedded_bytes is not None:
        ok, failures, digest = verify_manifest_payload(
            embedded_bytes,
            reader,
            expected_version=runtime_version or None,
        )
        extra_failures = _check_unmanifested_py_files(embedded_bytes, lister)
        failures.extend(extra_failures)
        if ok and not extra_failures:
            return True, "sealed", digest, []
        return False, "tampered", digest, failures

    if strict:
        return (
            False,
            "missing-strict",
            "",
            ["embedded self-manifest is absent and strict mode is enabled"],
        )
    return True, "dev-unsealed", "", []
