"""Out-of-process isolated ``python -I -S`` integrity probe.

Defends against in-process hooks that patch ``hashlib``, ``open``, or manifest
verification inside the host interpreter. The host process hashes its own
``tauhaulity`` package tree or ``.pyz`` archive and then spawns a clean,
isolated Python child with ``-I -S`` (no ``PYTHONPATH``, no user site, no
``sitecustomize.py``, no ``.pth`` hooks) to independently compute the exact
same SHA-512 and BLAKE2b-512 digests from disk. Any mismatch fails closed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import subprocess
import sys
import zipfile
import zipimport
from pathlib import Path
from typing import Final

_PACKAGE_NAME: Final[str] = "tauhaulity"
_ALLOWED_NATIVE_RELPATHS: Final[frozenset[str]] = frozenset(
    {
        f"{_PACKAGE_NAME}/primitives/_native/tauhaulity_silicon_shield.dll",
        f"{_PACKAGE_NAME}/primitives/_native/libtauhaulity_silicon_shield.so",
        f"{_PACKAGE_NAME}/primitives/_native/tauhaulity_silicon_shield.pyd",
    }
)


def _is_strict_int(value: object) -> bool:
    """Return True when value is an int instance and not a bool."""

    return isinstance(value, int) and not isinstance(value, bool)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """JSON ``object_pairs_hook`` rejecting duplicate keys at every nesting depth."""

    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _normalize_zip_member(raw_name: str) -> str:
    """Normalize a ZIP member path to canonical POSIX form and reject escapes."""

    replaced = raw_name.replace("\\", "/").strip()
    while replaced.startswith("./"):
        replaced = replaced[2:]
    if not replaced or replaced.startswith("/"):
        raise ValueError(f"invalid ZIP member path: {raw_name!r}")
    parts = replaced.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"invalid ZIP member segment: {raw_name!r}")
    return "/".join(parts)


_ISOLATED_PROBE_SCRIPT: Final[str] = """
import hashlib
import json
import os
import sys
import zipfile

ALLOWED_NATIVE_RELPATHS = frozenset(
    {
        "tauhaulity/primitives/_native/tauhaulity_silicon_shield.dll",
        "tauhaulity/primitives/_native/libtauhaulity_silicon_shield.so",
        "tauhaulity/primitives/_native/tauhaulity_silicon_shield.pyd",
    }
)


def hash_bytes(raw: bytes) -> tuple[str, str, int]:
    return (
        hashlib.sha512(raw).hexdigest(),
        hashlib.blake2b(raw, digest_size=64).hexdigest(),
        len(raw),
    )


def normalize_zip_member(raw_name: str) -> str:
    replaced = raw_name.replace("\\\\", "/").strip()
    while replaced.startswith("./"):
        replaced = replaced[2:]
    if not replaced or replaced.startswith("/"):
        raise ValueError(f"invalid ZIP member path: {raw_name!r}")
    parts = replaced.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"invalid ZIP member segment: {raw_name!r}")
    return "/".join(parts)


def is_link_or_junction(path: str) -> bool:
    if os.path.islink(path):
        return True
    is_junc = getattr(os.path, "isjunction", None)
    return bool(is_junc is not None and is_junc(path))


def compute_tree(entries: dict[str, dict[str, object]]) -> tuple[str, str]:
    sha_ctx = hashlib.sha512()
    b2_ctx = hashlib.blake2b(digest_size=64)
    for rel_path in sorted(entries.keys()):
        item = entries[rel_path]
        line = f"{rel_path}\\x00{item['size']}\\x00{item['sha512']}\\x00{item['blake2b']}\\n".encode("utf-8")
        sha_ctx.update(line)
        b2_ctx.update(line)
    return sha_ctx.hexdigest(), b2_ctx.hexdigest()


def main() -> int:
    spec = json.loads(sys.argv[1])
    mode = spec["mode"]
    target_path = spec["path"]
    entries: dict[str, dict[str, object]] = {}

    if mode == "dir":
        root = os.path.realpath(target_path)
        for current, dirnames, filenames in os.walk(root, followlinks=False):
            kept = []
            for dname in sorted(dirnames):
                if dname == "__pycache__":
                    continue
                dfull = os.path.join(current, dname)
                if is_link_or_junction(dfull):
                    sys.stderr.write(f"symlink or junction directory detected: {dfull}\\n")
                    return 2
                kept.append(dname)
            dirnames[:] = kept
            for fname in sorted(filenames):
                full = os.path.join(current, fname)
                rel = os.path.relpath(full, root).replace("\\\\", "/")
                rel_key = f"tauhaulity/{rel}"
                if not (fname.endswith(".py") or rel_key in ALLOWED_NATIVE_RELPATHS):
                    continue
                if is_link_or_junction(full):
                    sys.stderr.write(f"symlink or junction package file detected: {full}\\n")
                    return 2
                with open(full, "rb") as handle:
                    raw = handle.read()
                sha_hex, b2_hex, size = hash_bytes(raw)
                entries[rel_key] = {"sha512": sha_hex, "blake2b": b2_hex, "size": size}
    elif mode == "zip":
        prefix = str(spec.get("prefix", "")).replace("\\\\", "/")
        if prefix and not prefix.endswith("/"):
            prefix += "/"
        pkg_prefix = prefix + "tauhaulity/"
        root_main = prefix + "__main__.py"
        seen_names: set[str] = set()
        with zipfile.ZipFile(target_path, "r") as zf:
            for info in zf.infolist():
                raw_name = info.filename.replace("\\\\", "/")
                if raw_name.endswith("/"):
                    continue
                try:
                    name = normalize_zip_member(raw_name)
                except ValueError as exc:
                    sys.stderr.write(f"invalid ZIP member: {exc}\\n")
                    return 4
                if name in seen_names:
                    sys.stderr.write(f"duplicate ZIP archive entry: {name}\\n")
                    return 4
                seen_names.add(name)
                is_pkg_py = name.startswith(pkg_prefix) and name.endswith(".py")
                is_root_main = name == root_main
                rel_candidate = name[len(prefix):] if (not prefix or name.startswith(prefix)) else ""
                is_native_bin = rel_candidate in ALLOWED_NATIVE_RELPATHS
                if not (is_pkg_py or is_root_main or is_native_bin):
                    continue
                raw = zf.read(info)
                rel_key = rel_candidate
                sha_hex, b2_hex, size = hash_bytes(raw)
                entries[rel_key] = {"sha512": sha_hex, "blake2b": b2_hex, "size": size}
    else:
        sys.stderr.write(f"unsupported probe mode: {mode}\\n")
        return 3

    tree_sha512, tree_blake2b = compute_tree(entries)
    payload = {
        "file_count": len(entries),
        "entries": {k: entries[k] for k in sorted(entries.keys())},
        "tree_sha512": tree_sha512,
        "tree_blake2b": tree_blake2b,
    }
    sys.stdout.write(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    sys.stdout.flush()
    return 0


raise SystemExit(main())
""".strip()


def _hash_bytes_host(raw: bytes) -> tuple[str, str, int]:
    """Compute host-process SHA-512, BLAKE2b-512, and length for one file."""

    return (
        hashlib.sha512(raw).hexdigest(),
        hashlib.blake2b(raw, digest_size=64).hexdigest(),
        len(raw),
    )


def _compute_tree_digests_host(entries: dict[str, dict[str, object]]) -> tuple[str, str]:
    """Compute deterministic host-process aggregate digests over sorted file entries."""

    sha_ctx = hashlib.sha512()
    b2_ctx = hashlib.blake2b(digest_size=64)
    for rel_path in sorted(entries.keys()):
        item = entries[rel_path]
        line = f"{rel_path}\x00{item['size']}\x00{item['sha512']}\x00{item['blake2b']}\n".encode()
        sha_ctx.update(line)
        b2_ctx.update(line)
    return sha_ctx.hexdigest(), b2_ctx.hexdigest()


def _locate_package_target() -> dict[str, str]:
    """Locate the filesystem directory or zip archive backing ``tauhaulity``."""

    import tauhaulity

    spec = getattr(tauhaulity, "__spec__", None)
    loader = getattr(spec, "loader", None)
    if isinstance(loader, zipimport.zipimporter):
        return {
            "mode": "zip",
            "path": str(Path(loader.archive).resolve()),
            "prefix": str(getattr(loader, "prefix", "")),
        }

    pkg_file = getattr(tauhaulity, "__file__", None)
    if not isinstance(pkg_file, str) or not pkg_file:
        raise RuntimeError("cannot resolve tauhaulity package location for isolated probe")
    pkg_dir = Path(pkg_file).resolve().parent
    if not pkg_dir.is_dir():
        raise RuntimeError(f"tauhaulity package directory does not exist: {pkg_dir}")
    return {"mode": "dir", "path": str(pkg_dir), "prefix": ""}


def _hash_target_in_host(target_spec: dict[str, str]) -> dict[str, object]:
    """Compute host-process file and tree digests matching the isolated child format."""

    mode = target_spec["mode"]
    target_path = target_spec["path"]
    entries: dict[str, dict[str, object]] = {}

    if mode == "dir":
        root = Path(target_path).resolve()
        for current, dirnames, filenames in os.walk(root, followlinks=False):
            base = Path(current)
            kept: list[str] = []
            for dname in sorted(dirnames):
                if dname == "__pycache__":
                    continue
                dfull = base / dname
                if dfull.is_symlink() or dfull.is_junction():
                    raise RuntimeError(f"symlink or junction directory detected in package: {dfull}")
                kept.append(dname)
            dirnames[:] = kept
            for fname in sorted(filenames):
                full = base / fname
                rel_candidate = full.relative_to(root).as_posix()
                rel_key_candidate = f"{_PACKAGE_NAME}/{rel_candidate}"
                if not (fname.endswith(".py") or rel_key_candidate in _ALLOWED_NATIVE_RELPATHS):
                    continue
                if full.is_symlink() or full.is_junction():
                    raise RuntimeError(f"symlink or junction package file detected in package: {full}")
                raw = full.read_bytes()
                rel = full.resolve(strict=True).relative_to(root).as_posix()
                rel_key = f"{_PACKAGE_NAME}/{rel}"
                sha_hex, b2_hex, size = _hash_bytes_host(raw)
                entries[rel_key] = {"sha512": sha_hex, "blake2b": b2_hex, "size": size}
    elif mode == "zip":
        prefix = target_spec.get("prefix", "").replace("\\", "/")
        if prefix and not prefix.endswith("/"):
            prefix += "/"
        pkg_prefix = f"{prefix}{_PACKAGE_NAME}/"
        root_main = f"{prefix}__main__.py"
        seen_names: set[str] = set()
        with zipfile.ZipFile(target_path, "r") as zf:
            for info in zf.infolist():
                raw_name = info.filename.replace("\\", "/")
                if raw_name.endswith("/"):
                    continue
                try:
                    name = _normalize_zip_member(raw_name)
                except ValueError as exc:
                    raise RuntimeError(f"invalid ZIP archive entry: {exc}") from exc
                if name in seen_names:
                    raise RuntimeError(f"duplicate ZIP archive entry: {name!r}")
                seen_names.add(name)
                is_pkg_py = name.startswith(pkg_prefix) and name.endswith(".py")
                is_root_main = name == root_main
                rel_candidate = name[len(prefix) :] if (not prefix or name.startswith(prefix)) else ""
                is_native_bin = rel_candidate in _ALLOWED_NATIVE_RELPATHS
                if not (is_pkg_py or is_root_main or is_native_bin):
                    continue
                raw = zf.read(info)
                rel_key = rel_candidate
                sha_hex, b2_hex, size = _hash_bytes_host(raw)
                entries[rel_key] = {"sha512": sha_hex, "blake2b": b2_hex, "size": size}
    else:
        raise RuntimeError(f"unsupported package target mode: {mode!r}")

    ordered = {key: entries[key] for key in sorted(entries.keys())}
    tree_sha512, tree_blake2b = _compute_tree_digests_host(ordered)
    return {
        "file_count": len(ordered),
        "entries": ordered,
        "tree_sha512": tree_sha512,
        "tree_blake2b": tree_blake2b,
    }


def run_isolated_self_probe(*, timeout_seconds: float = 15.0) -> tuple[bool, list[str], str]:
    """Compare host-process package digests against an isolated ``python -I -S`` child.

    Parameters:
        timeout_seconds: Hard wall-clock timeout for the isolated subprocess.

    Returns:
        Tuple ``(ok, failures, tree_sha512)`` where ``tree_sha512`` is the
        isolated child's aggregate SHA-512 digest when available.
    """

    if (
        not isinstance(timeout_seconds, (int, float))
        or isinstance(timeout_seconds, bool)
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0.0
    ):
        return False, ["isolated probe timeout_seconds must be a finite positive number"], ""

    try:
        target_spec = _locate_package_target()
        host_report = _hash_target_in_host(target_spec)
    except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
        return False, [f"isolated probe host preparation failed: {exc}"], ""

    spec_arg = json.dumps(target_spec, sort_keys=True, separators=(",", ":"))
    cmd = [sys.executable, "-I", "-S", "-c", _ISOLATED_PROBE_SCRIPT, spec_arg]
    try:
        # Fixed argv targeting sys.executable with -I -S (no shell, no env PYTHONPATH).
        completed = subprocess.run(  # noqa: S603  # nosec B603
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, [f"isolated probe timed out after {timeout_seconds:.1f}s"], ""
    except OSError as exc:
        return False, [f"isolated probe failed to launch {sys.executable}: {exc}"], ""

    if completed.returncode != 0:
        stderr_excerpt = (completed.stderr or "").strip()[:240]
        return (
            False,
            [f"isolated probe child exited with code {completed.returncode}: {stderr_excerpt}"],
            "",
        )

    try:
        child_report = json.loads(
            completed.stdout,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        return False, [f"isolated probe child emitted malformed JSON: {exc}"], ""

    if not isinstance(child_report, dict):
        return False, ["isolated probe child payload is not a JSON object"], ""

    child_entries = child_report.get("entries")
    host_entries = host_report.get("entries")
    child_tree_sha = child_report.get("tree_sha512")
    child_tree_b2 = child_report.get("tree_blake2b")
    host_tree_sha = str(host_report["tree_sha512"])
    host_tree_b2 = str(host_report["tree_blake2b"])

    if not isinstance(child_entries, dict) or not isinstance(host_entries, dict) or not child_entries:
        return False, ["isolated probe returned empty or invalid entries map"], ""
    if not isinstance(child_tree_sha, str) or not isinstance(child_tree_b2, str):
        return False, ["isolated probe missing tree digests"], ""

    failures: list[str] = []
    raw_file_count = child_report.get("file_count")
    if not _is_strict_int(raw_file_count) or raw_file_count != len(child_entries):
        failures.append("isolated probe child file_count inconsistency")

    host_keys = set(host_entries.keys())
    child_keys = set(child_entries.keys())
    for missing_in_host in sorted(child_keys - host_keys):
        failures.append(f"isolated probe detected file hidden from host: {missing_in_host}")
    for extra_in_host in sorted(host_keys - child_keys):
        failures.append(f"isolated probe detected phantom file in host view: {extra_in_host}")

    for rel_path in sorted(host_keys & child_keys):
        h_item = host_entries[rel_path]
        c_item = child_entries[rel_path]
        if not isinstance(c_item, dict):
            failures.append(f"isolated probe malformed entry for {rel_path}")
            continue
        h_size = h_item.get("size")
        c_size = c_item.get("size")
        if not _is_strict_int(h_size) or not _is_strict_int(c_size) or h_size != c_size:
            failures.append(
                f"isolated probe size mismatch for {rel_path}: "
                f"host={h_size!r}, child={c_size!r}"
            )
            continue
        h_sha = h_item.get("sha512")
        c_sha = c_item.get("sha512")
        if (
            not isinstance(h_sha, str)
            or not isinstance(c_sha, str)
            or not hmac.compare_digest(h_sha.encode("utf-8"), c_sha.encode("utf-8"))
        ):
            failures.append(f"isolated probe SHA-512 mismatch for {rel_path}")
        h_b2 = h_item.get("blake2b")
        c_b2 = c_item.get("blake2b")
        if (
            not isinstance(h_b2, str)
            or not isinstance(c_b2, str)
            or not hmac.compare_digest(h_b2.encode("utf-8"), c_b2.encode("utf-8"))
        ):
            failures.append(f"isolated probe BLAKE2b-512 mismatch for {rel_path}")

    if not hmac.compare_digest(host_tree_sha.encode("utf-8"), child_tree_sha.encode("utf-8")):
        failures.append("isolated probe aggregate tree_sha512 mismatch")
    if not hmac.compare_digest(host_tree_b2.encode("utf-8"), child_tree_b2.encode("utf-8")):
        failures.append("isolated probe aggregate tree_blake2b mismatch")

    return len(failures) == 0, failures, child_tree_sha
