"""Build deterministic release artifacts: wheel, zipapp, SBOM, and checksums.

The wheel and single-file zipapp are assembled directly with ``zipfile`` using
fixed timestamps, POSIX permissions, and sorted archive paths so that a release
requires only a CPython 3.12+ interpreter (no network, no setuptools, no build
frontend) and produces bit-for-bit identical output across runs and platforms.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import re
import stat
import sys
import zipfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final

ROOT: Final[Path] = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.generate_sbom import write_sbom
from tauhaulity.core.fs_guard import is_safe_contained, safe_resolve_dir, safe_walk_files

DIST: Final[Path] = ROOT / "dist"
PACKAGE_DIR: Final[str] = "tauhaulity"
WHEEL_TAG: Final[str] = "py3-none-any"
NATIVE_SUBDIR: Final[str] = "primitives/_native"
ALLOWED_NATIVE_FILENAMES: Final[frozenset[str]] = frozenset(
    {
        "tauhaulity_silicon_shield.dll",
        "libtauhaulity_silicon_shield.so",
    }
)
NATIVE_BINARY_EXTENSIONS: Final[frozenset[str]] = frozenset({".so", ".dll", ".pyd"})
_VERSIONED_SO_RE: Final[re.Pattern[str]] = re.compile(r"\.so\.\d+(?:\.\d+)*$", re.IGNORECASE)
_PLATFORM_TAG_RE: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9_]+$")
_SHA256_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^([0-9a-f]{64})  (.+)$")
ENTRY_POINT: Final[str] = "tauhaulity = tauhaulity.cli:main"
ZIPAPP_SHEBANG: Final[bytes] = b"#!/usr/bin/env python3\n"
ZIPAPP_MAIN: Final[str] = "import sys\n\nfrom tauhaulity.cli import main\n\nsys.exit(main())\n"
FIXED_ZIP_DATE_TIME: Final[tuple[int, int, int, int, int, int]] = (1980, 1, 1, 0, 0, 0)
FIXED_ZIP_EXTERNAL_ATTR: Final[int] = 0o644 << 16
FIXED_ZIP_EXEC_EXTERNAL_ATTR: Final[int] = 0o755 << 16
FIXED_ZIP_CREATE_SYSTEM: Final[int] = 3  # POSIX/Unix for cross-OS determinism


def _load_manifest_module() -> tuple[str, Callable[..., bytes]]:
    """Load ``tauhaulity/self_guard/manifest.py`` directly without package side effects.

    Returns:
        Tuple of ``(MANIFEST_FILENAME, build_canonical_manifest)``.

    Raises:
        RuntimeError: When ``manifest.py`` cannot be loaded or lacks expected symbols.
    """

    manifest_path = ROOT / PACKAGE_DIR / "self_guard" / "manifest.py"
    spec = importlib.util.spec_from_file_location("_tauhaulity_build_manifest", manifest_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load self-manifest module from {manifest_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    filename = getattr(module, "MANIFEST_FILENAME", None)
    builder = getattr(module, "build_canonical_manifest", None)
    if not isinstance(filename, str) or not callable(builder):
        raise RuntimeError(f"self-manifest module {manifest_path} missing canonical symbols")
    return filename, builder


MANIFEST_FILENAME, _BUILD_CANONICAL_MANIFEST = _load_manifest_module()

REPO_RAW_BASE_URL: Final[str] = "https://raw.githubusercontent.com/xTanTHaix/TAUHAULITY/main"
REPO_BLOB_BASE_URL: Final[str] = "https://github.com/xTanTHaix/TAUHAULITY/blob/main"

METADATA_TEMPLATE: Final[str] = """Metadata-Version: 2.1
Name: tauhaulity
Version: {version}
Summary: 12-pillar project safety scan with containment, OSV advisories, quarantine, undo net and dossier exporter
Home-page: https://github.com/xTanTHaix/TAUHAULITY
Author: Tauhaulity contributors
License: MIT
Keywords: security,supply-chain,static-analysis,ransomware,developer-tools
Project-URL: Homepage, https://github.com/xTanTHaix/TAUHAULITY
Project-URL: Repository, https://github.com/xTanTHaix/TAUHAULITY
Project-URL: Issues, https://github.com/xTanTHaix/TAUHAULITY/issues
Project-URL: Changelog, https://github.com/xTanTHaix/TAUHAULITY/blob/main/CHANGELOG.md
Project-URL: Security, https://github.com/xTanTHaix/TAUHAULITY/blob/main/SECURITY.md
Requires-Python: >=3.12
Classifier: Programming Language :: Python :: 3.12
Classifier: Programming Language :: Python :: 3.13
Classifier: Programming Language :: Python :: 3.14
Classifier: Programming Language :: Python :: 3.15
Classifier: Programming Language :: Rust
Classifier: License :: OSI Approved :: MIT License
Classifier: Operating System :: Microsoft :: Windows
Classifier: Operating System :: POSIX :: Linux
Description-Content-Type: text/markdown; charset=UTF-8; variant=GFM

{description}
"""


def _rewrite_readme_for_pypi(readme_text: str) -> str:
    """Convert repository-relative asset and doc links to absolute GitHub URLs for PyPI rendering."""

    rewritten = readme_text.replace('src="docs/', f'src="{REPO_RAW_BASE_URL}/docs/')
    rewritten = rewritten.replace('href="SECURITY.md"', f'href="{REPO_BLOB_BASE_URL}/SECURITY.md"')
    return rewritten

WHEEL_TEMPLATE: Final[str] = """Wheel-Version: 1.0
Generator: tauhaulity.build_release
Root-Is-Purelib: {is_purelib}
Tag: {tag}
"""


def project_version() -> str:
    """Read the version from the package without importing it.

    Reading the module metadata keeps a single source of truth: bumping
    ``tauhaulity/__init__.py`` updates every release artifact.
    """

    text = (ROOT / PACKAGE_DIR / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', text, flags=re.MULTILINE)
    if match is None:
        raise SystemExit("cannot find __version__ in tauhaulity/__init__.py")
    return match.group(1)


def _iter_package_files(manifest_filename: str = MANIFEST_FILENAME) -> list[Path]:
    """Return every shippable pure-Python file of the package, sorted by POSIX path."""

    excluded_suffixes = {".pyc", ".pyo", ".so", ".dll", ".pyd", ".pth", ".exe", ".dylib"}
    files = [
        path
        for path in safe_walk_files(ROOT / PACKAGE_DIR)
        if path.suffix.lower() not in excluded_suffixes
        and _VERSIONED_SO_RE.search(path.name) is None
        and "__pycache__" not in path.parts
        and "_native" not in path.parts
        and path.name != manifest_filename
    ]
    return sorted(files, key=lambda path: path.relative_to(ROOT).as_posix())


def _reject_link_or_junction_path(path: Path) -> None:
    """Raise ValueError if ``path`` or any traversed parent directory is a symlink or junction."""

    raw = path if path.is_absolute() else Path.cwd() / path
    current = Path(raw.anchor) if raw.anchor else Path(".")
    parts = raw.parts[1:] if raw.anchor else raw.parts
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            current = current / part
            continue
        current = current / part
        try:
            is_link = current.is_symlink() or current.is_junction()
        except OSError as exc:
            raise ValueError(
                f"cannot inspect native library path component {current}: {exc}"
            ) from exc
        if is_link:
            raise ValueError(f"refusing symlink or junction in native library path: {current}")


def _validate_native_lib_name_and_tag(filename: str, platform_tag: str) -> str:
    """Validate native library filename and concrete PEP 427 platform tag pairing."""

    tag = _validate_platform_tag(platform_tag)
    if filename not in ALLOWED_NATIVE_FILENAMES:
        allowed = ", ".join(sorted(ALLOWED_NATIVE_FILENAMES))
        raise ValueError(
            f"unexpected native library filename {filename!r} (expected one of: {allowed})"
        )
    tag_lower = tag.lower()
    is_win_tag = tag_lower.startswith("win")
    is_linux_tag = tag_lower.startswith(("manylinux", "musllinux", "linux"))
    if filename.endswith(".dll") and not is_win_tag:
        raise ValueError(f"Windows DLL {filename!r} cannot be packaged under platform tag {tag!r}")
    if filename.endswith(".so") and not is_linux_tag:
        raise ValueError(
            f"ELF shared object {filename!r} cannot be packaged under platform tag {tag!r}"
        )
    return tag


def _validate_platform_tag(platform_tag: str) -> str:
    """Validate a PEP 427 platform tag strictly against safe identifier characters."""

    if not isinstance(platform_tag, str) or not platform_tag:
        raise ValueError("platform tag must be a non-empty string")
    if _PLATFORM_TAG_RE.fullmatch(platform_tag) is None:
        raise ValueError(
            f"invalid platform tag {platform_tag!r}: must match ^[a-zA-Z0-9_]+$"
        )
    if platform_tag.lower() == "any":
        raise ValueError("platform tag must name a concrete platform, not 'any'")
    return platform_tag


def _load_validated_native_lib(native_lib: Path, platform_tag: str) -> tuple[str, bytes]:
    """Validate a native cdylib path against filename, symlink, and platform rules.

    Parameters:
        native_lib: Candidate path to ``tauhaulity_silicon_shield.dll`` or
            ``libtauhaulity_silicon_shield.so``.
        platform_tag: Validated PEP 427 platform tag.

    Returns:
        Tuple of ``(archive_posix_path, raw_bytes)``.

    Raises:
        ValueError: When the path is missing, symlinked/junctioned (leaf or
            intermediate parent), non-regular, empty, uses an unexpected
            filename, or mismatches the target platform tag.
    """

    _validate_native_lib_name_and_tag(native_lib.name, platform_tag)
    _reject_link_or_junction_path(native_lib)
    try:
        resolved = native_lib.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"native library does not exist: {native_lib}") from exc
    if not resolved.is_file() or not stat.S_ISREG(resolved.lstat().st_mode):
        raise ValueError(f"native library path is not a regular file: {native_lib}")
    raw_bytes = resolved.read_bytes()
    if not raw_bytes:
        raise ValueError(f"native library file is empty: {native_lib}")
    archive_path = f"{PACKAGE_DIR}/{NATIVE_SUBDIR}/{native_lib.name}"
    return archive_path, raw_bytes


def _write_deterministic_zip_entry(
    archive: zipfile.ZipFile,
    archive_path: str,
    data: bytes,
) -> None:
    """Write one ZIP member with fixed timestamp, POSIX mode, and deflate compression."""

    info = zipfile.ZipInfo(filename=archive_path, date_time=FIXED_ZIP_DATE_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = FIXED_ZIP_CREATE_SYSTEM
    is_native = Path(archive_path).suffix.lower() in NATIVE_BINARY_EXTENSIONS
    info.external_attr = FIXED_ZIP_EXEC_EXTERNAL_ATTR if is_native else FIXED_ZIP_EXTERNAL_ATTR
    archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)


def build_embedded_self_manifest(
    version: str,
    *,
    extra_files: Sequence[tuple[str, bytes]] = (),
) -> tuple[str, bytes]:
    """Build the canonical ``tauhaulity/_self_manifest.json`` bytes in memory.

    Delegates directly to ``tauhaulity.self_guard.manifest.build_canonical_manifest``
    so build-time generation and runtime verification share a single canonical
    algorithm. Never writes ``_self_manifest.json`` into the tracked source tree.

    Parameters:
        version: Package version string to embed in the manifest and seal domain.
        extra_files: Optional additional ``(archive_path, raw_bytes)`` pairs to
            seal alongside package ``.py`` files (e.g. zipapp ``__main__.py``).

    Returns:
        Tuple of ``(archive_posix_path, utf8_json_bytes)``.
    """

    py_files: list[tuple[str, bytes]] = [
        (path.relative_to(ROOT).as_posix(), path.read_bytes())
        for path in _iter_package_files(MANIFEST_FILENAME)
        if path.suffix == ".py"
    ]
    py_files.extend(extra_files)
    py_files.sort(key=lambda item: item[0])
    manifest_bytes = _BUILD_CANONICAL_MANIFEST(py_files, version=version)
    return f"{PACKAGE_DIR}/{MANIFEST_FILENAME}", manifest_bytes


def _record_line(archive_path: str, data: bytes) -> str:
    """Return one RECORD row with the urlsafe base64 digest PEP 427 requires."""

    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"{archive_path},sha256={digest},{len(data)}"


def build_wheel(
    output_dir: Path,
    version: str,
    *,
    native_lib: Path | None = None,
    platform_tag: str | None = None,
    native_bytes: bytes | None = None,
) -> Path:
    """Assemble a deterministic pure-Python or platform wheel and return its path.

    Parameters:
        output_dir: Directory the wheel is written into.
        version: Distribution version, used in the file name and METADATA.
        native_lib: Optional path to a pre-built ``tauhaulity_silicon_shield``
            ``cdylib`` to bundle under ``tauhaulity/primitives/_native/``.
        platform_tag: PEP 427 platform tag required when ``native_lib`` is set
            (for example ``win_amd64`` or ``manylinux_2_35_x86_64``).
        native_bytes: Optional pre-read validated raw bytes for ``native_lib``
            to avoid redundant disk reads and TOCTOU races.

    Returns:
        The written wheel path.

    Raises:
        ValueError: When native library options are inconsistent or invalid.
        OSError: When the archive cannot be written.
    """

    if (native_lib is None) != (platform_tag is None):
        raise ValueError("native_lib and platform_tag must either both be provided or both omitted")
    if native_bytes is not None and native_lib is None:
        raise ValueError("native_bytes requires native_lib and platform_tag")

    extra_manifest_files: list[tuple[str, bytes]] = []
    if native_lib is not None and platform_tag is not None:
        if native_bytes is not None:
            validated_tag = _validate_native_lib_name_and_tag(native_lib.name, platform_tag)
            if not isinstance(native_bytes, bytes) or not native_bytes:
                raise ValueError(f"native library bytes must be non-empty bytes: {native_lib}")
            native_archive_path = f"{PACKAGE_DIR}/{NATIVE_SUBDIR}/{native_lib.name}"
            payload_bytes = native_bytes
        else:
            validated_tag = _validate_platform_tag(platform_tag)
            native_archive_path, payload_bytes = _load_validated_native_lib(
                native_lib, validated_tag
            )
        extra_manifest_files.append((native_archive_path, payload_bytes))
        wheel_tag = f"py3-none-{validated_tag}"
        is_purelib = "false"
    else:
        wheel_tag = WHEEL_TAG
        is_purelib = "true"

    dist_info = f"tauhaulity-{version}.dist-info"
    description = _rewrite_readme_for_pypi((ROOT / "README.md").read_text(encoding="utf-8"))
    metadata = METADATA_TEMPLATE.format(version=version, description=description).encode("utf-8")
    wheel_meta = WHEEL_TEMPLATE.format(is_purelib=is_purelib, tag=wheel_tag).encode("utf-8")
    entry_points = ("[console_scripts]\n" + ENTRY_POINT + "\n").encode("utf-8")

    manifest_archive_path, manifest_bytes = build_embedded_self_manifest(
        version,
        extra_files=tuple(extra_manifest_files),
    )
    manifest_name = Path(manifest_archive_path).name

    package_members: list[tuple[str, bytes]] = [
        (path.relative_to(ROOT).as_posix(), path.read_bytes())
        for path in _iter_package_files(manifest_name)
    ]
    package_members.extend(extra_manifest_files)
    package_members.append((manifest_archive_path, manifest_bytes))
    package_members.sort(key=lambda item: item[0])

    dist_info_members: list[tuple[str, bytes]] = [
        (f"{dist_info}/METADATA", metadata),
        (f"{dist_info}/WHEEL", wheel_meta),
        (f"{dist_info}/entry_points.txt", entry_points),
    ]
    members = package_members + dist_info_members

    output_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = output_dir / f"tauhaulity-{version}-{wheel_tag}.whl"
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in members:
            _write_deterministic_zip_entry(archive, name, data)
        record_lines = [_record_line(name, data) for name, data in members]
        record_lines.append(f"{dist_info}/RECORD,,")
        record_bytes = ("\n".join(record_lines) + "\n").encode("utf-8")
        _write_deterministic_zip_entry(archive, f"{dist_info}/RECORD", record_bytes)
    return wheel_path


def build_zipapp(output_dir: Path, version: str | None = None) -> Path:
    """Assemble a deterministic single-file zipapp and return its path.

    Parameters:
        output_dir: Directory the ``tauhaulity.pyz`` archive is written into.
        version: Optional package version; defaults to ``project_version()``.

    Returns:
        The written ``tauhaulity.pyz`` path.

    Raises:
        OSError: When the archive cannot be written.
    """

    resolved_version = version if version is not None else project_version()
    main_bytes = ZIPAPP_MAIN.encode("utf-8")
    manifest_archive_path, manifest_bytes = build_embedded_self_manifest(
        resolved_version,
        extra_files=(("__main__.py", main_bytes),),
    )
    manifest_name = Path(manifest_archive_path).name

    members: list[tuple[str, bytes]] = [
        (path.relative_to(ROOT).as_posix(), path.read_bytes())
        for path in _iter_package_files(manifest_name)
    ]
    members.append((manifest_archive_path, manifest_bytes))
    members.append(("__main__.py", main_bytes))
    members.sort(key=lambda item: item[0])

    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / "tauhaulity.pyz"
    with target.open("wb") as handle:
        handle.write(ZIPAPP_SHEBANG)
        with zipfile.ZipFile(handle, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in members:
                _write_deterministic_zip_entry(archive, name, data)
    return target


def _is_safe_checksum_filename(name: str, manifest_name: str = "SHA256SUMS") -> bool:
    """Return True only for plain single-segment artifact filenames safe for ``SHA256SUMS``."""

    if not isinstance(name, str) or not name:
        return False
    if name in (".", "..", manifest_name):
        return False
    if name != name.strip():
        return False
    if "/" in name or "\\" in name or ":" in name:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        return False
    return True


def _hash_contained_regular_file(candidate: Path, output_root: Path) -> str | None:
    """Return fresh SHA-256 hex digest for a contained regular non-link file, or None."""

    resolved = is_safe_contained(candidate, output_root, strict=True)
    if resolved is None:
        return None
    try:
        mode = resolved.lstat().st_mode
    except OSError:
        return None
    if not stat.S_ISREG(mode):
        return None
    return hashlib.sha256(resolved.read_bytes()).hexdigest()


def write_checksums(paths: list[Path], output_dir: Path) -> Path:
    """Write or update a deterministic sorted ``SHA256SUMS`` file without duplicates.

    Existing digests inside ``SHA256SUMS`` are never trusted or carried forward;
    every retained safe filename is strictly re-hashed from disk bytes.
    """

    output_dir.mkdir(parents=True, exist_ok=True)
    output_root = safe_resolve_dir(output_dir)
    if output_root is None:
        raise ValueError(f"output directory is not a valid directory: {output_dir}")

    manifest = output_root / "SHA256SUMS"
    if manifest.is_symlink() or manifest.is_junction():
        raise ValueError(f"refusing symlink or junction checksum file: {manifest}")

    fresh_names = {
        path.name for path in paths if path.name != manifest.name
    }
    entries: dict[str, str] = {}
    if manifest.exists():
        manifest_resolved = is_safe_contained(manifest, output_root, strict=True)
        if manifest_resolved is None or not stat.S_ISREG(manifest_resolved.lstat().st_mode):
            raise ValueError(f"checksum file is not a regular contained file: {manifest}")
        for raw_line in manifest_resolved.read_text(encoding="utf-8").splitlines():
            match = _SHA256_LINE_RE.fullmatch(raw_line)
            if match is None:
                continue
            existing_name = match.group(2)
            if not _is_safe_checksum_filename(existing_name, manifest.name):
                continue
            if existing_name in fresh_names or existing_name in entries:
                continue
            digest = _hash_contained_regular_file(output_root / existing_name, output_root)
            if digest is not None:
                entries[existing_name] = digest

    for path in paths:
        if path.name == manifest.name:
            continue
        if not _is_safe_checksum_filename(path.name, manifest.name):
            raise ValueError(f"unsafe artifact filename for SHA256SUMS: {path.name!r}")
        digest = _hash_contained_regular_file(path, output_root)
        if digest is None:
            raise ValueError(
                f"artifact is missing, symlinked, non-regular, or outside {output_root}: {path}"
            )
        entries[path.name] = digest

    lines = [f"{digest}  {name}" for name, digest in sorted(entries.items())]
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return manifest


def main(argv: list[str] | None = None) -> int:
    """Build deterministic wheel, optional zipapp, CycloneDX SBOM, and SHA256SUMS."""

    parser = argparse.ArgumentParser(description="Build the Tauhaulity release artifacts.")
    parser.add_argument(
        "--output",
        "--out",
        dest="output",
        default=str(DIST),
        help="output directory (default: dist/)",
    )
    parser.add_argument(
        "--native-lib",
        dest="native_lib",
        default=None,
        help="optional path to tauhaulity_silicon_shield cdylib (.dll or .so)",
    )
    parser.add_argument(
        "--platform-tag",
        dest="platform_tag",
        default=None,
        help="PEP 427 platform tag required with --native-lib (e.g. win_amd64, manylinux_2_35_x86_64)",
    )
    parser.add_argument(
        "--skip-zipapp",
        dest="skip_zipapp",
        action="store_true",
        help="skip building tauhaulity.pyz (useful for platform-wheel-only builds)",
    )
    args = parser.parse_args(argv)

    native_lib_path: Path | None = None
    platform_tag: str | None = None
    native_bytes: bytes | None = None
    if args.native_lib is not None or args.platform_tag is not None:
        if args.native_lib is None or args.platform_tag is None:
            parser.error("--native-lib and --platform-tag must be provided together")
        native_lib_path = Path(args.native_lib)
        if not native_lib_path.is_absolute():
            native_lib_path = Path.cwd() / native_lib_path
        try:
            platform_tag = _validate_platform_tag(args.platform_tag)
            _, native_bytes = _load_validated_native_lib(native_lib_path, platform_tag)
        except ValueError as exc:
            parser.error(str(exc))

    output_dir = Path(args.output)
    if not output_dir.is_absolute():
        output_dir = ROOT / output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    version = project_version()
    target_tag = f"py3-none-{platform_tag}" if platform_tag is not None else WHEEL_TAG
    for stale in output_dir.glob(f"tauhaulity-*-{target_tag}.whl"):
        stale.unlink()

    wheel = build_wheel(
        output_dir,
        version,
        native_lib=native_lib_path,
        platform_tag=platform_tag,
        native_bytes=native_bytes,
    )
    artifacts: list[Path] = [wheel]
    zipapp_path: Path | None = None
    if not args.skip_zipapp:
        zipapp_path = build_zipapp(output_dir, version)
        artifacts.append(zipapp_path)

    sbom_path = write_sbom(
        output_dir / "sbom.cdx.json",
        root=ROOT,
        dist_dir=output_dir,
        version=version,
        native_lib=native_lib_path,
        platform_tag=platform_tag,
        native_bytes=native_bytes,
    )
    artifacts.append(sbom_path)
    manifest = write_checksums(artifacts, output_dir)
    summary: dict[str, object] = {
        "version": version,
        "wheel": str(wheel),
        "wheel_tag": target_tag,
        "root_is_purelib": native_lib_path is None,
        "zipapp": str(zipapp_path) if zipapp_path is not None else None,
        "sbom": str(sbom_path),
        "checksums": str(manifest),
        "wheel_bytes": wheel.stat().st_size,
        "zipapp_bytes": zipapp_path.stat().st_size if zipapp_path is not None else 0,
        "sbom_bytes": sbom_path.stat().st_size,
        "packaged_files": len(_iter_package_files()),
    }
    if native_lib_path is not None and platform_tag is not None:
        summary["native_lib"] = str(native_lib_path)
        summary["platform_tag"] = platform_tag
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
