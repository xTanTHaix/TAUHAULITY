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
import sys
import zipfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final

ROOT: Final[Path] = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.generate_sbom import write_sbom
from tauhaulity.core.fs_guard import safe_walk_files

DIST: Final[Path] = ROOT / "dist"
PACKAGE_DIR: Final[str] = "tauhaulity"
WHEEL_TAG: Final[str] = "py3-none-any"
ENTRY_POINT: Final[str] = "tauhaulity = tauhaulity.cli:main"
ZIPAPP_SHEBANG: Final[bytes] = b"#!/usr/bin/env python3\n"
ZIPAPP_MAIN: Final[str] = "import sys\n\nfrom tauhaulity.cli import main\n\nsys.exit(main())\n"
FIXED_ZIP_DATE_TIME: Final[tuple[int, int, int, int, int, int]] = (1980, 1, 1, 0, 0, 0)
FIXED_ZIP_EXTERNAL_ATTR: Final[int] = 0o644 << 16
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

METADATA_TEMPLATE: Final[str] = """Metadata-Version: 2.1
Name: tauhaulity
Version: {version}
Summary: 12-pillar project safety scan with containment, OSV advisories, quarantine, undo net and dossier exporter
License: MIT
Requires-Python: >=3.12
Classifier: Programming Language :: Python :: 3.12
Classifier: Programming Language :: Python :: 3.13
Classifier: Programming Language :: Python :: 3.14
Classifier: Programming Language :: Python :: 3.15
Classifier: Programming Language :: Rust
Classifier: License :: OSI Approved :: MIT License
Classifier: Operating System :: Microsoft :: Windows
Classifier: Operating System :: POSIX :: Linux
Description-Content-Type: text/markdown

{description}
"""

WHEEL_TEMPLATE: Final[str] = """Wheel-Version: 1.0
Generator: tauhaulity.build_release
Root-Is-Purelib: true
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
    """Return every shippable file of the package, sorted by POSIX path."""

    files = [
        path
        for path in safe_walk_files(ROOT / PACKAGE_DIR)
        if path.suffix != ".pyc"
        and "__pycache__" not in path.parts
        and path.name != manifest_filename
    ]
    return sorted(files, key=lambda path: path.relative_to(ROOT).as_posix())


def _write_deterministic_zip_entry(
    archive: zipfile.ZipFile,
    archive_path: str,
    data: bytes,
) -> None:
    """Write one ZIP member with fixed timestamp, POSIX mode, and deflate compression."""

    info = zipfile.ZipInfo(filename=archive_path, date_time=FIXED_ZIP_DATE_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = FIXED_ZIP_CREATE_SYSTEM
    info.external_attr = FIXED_ZIP_EXTERNAL_ATTR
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


def build_wheel(output_dir: Path, version: str) -> Path:
    """Assemble a deterministic pure-Python wheel and return its path.

    Parameters:
        output_dir: Directory the wheel is written into.
        version: Distribution version, used in the file name and METADATA.

    Returns:
        The written wheel path.

    Raises:
        OSError: When the archive cannot be written.
    """

    dist_info = f"tauhaulity-{version}.dist-info"
    description = (ROOT / "README.md").read_text(encoding="utf-8")
    metadata = METADATA_TEMPLATE.format(version=version, description=description).encode("utf-8")
    wheel_meta = WHEEL_TEMPLATE.format(tag=WHEEL_TAG).encode("utf-8")
    entry_points = ("[console_scripts]\n" + ENTRY_POINT + "\n").encode("utf-8")

    manifest_archive_path, manifest_bytes = build_embedded_self_manifest(version)
    manifest_name = Path(manifest_archive_path).name

    package_members: list[tuple[str, bytes]] = [
        (path.relative_to(ROOT).as_posix(), path.read_bytes())
        for path in _iter_package_files(manifest_name)
    ]
    package_members.append((manifest_archive_path, manifest_bytes))
    package_members.sort(key=lambda item: item[0])

    dist_info_members: list[tuple[str, bytes]] = [
        (f"{dist_info}/METADATA", metadata),
        (f"{dist_info}/WHEEL", wheel_meta),
        (f"{dist_info}/entry_points.txt", entry_points),
    ]
    members = package_members + dist_info_members

    output_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = output_dir / f"tauhaulity-{version}-{WHEEL_TAG}.whl"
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


def write_checksums(paths: list[Path], output_dir: Path) -> Path:
    """Write a deterministic ``SHA256SUMS`` file covering the release artifacts."""

    manifest = output_dir / "SHA256SUMS"
    lines: list[str] = []
    for path in paths:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.name}")
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return manifest


def main(argv: list[str] | None = None) -> int:
    """Build deterministic wheel, zipapp, CycloneDX SBOM, and SHA256SUMS."""

    parser = argparse.ArgumentParser(description="Build the Tauhaulity release artifacts.")
    parser.add_argument(
        "--output",
        "--out",
        dest="output",
        default=str(DIST),
        help="output directory (default: dist/)",
    )
    args = parser.parse_args(argv)

    output_dir = Path(args.output)
    if not output_dir.is_absolute():
        output_dir = ROOT / output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    version = project_version()
    for stale in output_dir.glob("tauhaulity-*.whl"):
        stale.unlink()

    wheel = build_wheel(output_dir, version)
    zipapp_path = build_zipapp(output_dir, version)
    sbom_path = write_sbom(
        output_dir / "sbom.cdx.json",
        root=ROOT,
        dist_dir=output_dir,
        version=version,
    )
    manifest = write_checksums([wheel, zipapp_path, sbom_path], output_dir)
    summary = {
        "version": version,
        "wheel": str(wheel),
        "zipapp": str(zipapp_path),
        "sbom": str(sbom_path),
        "checksums": str(manifest),
        "wheel_bytes": wheel.stat().st_size,
        "zipapp_bytes": zipapp_path.stat().st_size,
        "sbom_bytes": sbom_path.stat().st_size,
        "packaged_files": len(_iter_package_files()),
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
