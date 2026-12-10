"""Deterministic zero-dependency CycloneDX 1.5 SBOM generator for TAUHAULITY.

Emits a spec-compliant CycloneDX 1.5 JSON document describing the pure-Python
``tauhaulity`` application, the zero-crate ``tauhaulity_silicon_shield`` native
library, and any built distribution artifacts (wheel and zipapp) present in the
distribution directory. All fields are derived solely from repository metadata
and artifact bytes so repeated runs produce bit-for-bit identical output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
import uuid
from pathlib import Path
from typing import Final

ROOT: Final[Path] = Path(__file__).resolve().parents[1]
DEFAULT_DIST_DIR: Final[Path] = ROOT / "dist"
DEFAULT_OUTPUT_PATH: Final[Path] = DEFAULT_DIST_DIR / "sbom.cdx.json"
REPO_URL: Final[str] = "https://github.com/xTanTHaix/TAUHAULITY"
CYCLONEDX_SCHEMA_VERSION: Final[str] = "1.5"


def read_python_version(root: Path = ROOT) -> str:
    """Read the canonical ``__version__`` string from ``tauhaulity/__init__.py``.

    Parameters:
        root: Repository root directory.

    Returns:
        Package version string.

    Raises:
        ValueError: When ``__version__`` cannot be parsed.
        OSError: When ``tauhaulity/__init__.py`` cannot be read.
    """

    init_path = root / "tauhaulity" / "__init__.py"
    text = init_path.read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', text, flags=re.MULTILINE)
    if match is None:
        raise ValueError(f"cannot find __version__ in {init_path}")
    return match.group(1)


def _read_pyproject_metadata(root: Path) -> tuple[str, str]:
    """Read project summary and requires-python, asserting zero third-party runtime deps."""

    pyproject_path = root / "pyproject.toml"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data.get("project")
    if not isinstance(project, dict):
        raise ValueError("pyproject.toml missing [project] table")
    runtime_deps = project.get("dependencies", [])
    if not isinstance(runtime_deps, list) or len(runtime_deps) != 0:
        raise ValueError(
            f"TAUHAULITY requires zero third-party runtime dependencies, found: {runtime_deps!r}"
        )
    description = str(project.get("description", "")).strip()
    requires_python = str(project.get("requires-python", ">=3.12")).strip()
    return description, requires_python


def _read_rust_crate_metadata(root: Path) -> tuple[str, str, str]:
    """Read name, version, and description from ``rust_silicon_shield/Cargo.toml``."""

    cargo_path = root / "rust_silicon_shield" / "Cargo.toml"
    data = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
    package = data.get("package")
    if not isinstance(package, dict):
        raise ValueError("rust_silicon_shield/Cargo.toml missing [package] table")
    crate_deps = data.get("dependencies", {})
    if not isinstance(crate_deps, dict) or len(crate_deps) != 0:
        raise ValueError(
            f"rust_silicon_shield must remain zero-crate, found dependencies: {crate_deps!r}"
        )
    name = str(package.get("name", "tauhaulity_silicon_shield")).strip()
    version = str(package.get("version", "0.2.0")).strip()
    description = str(package.get("description", "")).strip()
    return name, version, description


def _file_hashes(path: Path) -> list[dict[str, str]]:
    """Return CycloneDX SHA-256 and SHA-512 hash objects for a single file."""

    raw = path.read_bytes()
    return [
        {"alg": "SHA-256", "content": hashlib.sha256(raw).hexdigest()},
        {"alg": "SHA-512", "content": hashlib.sha512(raw).hexdigest()},
    ]


def _discover_dist_artifacts(dist_dir: Path, version: str) -> list[Path]:
    """Return sorted release distribution artifacts (wheel and zipapp) present in ``dist_dir``."""

    if not dist_dir.is_dir():
        return []
    artifacts: list[Path] = []
    wheel_matches = sorted(
        (path for path in dist_dir.glob(f"tauhaulity-{version}-*.whl") if path.is_file()),
        key=lambda item: item.name,
    )
    artifacts.extend(wheel_matches)
    zipapp_path = dist_dir / "tauhaulity.pyz"
    if zipapp_path.is_file():
        artifacts.append(zipapp_path)
    return artifacts


def deterministic_serial_number(version: str) -> str:
    """Derive a reproducible CycloneDX ``urn:uuid:...`` serial number from release version."""

    release_tag_url = f"{REPO_URL}/releases/tag/v{version}"
    return f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, release_tag_url)}"


def build_sbom_document(
    *,
    root: Path = ROOT,
    dist_dir: Path | None = None,
    version: str | None = None,
) -> dict[str, object]:
    """Assemble the deterministic CycloneDX 1.5 SBOM payload as a Python dictionary.

    Parameters:
        root: Repository root directory.
        dist_dir: Optional directory containing built ``.whl`` and ``.pyz`` artifacts.
        version: Optional explicit release version; defaults to ``tauhaulity/__init__.py``.

    Returns:
        JSON-serializable CycloneDX 1.5 SBOM mapping.

    Raises:
        ValueError: When version metadata or zero-dependency invariants fail.
        OSError: When required manifest or artifact files cannot be read.
    """

    resolved_version = version if version is not None else read_python_version(root)
    py_description, requires_python = _read_pyproject_metadata(root)
    rust_name, rust_version, rust_description = _read_rust_crate_metadata(root)

    root_purl = f"pkg:pypi/tauhaulity@{resolved_version}"
    rust_purl = f"pkg:cargo/{rust_name}@{rust_version}"

    root_component: dict[str, object] = {
        "bom-ref": root_purl,
        "description": py_description,
        "externalReferences": [
            {"type": "vcs", "url": REPO_URL},
            {"type": "website", "url": REPO_URL},
        ],
        "licenses": [{"license": {"id": "MIT"}}],
        "name": "tauhaulity",
        "properties": [
            {"name": "tauhaulity:requires-python", "value": requires_python},
            {"name": "tauhaulity:third-party-runtime-dependencies", "value": "0"},
        ],
        "purl": root_purl,
        "type": "application",
        "version": resolved_version,
    }

    components: list[dict[str, object]] = [
        {
            "bom-ref": rust_purl,
            "description": rust_description,
            "externalReferences": [
                {"type": "vcs", "url": REPO_URL},
            ],
            "licenses": [{"expression": "Apache-2.0 OR MIT"}],
            "name": rust_name,
            "properties": [
                {"name": "tauhaulity:external-crates", "value": "0"},
            ],
            "purl": rust_purl,
            "type": "library",
            "version": rust_version,
        }
    ]

    effective_dist = dist_dir if dist_dir is not None else (root / "dist")
    artifacts = _discover_dist_artifacts(effective_dist, resolved_version)
    wheel_hashes: list[dict[str, str]] | None = None
    for artifact in artifacts:
        hashes = _file_hashes(artifact)
        if artifact.suffix == ".whl" and wheel_hashes is None:
            wheel_hashes = hashes
        components.append(
            {
                "bom-ref": f"dist/{artifact.name}",
                "hashes": hashes,
                "name": artifact.name,
                "type": "file",
                "version": resolved_version,
            }
        )

    if wheel_hashes is not None:
        root_component["hashes"] = wheel_hashes

    dependencies: list[dict[str, object]] = [
        {"dependsOn": [], "ref": root_purl},
        {"dependsOn": [], "ref": rust_purl},
    ]

    return {
        "bomFormat": "CycloneDX",
        "components": components,
        "dependencies": dependencies,
        "metadata": {
            "component": root_component,
            "tools": {
                "components": [
                    {
                        "name": "tauhaulity-generate-sbom",
                        "type": "application",
                        "version": resolved_version,
                    }
                ]
            },
        },
        "serialNumber": deterministic_serial_number(resolved_version),
        "specVersion": CYCLONEDX_SCHEMA_VERSION,
        "version": 1,
    }


def write_sbom(
    output_path: Path = DEFAULT_OUTPUT_PATH,
    *,
    root: Path = ROOT,
    dist_dir: Path | None = None,
    version: str | None = None,
) -> Path:
    """Generate and write the deterministic CycloneDX 1.5 SBOM JSON file.

    Parameters:
        output_path: Destination JSON file path.
        root: Repository root directory.
        dist_dir: Directory containing built release artifacts.
        version: Optional version override.

    Returns:
        Path to the written SBOM JSON file.
    """

    document = build_sbom_document(root=root, dist_dir=dist_dir, version=version)
    serialized = json.dumps(document, indent=2, sort_keys=True) + "\n"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(serialized, encoding="utf-8", newline="\n")
    return output_path


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for generating ``sbom.cdx.json``."""

    parser = argparse.ArgumentParser(
        description="Generate a deterministic zero-dependency CycloneDX 1.5 SBOM for TAUHAULITY."
    )
    parser.add_argument(
        "--out",
        "--output",
        dest="out",
        default=str(DEFAULT_OUTPUT_PATH),
        help="Destination SBOM path (default: dist/sbom.cdx.json).",
    )
    parser.add_argument(
        "--dist-dir",
        default=str(DEFAULT_DIST_DIR),
        help="Directory containing built .whl and .pyz artifacts (default: dist).",
    )
    args = parser.parse_args(argv)

    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = ROOT / out_path
    dist_path = Path(args.dist_dir)
    if not dist_path.is_absolute():
        dist_path = ROOT / dist_path

    written = write_sbom(out_path, root=ROOT, dist_dir=dist_path)
    payload = {
        "sbom": str(written),
        "bytes": written.stat().st_size,
        "sha256": hashlib.sha256(written.read_bytes()).hexdigest(),
    }
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
