"""Build a single-file zipapp distribution of Tauhaulity.

A developer who wants to try the tool should not have to install a package
manager, a virtual environment and a console script first. This builder packs
the pure Python package and a tiny entry point into one .pyz archive that runs
with any CPython 3.12+ interpreter on Windows, macOS or Linux.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build_release import (
    ZIPAPP_MAIN as MAIN_TEMPLATE,
    build_zipapp as _build_release_zipapp,
    project_version,
)

PACKAGE = ROOT / "tauhaulity"
DEFAULT_OUTPUT = ROOT / "dist" / "tauhaulity.pyz"


def build(output: Path = DEFAULT_OUTPUT, *, root: Path = ROOT) -> Path:
    """Assemble the deterministic, self-sealed zipapp and return its path.

    Parameters:
        output: Destination .pyz file; its parent directory is created.
        root: Repository root containing the tauhaulity package.

    Returns:
        The written archive path.

    Raises:
        FileNotFoundError: When the package directory is missing.
        OSError: When the archive cannot be written.
    """

    package = Path(root) / "tauhaulity"
    if not package.is_dir():
        raise FileNotFoundError(f"package directory not found: {package}")
    destination = Path(output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    built = _build_release_zipapp(destination.parent, project_version())
    if built.resolve() != destination.resolve():
        built.replace(destination)
    return destination


def main(argv: list[str] | None = None) -> int:
    """Build the zipapp from the command line and report its size."""

    parser = argparse.ArgumentParser(description="Build the single-file Tauhaulity zipapp.")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT), help="destination .pyz path")
    args = parser.parse_args(argv)
    path = build(Path(args.output))
    print(f"built {path} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
