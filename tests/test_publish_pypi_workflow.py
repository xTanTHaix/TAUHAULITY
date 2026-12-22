"""Regression tests for the PyPI Trusted Publishing workflow and PyPI wheel metadata."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path

from scripts.build_release import _rewrite_readme_for_pypi, build_wheel, project_version

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "publish-pypi.yml"
_SHA_PIN_RE = re.compile(r"uses:\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([0-9a-f]{40})\b")
_ANY_USES_RE = re.compile(r"uses:\s+(\S+)")


def test_publish_pypi_workflow_exists_and_uses_sha_pins() -> None:
    text = WORKFLOW_PATH.read_text(encoding="utf-8")
    all_uses = _ANY_USES_RE.findall(text)
    pinned = _SHA_PIN_RE.findall(text)
    assert all_uses, "expected GitHub Actions uses references in publish-pypi.yml"
    assert len(pinned) == len(all_uses), f"unpinned action detected: {all_uses}"
    assert "pypa/gh-action-pypi-publish" in {repo for repo, _ in pinned}


def test_publish_pypi_workflow_uses_oidc_without_secrets() -> None:
    text = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "name: pypi" in text
    assert "id-token: write" in text
    assert "attestations: true" in text
    assert "verify-metadata: true" in text
    assert "secrets." not in text
    assert "password:" not in text
    assert "persist-credentials: false" in text
    assert "cargo build --release --locked" in text


def test_rewrite_readme_for_pypi_converts_relative_assets_and_security_link() -> None:
    sample = (
        '<img src="docs/TAUHAULITY_Shield_Banner.png" alt="banner">\n'
        '<img src="docs/icons/shield.png" width="38">\n'
        '<a href="SECURITY.md">Policy</a>\n'
    )
    rewritten = _rewrite_readme_for_pypi(sample)
    assert 'src="https://raw.githubusercontent.com/xTanTHaix/TAUHAULITY/main/docs/TAUHAULITY_Shield_Banner.png"' in rewritten
    assert 'src="https://raw.githubusercontent.com/xTanTHaix/TAUHAULITY/main/docs/icons/shield.png"' in rewritten
    assert 'href="https://github.com/xTanTHaix/TAUHAULITY/blob/main/SECURITY.md"' in rewritten
    assert 'src="docs/' not in rewritten


def test_wheel_metadata_contains_pypi_project_urls_and_gfm_content_type(tmp_path: Path) -> None:
    wheel_path = build_wheel(tmp_path, project_version())
    with zipfile.ZipFile(wheel_path) as archive:
        metadata_name = next(name for name in archive.namelist() if name.endswith("/METADATA"))
        metadata = archive.read(metadata_name).decode("utf-8")
    assert "Home-page: https://github.com/xTanTHaix/TAUHAULITY" in metadata
    assert "Project-URL: Repository, https://github.com/xTanTHaix/TAUHAULITY" in metadata
    assert "Project-URL: Issues, https://github.com/xTanTHaix/TAUHAULITY/issues" in metadata
    assert "Description-Content-Type: text/markdown; charset=UTF-8; variant=GFM" in metadata
    assert 'src="docs/' not in metadata
