"""Regression tests for the hardened root Dockerfile and GHCR publishing workflow."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE_PATH = ROOT / "Dockerfile"
DOCKERIGNORE_PATH = ROOT / ".dockerignore"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "publish-ghcr.yml"
README_PATH = ROOT / "README.md"
_SHA_PIN_RE = re.compile(r"uses:\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([0-9a-f]{40})\b")
_ANY_USES_RE = re.compile(r"uses:\s+(\S+)")
_FROM_RE = re.compile(r"^FROM\s+(\S+)", re.MULTILINE)


def test_dockerfile_pins_digests_and_enforces_hardening() -> None:
    text = DOCKERFILE_PATH.read_text(encoding="utf-8")
    images = _FROM_RE.findall(text)
    assert len(images) == 3, f"expected 3 multi-stage FROM images, got {images}"
    for img in images:
        assert "@sha256:" in img, f"unpinned Docker base image: {img}"
    assert "USER 10001:10001" in text
    assert "HEALTHCHECK " in text
    assert 'org.opencontainers.image.source="https://github.com/xTanTHaix/TAUHAULITY"' in text
    assert "cargo build --release --locked" in text
    assert "COPY rust_silicon_shield/Cargo.toml ./rust_silicon_shield/Cargo.toml" in text
    assert "ADD " not in text
    ignore_lines = {line.strip() for line in DOCKERIGNORE_PATH.read_text(encoding="utf-8").splitlines()}
    assert ".clusterfuzzlite" not in ignore_lines


def test_publish_ghcr_workflow_is_sha_pinned_and_lowercase() -> None:
    text = WORKFLOW_PATH.read_text(encoding="utf-8")
    all_uses = _ANY_USES_RE.findall(text)
    pinned = _SHA_PIN_RE.findall(text)
    assert all_uses
    assert len(pinned) == len(all_uses), f"unpinned action detected: {all_uses}"
    assert "docker/build-push-action" in {repo for repo, _ in pinned}
    assert "actions/attest-build-provenance" in {repo for repo, _ in pinned}
    assert "IMAGE_NAME: xtanthaix/tauhaulity" in text
    assert "persist-credentials: false" in text
    assert "packages: write" in text
    assert "id-token: write" in text
    assert "attestations: write" in text
    assert "--tmpfs /tmp:rw,noexec,nosuid,size=64m" in text
    assert "doctor --root /tmp --verify-self --strict --json" in text
    readme = README_PATH.read_text(encoding="utf-8")
    assert "metricKeys%3Dncloc" in readme
    assert "threat%20intel-CISA%20KEV-1f6feb" in readme
    assert "CISA%20KEV%202026.11.06" not in readme
    assert "tauhaulity feed refresh" in readme
    assert "do not fetch or age-check the CISA KEV catalogue itself" in readme
    assert "github/actions/workflow/status/xTanTHaix/TAUHAULITY/publish-ghcr.yml?branch=main&amp;style=flat-square" in readme
    assert "docker pull ghcr.io/xtanthaix/tauhaulity:latest" in readme
    assert "built from digest-pinned base images" in readme
    assert "@sha256:<digest>" in readme
