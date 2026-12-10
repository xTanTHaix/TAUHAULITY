"""Release artifact tests: wheel, zipapp, self-manifest, SBOM, and reproducibility.

A release that cannot be verified is a release nobody should install, so this
module builds the release artifacts into temporary directories and verifies:
- PEP 427 RECORD digests byte-for-byte and console script metadata;
- Bit-for-bit reproducibility of .whl, .pyz, and CycloneDX 1.5 sbom.cdx.json;
- Embedded canonical tauhaulity/_self_manifest.json in both .whl and .pyz;
- CycloneDX 1.5 SBOM structure, zero third-party deps, and artifact hashes;
- End-to-end execution of the single-file .pyz zipapp (--version, doctor, audit).
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import subprocess
import sys
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "scripts" / "build_release.py"


def _build(tmp_path: Path) -> dict[str, object]:
    completed = subprocess.run(
        [sys.executable, str(BUILDER), "--output", str(tmp_path)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    return json.loads(completed.stdout)


def test_wheel_record_digests_match(tmp_path: Path) -> None:
    summary = _build(tmp_path)
    wheel = Path(str(summary["wheel"]))
    assert wheel.is_file()
    with zipfile.ZipFile(wheel) as archive:
        assert archive.testzip() is None
        record_name = next(name for name in archive.namelist() if name.endswith("/RECORD"))
        rows = list(csv.reader(io.StringIO(archive.read(record_name).decode("utf-8"))))
        assert rows, "RECORD is empty"
        declared = {row[0]: row for row in rows if row}
        for name in archive.namelist():
            if name == record_name:
                continue
            assert name in declared, f"{name} is not listed in RECORD"
            entry = declared[name]
            digest_field = entry[1]
            if not digest_field.startswith("sha256="):
                continue
            encoded = digest_field.split("=", 1)[1]
            expected = base64.urlsafe_b64encode(hashlib.sha256(archive.read(name)).digest()).rstrip(b"=").decode("ascii")
            assert encoded == expected, f"digest mismatch for {name}"
            assert int(entry[2]) == len(archive.read(name))


def test_wheel_declares_the_console_script(tmp_path: Path) -> None:
    summary = _build(tmp_path)
    with zipfile.ZipFile(str(summary["wheel"])) as archive:
        entry_name = next(name for name in archive.namelist() if name.endswith("entry_points.txt"))
        text = archive.read(entry_name).decode("utf-8")
        metadata_name = next(name for name in archive.namelist() if name.endswith("METADATA"))
        metadata = archive.read(metadata_name).decode("utf-8")
    assert "tauhaulity = tauhaulity.cli:main" in text
    assert "Name: tauhaulity" in metadata
    assert "Requires-Python: >=3.12" in metadata


def test_zipapp_runs_a_scan_and_a_doctor(tmp_path: Path) -> None:
    summary = _build(tmp_path)
    zipapp_path = Path(str(summary["zipapp"]))
    assert zipapp_path.is_file() and zipapp_path.stat().st_size > 100_000

    version_run = subprocess.run(
        [sys.executable, str(zipapp_path), "--version"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert version_run.returncode == 0, version_run.stdout + version_run.stderr
    assert str(summary["version"]) in version_run.stdout

    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("VALUE = 1" + chr(10), encoding="utf-8")

    doctor = subprocess.run(
        [sys.executable, str(zipapp_path), "doctor", "--root", str(project)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert doctor.returncode == 0, doctor.stdout + doctor.stderr
    assert "result: healthy" in doctor.stdout

    audit = subprocess.run(
        [sys.executable, str(zipapp_path), "audit", str(project), "--no-repro", "--json"],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert audit.returncode in {0, 1, 2}, audit.stdout + audit.stderr
    payload = json.loads(audit.stdout)
    assert len(payload["findings"]) == 12


def test_zipapp_doctor_verify_self_strict_sealed(tmp_path: Path) -> None:
    summary = _build(tmp_path)
    zipapp_path = Path(str(summary["zipapp"]))
    assert zipapp_path.is_file()

    proc = subprocess.run(
        [sys.executable, str(zipapp_path), "doctor", "--verify-self", "--strict", "--json"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    self_integrity = payload["self_integrity"]
    assert self_integrity["ok"] is True
    assert self_integrity["verdict"] == "VERIFIED"
    assert self_integrity["manifest_mode"] == "sealed"
    assert self_integrity["isolated_probe_ran"] is True


def test_checksums_cover_both_artifacts(tmp_path: Path) -> None:
    summary = _build(tmp_path)
    manifest = Path(str(summary["checksums"]))
    lines = [line for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
    names = {line.split("  ", 1)[1] for line in lines}
    expected_names = {
        Path(str(summary["wheel"])).name,
        Path(str(summary["zipapp"])).name,
        Path(str(summary["sbom"])).name,
    }
    assert names == expected_names, f"unexpected SHA256SUMS entries: {names}"
    assert len(lines) == len(expected_names)
    for line in lines:
        digest, name = line.split("  ", 1)
        actual = hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()
        assert digest == actual


def test_double_build_is_bit_for_bit_reproducible(tmp_path: Path) -> None:
    dir_a = tmp_path / "build_a"
    dir_b = tmp_path / "build_b"
    summary_a = _build(dir_a)
    summary_b = _build(dir_b)

    for key in ("wheel", "zipapp", "sbom", "checksums"):
        path_a = Path(str(summary_a[key]))
        path_b = Path(str(summary_b[key]))
        assert path_a.name == path_b.name
        bytes_a = path_a.read_bytes()
        bytes_b = path_b.read_bytes()
        assert bytes_a == bytes_b, f"non-deterministic artifact detected for {key}"
        assert hashlib.sha256(bytes_a).hexdigest() == hashlib.sha256(bytes_b).hexdigest()

    for archive_path in (Path(str(summary_a["wheel"])), Path(str(summary_a["zipapp"]))):
        with zipfile.ZipFile(archive_path) as archive:
            for info in archive.infolist():
                assert info.date_time == (1980, 1, 1, 0, 0, 0), f"non-fixed mtime on {info.filename}"
                assert info.external_attr == (0o644 << 16), f"non-fixed mode on {info.filename}"


def test_embedded_self_manifest_present_and_verified(tmp_path: Path) -> None:
    source_manifest = ROOT / "tauhaulity" / "_self_manifest.json"
    existed_before = source_manifest.exists()

    summary = _build(tmp_path)
    wheel = Path(str(summary["wheel"]))
    zipapp_path = Path(str(summary["zipapp"]))
    version = str(summary["version"])

    assert source_manifest.exists() == existed_before, (
        "build_release.py must not write _self_manifest.json into the tracked source tree"
    )

    extracted_entries: dict[str, dict[str, object]] = {}
    for label, archive_path in (("wheel", wheel), ("zipapp", zipapp_path)):
        with zipfile.ZipFile(archive_path) as archive:
            assert "tauhaulity/_self_manifest.json" in archive.namelist(), (
                f"_self_manifest.json missing from {label}"
            )
            raw_manifest = archive.read("tauhaulity/_self_manifest.json")
            manifest = json.loads(raw_manifest.decode("utf-8"))

            assert manifest["schema_version"] == 1
            assert manifest["version"] == version
            entries = manifest["entries"]
            assert isinstance(entries, dict) and len(entries) > 0
            extracted_entries[label] = entries
            assert manifest["file_count"] == len(entries)
            assert len(str(manifest["tree_sha512"])) == 128
            assert len(str(manifest["tree_blake2b"])) == 128
            assert len(str(manifest["seal_hmac_sha512"])) == 128
            assert "tauhaulity/__init__.py" in entries
            assert "tauhaulity/_self_manifest.json" not in entries
            if label == "zipapp":
                assert "__main__.py" in entries
            else:
                assert "__main__.py" not in entries

            for rel_path, record in entries.items():
                assert rel_path.endswith(".py")
                member_bytes = archive.read(rel_path)
                assert record["size"] == len(member_bytes)
                assert record["sha512"] == hashlib.sha512(member_bytes).hexdigest()
                assert record["blake2b"] == hashlib.blake2b(member_bytes, digest_size=64).hexdigest()

            from tauhaulity.self_guard.manifest import verify_manifest_payload

            ok, failures, manifest_digest = verify_manifest_payload(
                raw_manifest,
                lambda p, zf=archive: zf.read(p) if p in zf.namelist() else None,
                expected_version=version,
            )
            assert ok, f"self-manifest failed verify_manifest_payload for {label}: {failures}"
            assert len(manifest_digest) == 128

    zipapp_pkg_entries = {
        k: v for k, v in extracted_entries["zipapp"].items() if k != "__main__.py"
    }
    assert extracted_entries["wheel"] == zipapp_pkg_entries


def test_cyclonedx_sbom_schema_and_artifact_hashes(tmp_path: Path) -> None:
    summary = _build(tmp_path)
    version = str(summary["version"])
    wheel = Path(str(summary["wheel"]))
    zipapp_path = Path(str(summary["zipapp"]))
    sbom_path = Path(str(summary["sbom"]))

    assert sbom_path.is_file()
    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))

    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["version"] == 1
    expected_uuid = uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"https://github.com/xTanTHaix/TAUHAULITY/releases/tag/v{version}",
    )
    assert sbom["serialNumber"] == f"urn:uuid:{expected_uuid}"

    root_comp = sbom["metadata"]["component"]
    assert root_comp["name"] == "tauhaulity"
    assert root_comp["version"] == version
    assert root_comp["purl"] == f"pkg:pypi/tauhaulity@{version}"
    assert any(lic.get("license", {}).get("id") == "MIT" for lic in root_comp["licenses"])
    assert any(
        ref.get("url") == "https://github.com/xTanTHaix/TAUHAULITY"
        for ref in root_comp["externalReferences"]
    )

    components_by_name = {comp["name"]: comp for comp in sbom["components"]}
    assert "tauhaulity_silicon_shield" in components_by_name
    rust_comp = components_by_name["tauhaulity_silicon_shield"]
    assert rust_comp["purl"] == "pkg:cargo/tauhaulity_silicon_shield@0.2.0"

    for artifact in (wheel, zipapp_path):
        assert artifact.name in components_by_name
        hashes = {item["alg"]: item["content"] for item in components_by_name[artifact.name]["hashes"]}
        raw = artifact.read_bytes()
        assert hashes["SHA-256"] == hashlib.sha256(raw).hexdigest()
        assert hashes["SHA-512"] == hashlib.sha512(raw).hexdigest()

    deps_by_ref = {entry["ref"]: entry["dependsOn"] for entry in sbom["dependencies"]}
    assert deps_by_ref[f"pkg:pypi/tauhaulity@{version}"] == []
    assert deps_by_ref["pkg:cargo/tauhaulity_silicon_shield@0.2.0"] == []
