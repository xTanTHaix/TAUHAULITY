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
import os
import re
import shutil
import subprocess
import sys
import uuid
import zipfile
from pathlib import Path

import pytest
try:
    import yaml as _yaml
except ImportError:  # Zero-dep CI installs only pytest; fallback checks still run.
    _yaml = None

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "scripts" / "build_release.py"
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
REAL_WIN_DLL = ROOT / "rust_silicon_shield" / "target" / "release" / "tauhaulity_silicon_shield.dll"
_SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")


def _native_crate_version() -> str:
    """Return the version declared by `rust_silicon_shield/Cargo.toml`.

    The SBOM records the crate version it actually built, so the test reads the
    manifest rather than hardcoding a literal. That keeps a crate bump from
    breaking the SBOM assertion while still proving the SBOM tracks the manifest.
    """

    manifest = (ROOT / "rust_silicon_shield" / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'^\s*version\s*=\s*"([^"]+)"', manifest, re.MULTILINE)
    assert match is not None, "Cargo.toml must declare a package version"
    return match.group(1)


def _build(tmp_path: Path, extra_args: list[str] | None = None) -> dict[str, object]:
    cmd = [sys.executable, str(BUILDER), "--output", str(tmp_path)]
    if extra_args:
        cmd.extend(extra_args)
    completed = subprocess.run(
        cmd,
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
    # The native crate version is read from its Cargo.toml, so this assertion
    # follows the crate rather than pinning a literal: bumping the crate must not
    # require editing the SBOM test.
    native_version = _native_crate_version()
    assert rust_comp["purl"] == f"pkg:cargo/tauhaulity_silicon_shield@{native_version}"

    for artifact in (wheel, zipapp_path):
        assert artifact.name in components_by_name
        hashes = {item["alg"]: item["content"] for item in components_by_name[artifact.name]["hashes"]}
        raw = artifact.read_bytes()
        assert hashes["SHA-256"] == hashlib.sha256(raw).hexdigest()
        assert hashes["SHA-512"] == hashlib.sha512(raw).hexdigest()

    deps_by_ref = {entry["ref"]: entry["dependsOn"] for entry in sbom["dependencies"]}
    assert deps_by_ref[f"pkg:pypi/tauhaulity@{version}"] == []
    assert deps_by_ref[f"pkg:cargo/tauhaulity_silicon_shield@{native_version}"] == []
    assert not any(str(entry["ref"]).startswith("native/") for entry in sbom["dependencies"])


def test_default_pure_python_sbom_unchanged_without_native_lib(tmp_path: Path) -> None:
    from scripts.generate_sbom import build_sbom_document

    empty_dist = tmp_path / "empty_dist"
    empty_dist.mkdir()
    doc_a = build_sbom_document(root=ROOT, dist_dir=empty_dist)
    doc_b = build_sbom_document(root=ROOT, dist_dir=empty_dist, native_lib=None, platform_tag=None)
    assert json.dumps(doc_a, sort_keys=True) == json.dumps(doc_b, sort_keys=True)
    assert not any(str(comp.get("bom-ref", "")).startswith("native/") for comp in doc_a["components"])


@pytest.mark.parametrize(
    ("lib_name", "platform_tag", "payload"),
    [
        ("tauhaulity_silicon_shield.dll", "win_amd64", b"MZ-contract-test-payload-0123456789"),
        ("libtauhaulity_silicon_shield.so", "manylinux_2_35_x86_64", b"\x7fELF-contract-test-payload-9876543210"),
    ],
)
def test_platform_wheel_contract_determinism_and_tamper_detection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    lib_name: str,
    platform_tag: str,
    payload: bytes,
) -> None:
    from tauhaulity.self_guard import manifest as manifest_mod

    lib_path = tmp_path / "native_src" / lib_name
    lib_path.parent.mkdir()
    lib_path.write_bytes(payload)

    dir_a = tmp_path / "build_a"
    dir_b = tmp_path / "build_b"
    args = ["--native-lib", str(lib_path), "--platform-tag", platform_tag, "--skip-zipapp"]
    summary_a = _build(dir_a, args)
    summary_b = _build(dir_b, args)

    version = str(summary_a["version"])
    wheel_a = Path(str(summary_a["wheel"]))
    wheel_b = Path(str(summary_b["wheel"]))
    assert wheel_a.name == f"tauhaulity-{version}-py3-none-{platform_tag}.whl"
    assert summary_a["zipapp"] is None
    assert summary_a["root_is_purelib"] is False
    assert wheel_a.read_bytes() == wheel_b.read_bytes()
    assert Path(str(summary_a["sbom"])).read_bytes() == Path(str(summary_b["sbom"])).read_bytes()
    assert Path(str(summary_a["checksums"])).read_bytes() == Path(str(summary_b["checksums"])).read_bytes()

    native_member = f"tauhaulity/primitives/_native/{lib_name}"
    with zipfile.ZipFile(wheel_a) as archive:
        assert archive.testzip() is None
        wheel_meta_name = next(name for name in archive.namelist() if name.endswith("/WHEEL"))
        wheel_meta = archive.read(wheel_meta_name).decode("utf-8")
        assert "Root-Is-Purelib: false" in wheel_meta
        assert f"Tag: py3-none-{platform_tag}" in wheel_meta

        assert native_member in archive.namelist()
        native_info = archive.getinfo(native_member)
        assert native_info.date_time == (1980, 1, 1, 0, 0, 0)
        assert native_info.external_attr == (0o755 << 16)
        assert archive.read(native_member) == payload

        record_name = next(name for name in archive.namelist() if name.endswith("/RECORD"))
        rows = list(csv.reader(io.StringIO(archive.read(record_name).decode("utf-8"))))
        declared = {row[0]: row for row in rows if row}
        assert native_member in declared
        expected_b64 = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode("ascii")
        assert declared[native_member][1] == f"sha256={expected_b64}"
        assert int(declared[native_member][2]) == len(payload)

        raw_manifest = archive.read("tauhaulity/_self_manifest.json")
        manifest_doc = json.loads(raw_manifest.decode("utf-8"))
        assert native_member in manifest_doc["entries"]
        entry = manifest_doc["entries"][native_member]
        assert entry["size"] == len(payload)
        assert entry["sha512"] == hashlib.sha512(payload).hexdigest()
        assert entry["blake2b"] == hashlib.blake2b(payload, digest_size=64).hexdigest()

        extract_root = tmp_path / "extracted"
        archive.extractall(extract_root)

    # Check SBOM contains both crate metadata and bundled binary hashes.
    sbom = json.loads(Path(str(summary_a["sbom"])).read_text(encoding="utf-8"))
    by_name = {comp["name"]: comp for comp in sbom["components"]}
    assert "tauhaulity_silicon_shield" in by_name
    assert lib_name in by_name
    native_comp = by_name[lib_name]
    hashes = {item["alg"]: item["content"] for item in native_comp["hashes"]}
    assert hashes["SHA-256"] == hashlib.sha256(payload).hexdigest()
    assert hashes["SHA-512"] == hashlib.sha512(payload).hexdigest()
    props = {item["name"]: item["value"] for item in native_comp["properties"]}
    assert props["tauhaulity:external-crates"] == "0"
    assert props["tauhaulity:bundled-path"] == native_member
    assert props["tauhaulity:platform-tag"] == platform_tag

    # Verify extracted wheel passes strict manifest verification.
    pkg_dir = extract_root / "tauhaulity"
    monkeypatch.delenv(manifest_mod.MANIFEST_ENV_VAR, raising=False)
    fs_reader, fs_lister = manifest_mod._build_filesystem_reader(pkg_dir)
    monkeypatch.setattr(
        manifest_mod,
        "_load_package_accessors",
        lambda: (fs_reader, fs_lister, raw_manifest, version),
    )
    ok_clean, mode_clean, _, failures_clean = manifest_mod.verify_package_manifest(strict=True)
    assert ok_clean is True, failures_clean
    assert mode_clean == "sealed"

    # Flip 1 byte in the bundled native binary -> tampered.
    extracted_bin = extract_root / Path(native_member)
    flipped = bytearray(payload)
    flipped[len(flipped) // 2] ^= 0x01
    extracted_bin.write_bytes(bytes(flipped))
    ok_flip, mode_flip, _, failures_flip = manifest_mod.verify_package_manifest(strict=True)
    assert ok_flip is False
    assert mode_flip == "tampered"
    assert any(native_member in msg for msg in failures_flip)

    # Restore valid binary, then drop an unmanifested shadow file inside _native/.
    extracted_bin.write_bytes(payload)
    for rogue_name in ("rogue.dll", "rogue.so", "rogue.pyd", "hook.pth"):
        rogue_path = extracted_bin.parent / rogue_name
        rogue_path.write_bytes(b"rogue")
        ok_rogue, mode_rogue, _, failures_rogue = manifest_mod.verify_package_manifest(strict=True)
        assert ok_rogue is False, f"{rogue_name} was not rejected"
        assert mode_rogue == "tampered"
        assert failures_rogue
        rogue_path.unlink()

    # Check zip reader also flags an unmanifested .dll dropped into a platform wheel.
    tampered_zip = tmp_path / f"tampered_{platform_tag}.whl"
    shutil.copy2(wheel_a, tampered_zip)
    with zipfile.ZipFile(tampered_zip, "a") as zf:
        zf.writestr("tauhaulity/primitives/_native/extra.dll", b"evil")
    z_reader, z_lister, z_manifest = manifest_mod._build_zip_reader(tampered_zip, "")
    monkeypatch.setattr(
        manifest_mod,
        "_load_package_accessors",
        lambda: (z_reader, z_lister, z_manifest, version),
    )
    ok_zip, mode_zip, _, failures_zip = manifest_mod.verify_package_manifest(strict=True)
    assert ok_zip is False
    assert mode_zip == "tampered"
    assert any("extra.dll" in msg for msg in failures_zip)


def test_platform_wheel_rejects_invalid_args(tmp_path: Path) -> None:
    good_dll = tmp_path / "tauhaulity_silicon_shield.dll"
    good_dll.write_bytes(b"MZ-non-empty")
    bad_name = tmp_path / "evil.dll"
    bad_name.write_bytes(b"MZ-non-empty")
    empty_dll = tmp_path / "empty" / "tauhaulity_silicon_shield.dll"
    empty_dll.parent.mkdir()
    empty_dll.write_bytes(b"")

    invalid_cases = [
        ["--native-lib", str(good_dll)],
        ["--platform-tag", "win_amd64"],
        ["--native-lib", str(good_dll), "--platform-tag", "win-amd64;evil"],
        ["--native-lib", str(good_dll), "--platform-tag", "any"],
        ["--native-lib", str(bad_name), "--platform-tag", "win_amd64"],
        ["--native-lib", str(good_dll), "--platform-tag", "manylinux_2_35_x86_64"],
        ["--native-lib", str(empty_dll), "--platform-tag", "win_amd64"],
    ]
    for case in invalid_cases:
        proc = subprocess.run(
            [sys.executable, str(BUILDER), "--output", str(tmp_path / "out"), *case],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode != 0, f"expected failure for args={case!r}"

    symlink_dll = tmp_path / "sym" / "tauhaulity_silicon_shield.dll"
    symlink_dll.parent.mkdir()
    try:
        symlink_dll.symlink_to(good_dll)
    except OSError:
        return
    proc = subprocess.run(
        [
            sys.executable,
            str(BUILDER),
            "--output",
            str(tmp_path / "out_sym"),
            "--native-lib",
            str(symlink_dll),
            "--platform-tag",
            "win_amd64",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode != 0


def test_build_release_updates_sha256sums_sorted_without_duplicates(tmp_path: Path) -> None:
    base = _build(tmp_path)
    pure_wheel = Path(str(base["wheel"]))
    assert pure_wheel.is_file()

    dll_path = tmp_path / "src_bin" / "tauhaulity_silicon_shield.dll"
    dll_path.parent.mkdir()
    dll_path.write_bytes(b"MZ-sha256sums-merge-test")

    plat = _build(
        tmp_path,
        ["--native-lib", str(dll_path), "--platform-tag", "win_amd64", "--skip-zipapp"],
    )
    plat_wheel = Path(str(plat["wheel"]))
    assert pure_wheel.is_file(), "platform build must not delete pure-Python wheel"
    assert plat_wheel.is_file()

    lines = [line for line in (tmp_path / "SHA256SUMS").read_text(encoding="utf-8").splitlines() if line.strip()]
    names = [line.split("  ", 1)[1] for line in lines]
    assert names == sorted(names)
    assert len(names) == len(set(names))
    assert set(names) == {pure_wheel.name, plat_wheel.name, "tauhaulity.pyz", "sbom.cdx.json"}
    for line in lines:
        digest, name = line.split("  ", 1)
        assert digest == hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()


def test_real_windows_platform_wheel_clean_venv_smoke_and_tamper(tmp_path: Path) -> None:
    if sys.platform != "win32" or not REAL_WIN_DLL.is_file():
        pytest.skip("real release tauhaulity_silicon_shield.dll not present on this host")

    dist_dir = tmp_path / "dist"
    summary = _build(
        dist_dir,
        ["--native-lib", str(REAL_WIN_DLL), "--platform-tag", "win_amd64", "--skip-zipapp"],
    )
    wheel = Path(str(summary["wheel"]))
    assert wheel.name.endswith("-py3-none-win_amd64.whl")

    venv_dir = tmp_path / "clean_venv"
    venv_proc = subprocess.run(
        [sys.executable, "-m", "venv", str(venv_dir)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert venv_proc.returncode == 0, venv_proc.stdout + venv_proc.stderr
    venv_python = venv_dir / "Scripts" / "python.exe"

    install_proc = subprocess.run(
        [str(venv_python), "-m", "pip", "install", "--no-deps", "--no-index", str(wheel)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert install_proc.returncode == 0, install_proc.stdout + install_proc.stderr

    # Strip Rust/Cargo/MinGW and repo overrides from the smoke-test environment.
    clean_env = dict(os.environ)
    for var in (
        "PYTHONPATH",
        "TAUHAULITY_SILICON_SHIELD",
        "TAUHAULITY_SHIELD_LIB",
        "TAUHAULITY_NATIVE_LIB",
        "TAUHAULITY_SELF_MANIFEST",
    ):
        clean_env.pop(var, None)
    clean_env["PATH"] = os.pathsep.join(
        entry
        for entry in clean_env.get("PATH", "").split(os.pathsep)
        if entry and not any(tok in entry.lower() for tok in ("cargo", "rust", "mingw"))
    )

    isolated_cwd = tmp_path / "isolated_cwd"
    isolated_cwd.mkdir()

    def _run_doctor(*extra: str) -> tuple[int, dict[str, object]]:
        proc = subprocess.run(
            [str(venv_python), "-m", "tauhaulity", "doctor", *extra, "--json"],
            cwd=str(isolated_cwd),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        return proc.returncode, json.loads(proc.stdout)

    doc_code, doc_payload = _run_doctor()
    assert doc_code == 0, doc_payload
    checks = {item["name"]: item for item in doc_payload["checks"]}
    assert checks["native_engine"]["ok"] is True, checks["native_engine"]
    assert str(checks["native_engine"]["detail"]).startswith("rust "), checks["native_engine"]

    strict_code, strict_payload = _run_doctor("--verify-self", "--strict")
    assert strict_code == 0, strict_payload
    assert strict_payload["self_integrity"]["verdict"] == "VERIFIED"
    assert strict_payload["self_integrity"]["manifest_mode"] == "sealed"

    locate_proc = subprocess.run(
        [
            str(venv_python),
            "-c",
            "import importlib.util, pathlib; s = importlib.util.find_spec('tauhaulity'); print(pathlib.Path(s.origin).resolve().parent / 'primitives' / '_native' / 'tauhaulity_silicon_shield.dll')",
        ],
        cwd=str(isolated_cwd),
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert locate_proc.returncode == 0, locate_proc.stderr
    installed_dll = Path(locate_proc.stdout.strip())
    assert installed_dll.is_file()

    # Flip 1 byte in the installed native DLL and assert exit code 5 (SELF_COMPROMISED).
    raw = bytearray(installed_dll.read_bytes())
    raw[len(raw) // 2] ^= 0x01
    installed_dll.write_bytes(bytes(raw))

    tamper_code, tamper_payload = _run_doctor("--verify-self", "--strict")
    assert tamper_code == 5, (tamper_code, tamper_payload)
    assert tamper_payload["self_integrity"]["verdict"] == "SELF_COMPROMISED"
    assert tamper_payload["self_integrity"]["manifest_mode"] == "tampered"


def test_release_workflows_sha_pinned_and_least_privilege() -> None:
    for wf_name in ("release-wheels.yml", "release-attestation.yml"):
        wf_path = WORKFLOWS_DIR / wf_name
        assert wf_path.is_file(), f"missing workflow: {wf_path}"
        raw_text = wf_path.read_text(encoding="utf-8").replace("\r\n", "\n")
        # Zero-dep line checks always run even when PyYAML is not installed in CI.
        assert "permissions:\n  contents: read" in raw_text, wf_name
        run_indent: int | None = None
        for line in raw_text.splitlines():
            stripped = line.strip()
            indent = len(line) - len(line.lstrip(" "))
            if run_indent is not None:
                if stripped and indent <= run_indent:
                    run_indent = None
                else:
                    assert "${{ inputs." not in stripped, f"unsafe input interpolation in run: of {wf_name}"
                    assert "${{ github.event." not in stripped, f"unsafe event interpolation in run: of {wf_name}"
                    if "pip install" in stripped and "--no-index" not in stripped:
                        assert "--require-hashes" in stripped, f"pip install missing --require-hashes in {wf_name}: {stripped!r}"
                    continue
            if stripped.startswith("uses:"):
                uses_val = stripped.split(":", 1)[1].strip().split("#", 1)[0].strip().strip("\"'")
                assert _SHA_PIN_RE.fullmatch(uses_val), f"unpinned action in {wf_name}: {uses_val!r}"
            elif stripped.startswith("run:"):
                inline = stripped.split(":", 1)[1].strip()
                if inline in {"|", "|-", ">", ">-"}:
                    run_indent = indent
                else:
                    assert "${{ inputs." not in inline, f"unsafe input interpolation in run: of {wf_name}"
                    assert "${{ github.event." not in inline, f"unsafe event interpolation in run: of {wf_name}"
                    if "pip install" in inline and "--no-index" not in inline:
                        assert "--require-hashes" in inline, f"pip install missing --require-hashes in {wf_name}: {inline!r}"
        if _yaml is None:
            continue
        doc = _yaml.safe_load(raw_text)
        assert isinstance(doc, dict)
        assert doc.get("permissions") == {"contents": "read"}, wf_name
        jobs = doc.get("jobs")
        assert isinstance(jobs, dict) and jobs
        for job_id, job in jobs.items():
            perms = job.get("permissions", {})
            assert not (
                perms.get("id-token") == "write" and perms.get("contents") == "write"
            ), f"{wf_name}:{job_id} mixes id-token:write and contents:write"
            for step in job.get("steps", []):
                uses = step.get("uses")
                if uses is not None:
                    assert _SHA_PIN_RE.fullmatch(str(uses)), (
                        f"unpinned action in {wf_name}:{job_id}: {uses!r}"
                    )
                run_block = step.get("run")
                if isinstance(run_block, str):
                    assert "${{ inputs." not in run_block, f"unsafe input interpolation in {wf_name}:{job_id}"
                    assert "${{ github.event." not in run_block, f"unsafe event interpolation in {wf_name}:{job_id}"
                    if "pip install" in run_block and "--no-index" not in run_block:
                        assert "--require-hashes" in run_block, (
                            f"pip install missing --require-hashes in {wf_name}:{job_id}"
                        )


def test_write_checksums_rehashes_existing_files_and_rejects_unsafe_names(
    tmp_path: Path,
) -> None:
    from scripts import build_release

    dist = tmp_path / "dist"
    dist.mkdir()
    fresh = dist / "tauhaulity-0.6.5-py3-none-any.whl"
    fresh.write_bytes(b"fresh-wheel-bytes")
    existing = dist / "tauhaulity.pyz"
    existing.write_bytes(b"existing-zipapp-bytes")
    real_existing_sha = hashlib.sha256(existing.read_bytes()).hexdigest()
    real_fresh_sha = hashlib.sha256(fresh.read_bytes()).hexdigest()
    forged_sha = "f" * 64

    (dist / "SHA256SUMS").write_text(
        "\n".join(
            [
                f"{forged_sha}  {existing.name}",
                f"{forged_sha}  C:drive_prefix.whl",
                f"{forged_sha}  stream:ads.whl",
                f"{forged_sha}  .",
                f"{forged_sha}  ..",
                f"{forged_sha}  bad\x07ctrl.whl",
                f"{forged_sha}  ../escape.whl",
                f"{forged_sha}  sub\\escape.whl",
                f"{forged_sha}   leading_space.whl",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    outside = tmp_path / "outside.whl"
    outside.write_bytes(b"outside-secret")
    link_path = dist / "link.whl"
    created_link = False
    try:
        link_path.symlink_to(outside)
        created_link = True
    except OSError:
        created_link = False
    if created_link:
        with (dist / "SHA256SUMS").open("a", encoding="utf-8") as handle:
            handle.write(f"{forged_sha}  {link_path.name}\n")

    manifest = build_release.write_checksums([fresh], dist)
    lines = [line for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert lines == sorted(
        [
            f"{real_fresh_sha}  {fresh.name}",
            f"{real_existing_sha}  {existing.name}",
        ],
        key=lambda item: item.split("  ", 1)[1],
    )
    assert forged_sha not in manifest.read_text(encoding="utf-8")

    # Passing a symlinked artifact directly must fail closed.
    if created_link:
        with pytest.raises(ValueError):
            build_release.write_checksums([link_path], dist)


@pytest.mark.parametrize(
    "bad_native_name",
    [
        "evil.exe",
        "evil.dylib",
        "libevil.so.1",
        "libevil.so.1.2.3",
        "libtauhaulity_silicon_shield.dll",
        "tauhaulity_silicon_shield.so",
        "libtauhaulity_silicon_shield.so.1",
    ],
)
def test_manifest_rejects_exe_dylib_versioned_so_and_non_canonical_names(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_native_name: str,
) -> None:
    from tauhaulity.self_guard import manifest as manifest_mod

    fake_pkg = tmp_path / "pkg" / "tauhaulity"
    native_dir = fake_pkg / "primitives" / "_native"
    native_dir.mkdir(parents=True)
    init_bytes = b'__version__ = "0.6.5"\n'
    (fake_pkg / "__init__.py").write_bytes(init_bytes)
    manifest_bytes = manifest_mod.build_canonical_manifest(
        [("tauhaulity/__init__.py", init_bytes)],
        version="0.6.5",
    )
    (fake_pkg / manifest_mod.MANIFEST_FILENAME).write_bytes(manifest_bytes)
    monkeypatch.delenv(manifest_mod.MANIFEST_ENV_VAR, raising=False)

    # Filesystem reader check.
    bad_file = native_dir / bad_native_name
    bad_file.write_bytes(b"shadow-binary")
    fs_reader, fs_lister = manifest_mod._build_filesystem_reader(fake_pkg)
    monkeypatch.setattr(
        manifest_mod,
        "_load_package_accessors",
        lambda: (fs_reader, fs_lister, manifest_bytes, "0.6.5"),
    )
    ok_fs, mode_fs, _, failures_fs = manifest_mod.verify_package_manifest(strict=True)
    assert ok_fs is False, f"fs accepted {bad_native_name}"
    assert mode_fs == "tampered"
    assert failures_fs
    bad_file.unlink()

    # ZIP reader check.
    rel_bad = f"tauhaulity/primitives/_native/{bad_native_name}"
    zip_path = tmp_path / "shadow.whl"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("tauhaulity/__init__.py", init_bytes)
        zf.writestr(f"tauhaulity/{manifest_mod.MANIFEST_FILENAME}", manifest_bytes)
        zf.writestr(rel_bad, b"shadow-binary")
    z_reader, z_lister, z_manifest = manifest_mod._build_zip_reader(zip_path, "")
    monkeypatch.setattr(
        manifest_mod,
        "_load_package_accessors",
        lambda: (z_reader, z_lister, z_manifest, "0.6.5"),
    )
    ok_zip, mode_zip, _, failures_zip = manifest_mod.verify_package_manifest(strict=True)
    assert ok_zip is False, f"zip accepted {bad_native_name}"
    assert mode_zip == "tampered"
    assert failures_zip

    # Forged manifest listing the disallowed name must also fail closed.
    forged = manifest_mod.build_canonical_manifest(
        [("tauhaulity/__init__.py", init_bytes), (rel_bad, b"shadow-binary")],
        version="0.6.5",
    )
    ok_forged, forged_failures, _ = manifest_mod.verify_manifest_payload(
        forged,
        lambda rel: {"tauhaulity/__init__.py": init_bytes, rel_bad: b"shadow-binary"}.get(rel),
        expected_version="0.6.5",
    )
    assert ok_forged is False, f"forged manifest accepted {bad_native_name}"
    assert forged_failures


def test_build_release_platform_tag_and_iter_package_exclusions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scripts import build_release

    good_so = tmp_path / "libtauhaulity_silicon_shield.so"
    good_so.write_bytes(b"\x7fELF-valid")

    # macOS tag with .so must be rejected.
    with pytest.raises(ValueError, match="ELF shared object"):
        build_release._load_validated_native_lib(good_so, "macosx_14_0_arm64")

    # Linux/POSIX tags with .so must be accepted.
    for linux_tag in ("manylinux_2_35_x86_64", "musllinux_1_2_x86_64", "linux_x86_64"):
        arc_path, raw = build_release._load_validated_native_lib(good_so, linux_tag)
        assert arc_path == "tauhaulity/primitives/_native/libtauhaulity_silicon_shield.so"
        assert raw == b"\x7fELF-valid"

    # _iter_package_files must exclude .exe, .dylib, and versioned .so.<N>.
    pkg_root = build_release.ROOT / "tauhaulity"
    synthetic_paths = [
        pkg_root / "clean_mod.py",
        pkg_root / "stray.exe",
        pkg_root / "stray.dylib",
        pkg_root / "libstray.so.1",
        pkg_root / "libstray.so.1.2.3",
    ]
    monkeypatch.setattr(build_release, "safe_walk_files", lambda _root: iter(synthetic_paths))
    filtered = build_release._iter_package_files()
    assert filtered == [pkg_root / "clean_mod.py"]

    # Intermediate NTFS junction or symlink parent on native_lib must be rejected.
    real_dir = tmp_path / "real_native"
    real_dir.mkdir()
    (real_dir / "tauhaulity_silicon_shield.dll").write_bytes(b"MZ-valid")
    link_parent = tmp_path / "link_parent"
    if os.name == "nt":
        mk = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_parent), str(real_dir)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if mk.returncode == 0:
            try:
                with pytest.raises(ValueError, match="symlink or junction"):
                    build_release._load_validated_native_lib(
                        link_parent / "tauhaulity_silicon_shield.dll",
                        "win_amd64",
                    )
            finally:
                os.rmdir(link_parent)
    else:
        link_parent.symlink_to(real_dir, target_is_directory=True)
        with pytest.raises(ValueError, match="symlink or junction"):
            build_release._load_validated_native_lib(
                link_parent / "tauhaulity_silicon_shield.dll",
                "win_amd64",
            )


def test_sbom_selects_wheel_matching_platform_tag_and_validates_cli_tag(
    tmp_path: Path,
) -> None:
    from scripts import generate_sbom

    version = generate_sbom.read_python_version(ROOT)
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel_payloads = {
        "any": b"pure-wheel-bytes",
        "aarch64_linux": b"aarch64-wheel-bytes",
        "win_amd64": b"win-amd64-wheel-bytes",
        "manylinux_2_35_x86_64": b"manylinux-wheel-bytes",
    }
    for tag, data in wheel_payloads.items():
        (dist / f"tauhaulity-{version}-py3-none-{tag}.whl").write_bytes(data)

    win_dll = tmp_path / "tauhaulity_silicon_shield.dll"
    win_dll.write_bytes(b"MZ-sbom-win")
    doc_win = generate_sbom.build_sbom_document(
        root=ROOT,
        dist_dir=dist,
        version=version,
        native_lib=win_dll,
        platform_tag="win_amd64",
    )
    win_hashes = {h["alg"]: h["content"] for h in doc_win["metadata"]["component"]["hashes"]}
    assert win_hashes["SHA-256"] == hashlib.sha256(wheel_payloads["win_amd64"]).hexdigest()

    linux_so = tmp_path / "libtauhaulity_silicon_shield.so"
    linux_so.write_bytes(b"\x7fELF-sbom-linux")
    doc_linux = generate_sbom.build_sbom_document(
        root=ROOT,
        dist_dir=dist,
        version=version,
        native_lib=linux_so,
        platform_tag="manylinux_2_35_x86_64",
    )
    linux_hashes = {h["alg"]: h["content"] for h in doc_linux["metadata"]["component"]["hashes"]}
    assert (
        linux_hashes["SHA-256"]
        == hashlib.sha256(wheel_payloads["manylinux_2_35_x86_64"]).hexdigest()
    )

    doc_pure = generate_sbom.build_sbom_document(root=ROOT, dist_dir=dist, version=version)
    pure_hashes = {h["alg"]: h["content"] for h in doc_pure["metadata"]["component"]["hashes"]}
    assert pure_hashes["SHA-256"] == hashlib.sha256(wheel_payloads["any"]).hexdigest()

    # Standalone CLI must reject unsafe platform tags before building bom-ref.
    for bad_tag in ("win_amd64/../evil", "any", "macosx-14;id"):
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "generate_sbom.py"),
                "--out",
                str(tmp_path / "bad_sbom.json"),
                "--dist-dir",
                str(dist),
                "--platform-tag",
                bad_tag,
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode != 0, f"generate_sbom accepted invalid platform_tag={bad_tag!r}"

    # Intermediate NTFS junction or symlink parent on native_lib must be rejected.
    real_dir = tmp_path / "sbom_real_native"
    real_dir.mkdir()
    (real_dir / "tauhaulity_silicon_shield.dll").write_bytes(b"MZ-valid-sbom")
    link_parent = tmp_path / "sbom_link_parent"
    if os.name == "nt":
        mk = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_parent), str(real_dir)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if mk.returncode == 0:
            try:
                with pytest.raises(ValueError, match="symlink or junction"):
                    generate_sbom.build_sbom_document(
                        root=ROOT,
                        dist_dir=dist,
                        version=version,
                        native_lib=link_parent / "tauhaulity_silicon_shield.dll",
                        platform_tag="win_amd64",
                    )
            finally:
                os.rmdir(link_parent)
    else:
        link_parent.symlink_to(real_dir, target_is_directory=True)
        with pytest.raises(ValueError, match="symlink or junction"):
            generate_sbom.build_sbom_document(
                root=ROOT,
                dist_dir=dist,
                version=version,
                native_lib=link_parent / "tauhaulity_silicon_shield.dll",
                platform_tag="win_amd64",
            )


def test_isolated_probe_hashes_canonical_native_binary_dir_and_zip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scripts import build_release
    from tauhaulity.self_guard import isolated_probe

    dll_bytes = b"MZ-isolated-probe-native-binary"
    src_dll = tmp_path / "tauhaulity_silicon_shield.dll"
    src_dll.write_bytes(dll_bytes)
    version = build_release.project_version()
    wheel = build_release.build_wheel(
        tmp_path / "dist",
        version,
        native_lib=src_dll,
        platform_tag="win_amd64",
    )
    native_rel = "tauhaulity/primitives/_native/tauhaulity_silicon_shield.dll"
    expected_sha512 = hashlib.sha512(dll_bytes).hexdigest()

    # Verify ZIP target hashes the canonical native binary in both host and -I -S child.
    zip_spec = {"mode": "zip", "path": str(wheel), "prefix": ""}
    zip_host = isolated_probe._hash_target_in_host(zip_spec)
    assert native_rel in zip_host["entries"]
    assert zip_host["entries"][native_rel]["sha512"] == expected_sha512

    monkeypatch.setattr(isolated_probe, "_locate_package_target", lambda: zip_spec)
    ok_zip, failures_zip, _ = isolated_probe.run_isolated_self_probe()
    assert ok_zip is True, failures_zip

    # Verify filesystem dir target hashes the canonical native binary in both host and -I -S child.
    extract_dir = tmp_path / "extracted"
    with zipfile.ZipFile(wheel, "r") as zf:
        zf.extractall(extract_dir)
    dir_spec = {"mode": "dir", "path": str(extract_dir / "tauhaulity"), "prefix": ""}
    dir_host = isolated_probe._hash_target_in_host(dir_spec)
    assert native_rel in dir_host["entries"]
    assert dir_host["entries"][native_rel]["sha512"] == expected_sha512

    monkeypatch.setattr(isolated_probe, "_locate_package_target", lambda: dir_spec)
    ok_dir, failures_dir, _ = isolated_probe.run_isolated_self_probe()
    assert ok_dir is True, failures_dir

    # Simulate host hiding the native DLL while -I -S child reads disk directly.
    real_hash_host = isolated_probe._hash_target_in_host

    def _hide_native(spec: dict[str, str]) -> dict[str, object]:
        report = dict(real_hash_host(spec))
        entries = {k: v for k, v in dict(report["entries"]).items() if k != native_rel}
        report["entries"] = entries
        return report

    monkeypatch.setattr(isolated_probe, "_hash_target_in_host", _hide_native)
    ok_hidden, failures_hidden, _ = isolated_probe.run_isolated_self_probe()
    assert ok_hidden is False
    assert any(native_rel in msg for msg in failures_hidden)


def test_release_workflows_tag_validation_bundle_guards_and_smoke_hygiene() -> None:
    from scripts import build_release

    expected_tag = f"v{build_release.project_version()}"
    wheels_text = (WORKFLOWS_DIR / "release-wheels.yml").read_text(encoding="utf-8")
    attest_text = (WORKFLOWS_DIR / "release-attestation.yml").read_text(encoding="utf-8")

    # Both Windows and Linux smoke tests must clear TAUHAULITY_SELF_MANIFEST.
    assert "Env:TAUHAULITY_SELF_MANIFEST" in wheels_text
    assert "-u TAUHAULITY_SELF_MANIFEST" in wheels_text
    assert wheels_text.count("if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }") >= 3
    assert "cargo build --release --locked" in wheels_text
    assert '"readelf", "--version-info"' in wheels_text
    assert '"readelf", "-d"' in wheels_text
    assert "WHEEL_COUNT" in wheels_text
    assert "head -n 1" not in wheels_text

    for wf_name, raw_text in (
        ("release-wheels.yml", wheels_text),
        ("release-attestation.yml", attest_text),
    ):
        assert "if-no-files-found: error" in raw_text, wf_name
        assert '! -s "${BUNDLE_PATH}"' in raw_text, wf_name
        assert "exit 1" in raw_text, wf_name
        assert "*.intoto.jsonl" not in raw_text, wf_name
        assert "dist/*.whl" not in raw_text, wf_name
        assert r"v[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9._-]*)?" in raw_text, wf_name
        assert "project_version()" in raw_text, wf_name
        if _yaml is None:
            continue
        doc = _yaml.safe_load(raw_text)
        steps_by_name = {
            step["name"]: step
            for job in doc["jobs"].values()
            for step in job.get("steps", [])
        }

        # Copy step must fail loudly on missing or empty BUNDLE_PATH.
        copy_steps = [s for n, s in steps_by_name.items() if "in-toto provenance bundle" in n]
        assert len(copy_steps) == 1, wf_name
        copy_run = str(copy_steps[0]["run"])
        assert '! -s "${BUNDLE_PATH}"' in copy_run, wf_name
        assert "exit 1" in copy_run, wf_name

        # gh release upload must use explicit filenames without unexpanded globs.
        upload_steps = [s for n, s in steps_by_name.items() if "GitHub Release" in n]
        assert len(upload_steps) == 1, wf_name
        upload_run = str(upload_steps[0]["run"])
        assert "*.intoto.jsonl" not in upload_run, wf_name
        assert "dist/*.whl" not in upload_run, wf_name

        # Tag resolution must validate regex and match project_version() before GITHUB_OUTPUT.
        resolve_run = str(steps_by_name["Resolve target release tag"]["run"])
        assert r"v[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9._-]*)?" in resolve_run, wf_name
        assert "project_version()" in resolve_run, wf_name
        assert resolve_run.index("project_version()") < resolve_run.index("GITHUB_OUTPUT"), wf_name

    # Directly verify the exact tag regex + version check behavior.
    tag_re = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9._-]*)?")
    assert tag_re.fullmatch(expected_tag) is not None
    assert tag_re.fullmatch("v1.0.0;evil") is None
    assert tag_re.fullmatch("1.0.0") is None
    assert tag_re.fullmatch(f"{expected_tag}\n") is None
