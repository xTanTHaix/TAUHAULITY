"""Hostile adversarial test suite for TAUHAULITY Phase 2 (v0.6.0-alpha2).

Targets four primary security surfaces:
1. ``tauhaulity.self_guard`` (bytecode audit, manifest verification, sealed ``.pyz``,
   ``TAUHAULITY_SELF_MANIFEST`` fail-closed CLI behavior).
2. ``tauhaulity.circuit`` AEAD & 64 KiB framing (Python vs Rust differential parity,
   Poly1305 2^130 - 5 modular reduction edge cases, framing/AAD tampering, streaming
   authentication isolation, strict type guards).
3. ``tauhaulity.circuit.memory_hygiene`` / ``SecureBuffer`` (use-after-close, idempotent
   teardown, sub-slice view lifecycle, size validation, GC hygiene, concurrency stress).
4. Rust ``tauhaulity_silicon_shield`` C-ABI boundary safety via ``ctypes`` (NULL pointers,
   undersized buffers, tampered tags, integer-overflow / huge invalid lengths).

Any failing test in this file asserts the SECURE expected invariant and serves as an
executable VETO proof against a production defect.
"""

from __future__ import annotations

import builtins
import ctypes
import gc
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import threading
import zipfile
from pathlib import Path
from typing import Any

import pytest

import tauhaulity.circuit.aead as aead_mod
import tauhaulity.circuit.framing as framing_mod
import tauhaulity.self_guard as self_guard_mod
import tauhaulity.self_guard.manifest as manifest_mod
from scripts.build_release import build_zipapp, project_version
from tauhaulity.circuit import (
    CHUNK_HEADER_SIZE,
    CHUNK_PLAINTEXT_SIZE,
    CURRENT_VERSION,
    HEADER_SIZE,
    MAGIC,
    MAX_SECURE_BUFFER_BYTES,
    TAG_SIZE,
    AeadAuthenticationError,
    CircuitFlag,
    CircuitFramingError,
    CircuitHeader,
    CircuitPolicy,
    CircuitPolicyError,
    CircuitSuiteId,
    DerivedCircuitKeys,
    DowngradeError,
    SecureBuffer,
    aead_backend_name,
    chacha20_block,
    combine_hybrid_secrets,
    hchacha20,
    open_envelope,
    open_stream,
    seal_envelope,
    seal_stream,
    xchacha20_poly1305_open,
    xchacha20_poly1305_open_python,
    xchacha20_poly1305_seal,
    xchacha20_poly1305_seal_python,
)
from tauhaulity.primitives.loader import (
    DISABLE_NATIVE_ENV,
    LIBRARY_ENV,
    _configure_symbols,
    _reset_engine,
    get_engine,
)
from tauhaulity.self_guard import (
    EXIT_SELF_COMPROMISED,
    MANIFEST_ENV_VAR,
    VERDICT_SELF_COMPROMISED,
    VERDICT_VERIFIED,
    SelfIntegrityError,
    audit_live_bytecode,
    build_canonical_manifest,
    enforce_self_integrity,
    verify_manifest_payload,
    verify_package_manifest,
    verify_self_integrity,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
_POLY1305_P = (1 << 130) - 5
_POLY1305_CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


def _find_release_cdylib() -> Path | None:
    """Locate the freshly built Rust release cdylib in rust_silicon_shield/target."""

    target_root = REPO_ROOT / "rust_silicon_shield" / "target"
    if os.name == "nt":
        names = ("tauhaulity_silicon_shield.dll",)
    elif sys.platform == "darwin":
        names = ("libtauhaulity_silicon_shield.dylib", "tauhaulity_silicon_shield.dylib")
    else:
        names = ("libtauhaulity_silicon_shield.so", "tauhaulity_silicon_shield.so")

    for name in names:
        direct = target_root / "release" / name
        if direct.is_file():
            return direct
        if target_root.is_dir():
            for child in sorted(target_root.iterdir()):
                if child.is_dir() and child.name not in {"release", "debug"}:
                    nested = child / "release" / name
                    if nested.is_file():
                        return nested
    return None


def _sample_header_and_keys(
    *,
    suite_id: int = int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
    flags: int = int(CircuitFlag.CHUNKED),
) -> tuple[CircuitHeader, DerivedCircuitKeys]:
    """Build deterministic valid LIB Circuit header and hybrid-derived session keys."""

    salt = bytes(range(32))
    ss_cl = bytes((idx + 0x10) & 0xFF for idx in range(32))
    ss_pqc = bytes((idx + 0x30) & 0xFF for idx in range(32))
    ct_cl = bytes((idx + 0x50) & 0xFF for idx in range(32))
    ct_pqc = bytes((idx * 7 + 3) & 0xFF for idx in range(1568))
    header = CircuitHeader(
        magic=MAGIC,
        version=CURRENT_VERSION,
        suite_id=suite_id,
        flags=flags,
        salt=salt,
        classical_ct=ct_cl,
        pqc_ct=ct_pqc,
    )
    keys = combine_hybrid_secrets(salt, ss_cl, ss_pqc, ct_cl, ct_pqc, suite_id)
    return header, keys


def _rewrite_zipapp(
    src_pyz: Path,
    dst_pyz: Path,
    *,
    replacements: dict[str, bytes] | None = None,
    additions: dict[str, bytes] | None = None,
) -> Path:
    """Copy a zipapp preserving its shebang while mutating or injecting archive entries."""

    raw = src_pyz.read_bytes()
    zip_start = raw.index(b"PK\x03\x04")
    shebang = raw[:zip_start]
    rep = replacements or {}
    add = additions or {}

    with zipfile.ZipFile(src_pyz, "r") as zin, dst_pyz.open("wb") as fout:
        fout.write(shebang)
        with zipfile.ZipFile(fout, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                data = rep.get(info.filename, zin.read(info.filename))
                zout.writestr(info, data)
            for name, data in add.items():
                zout.writestr(name, data)
    return dst_pyz


def _poly1305_rust_pre_select_h(otk: bytes, mac_data: bytes) -> int:
    """Mirror Rust 5x26-bit Poly1305 limb carry propagation prior to final modular select."""

    r_bytes = bytearray(otk[:16])
    for idx in (3, 7, 11, 15):
        r_bytes[idx] &= 15
    for idx in (4, 8, 12):
        r_bytes[idx] &= 252
    t0, t1, t2, t3 = struct.unpack("<4I", r_bytes)
    r0 = t0 & 0x03FF_FFFF
    r1 = ((t0 >> 26) | (t1 << 6)) & 0x03FF_FFFF
    r2 = ((t1 >> 20) | (t2 << 12)) & 0x03FF_FFFF
    r3 = ((t2 >> 14) | (t3 << 18)) & 0x03FF_FFFF
    r4 = (t3 >> 8) & 0x03FF_FFFF
    s1, s2, s3, s4 = r1 * 5, r2 * 5, r3 * 5, r4 * 5

    h0 = h1 = h2 = h3 = h4 = 0
    for offset in range(0, len(mac_data), 16):
        block = mac_data[offset : offset + 16]
        if len(block) == 16:
            hibit = 1 << 24
        else:
            block = block + b"\x01" + b"\x00" * (15 - len(block))
            hibit = 0
        b0, b1, b2, b3 = struct.unpack("<4I", block)
        h0 += b0 & 0x03FF_FFFF
        h1 += ((b0 >> 26) | (b1 << 6)) & 0x03FF_FFFF
        h2 += ((b1 >> 20) | (b2 << 12)) & 0x03FF_FFFF
        h3 += ((b2 >> 14) | (b3 << 18)) & 0x03FF_FFFF
        h4 += (b3 >> 8) | hibit

        d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
        d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
        d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
        d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
        d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

        c = d0 >> 26
        h0 = d0 & 0x03FF_FFFF
        d1 += c
        c = d1 >> 26
        h1 = d1 & 0x03FF_FFFF
        d2 += c
        c = d2 >> 26
        h2 = d2 & 0x03FF_FFFF
        d3 += c
        c = d3 >> 26
        h3 = d3 & 0x03FF_FFFF
        d4 += c
        c = d4 >> 26
        h4 = d4 & 0x03FF_FFFF
        h0 += c * 5
        c0 = h0 >> 26
        h0 &= 0x03FF_FFFF
        h1 += c0

    c = h1 >> 26
    h1 &= 0x03FF_FFFF
    h2 += c
    c = h2 >> 26
    h2 &= 0x03FF_FFFF
    h3 += c
    c = h3 >> 26
    h3 &= 0x03FF_FFFF
    h4 += c
    c = h4 >> 26
    h4 &= 0x03FF_FFFF
    h0 += c * 5
    c = h0 >> 26
    h0 &= 0x03FF_FFFF
    h1 += c
    return h0 + (h1 << 26) + (h2 << 52) + (h3 << 78) + (h4 << 104)


def _craft_poly1305_boundary_aad(key: bytes, nonce: bytes) -> bytes:
    """Solve for a 32-byte AAD (with empty plaintext) whose Poly1305 h >= 2^130 - 5."""

    subkey = hchacha20(key, nonce[:16])
    ietf_nonce = b"\x00\x00\x00\x00" + nonce[16:24]
    otk = chacha20_block(subkey, 0, ietf_nonce)[:32]
    r = int.from_bytes(otk[:16], "little") & _POLY1305_CLAMP
    r_inv = pow(r, -1, _POLY1305_P)
    len_block = struct.pack("<QQ", 32, 0)
    n_len = int.from_bytes(len_block + b"\x01", "little")

    for seed in range(256):
        a0_int = (seed * 0x123456789ABCDEF123456789ABCDEF11) & ((1 << 128) - 1)
        n0 = a0_int + (1 << 128)
        for target in range(5):
            rhs = (target * r_inv - n_len) % _POLY1305_P
            n1 = (rhs * r_inv - n0 * r) % _POLY1305_P
            if (1 << 128) <= n1 < (1 << 129):
                a1_int = n1 - (1 << 128)
                aad = a0_int.to_bytes(16, "little") + a1_int.to_bytes(16, "little")
                if _poly1305_rust_pre_select_h(otk, aad + len_block) >= _POLY1305_P:
                    return aad
    raise AssertionError("Failed to synthesize Poly1305 2^130 - 5 boundary vector")


@pytest.fixture
def backend_mode(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """Activate pure-Python or Rust native AEAD backend and always restore state."""

    mode = str(request.param)
    monkeypatch.delenv(MANIFEST_ENV_VAR, raising=False)
    if mode == "python":
        monkeypatch.setenv(DISABLE_NATIVE_ENV, "1")
        monkeypatch.delenv(LIBRARY_ENV, raising=False)
    elif mode == "rust":
        lib_path = _find_release_cdylib()
        if lib_path is None:
            pytest.skip("tauhaulity_silicon_shield is not built for this platform")
        monkeypatch.delenv(DISABLE_NATIVE_ENV, raising=False)
        monkeypatch.setenv(LIBRARY_ENV, str(lib_path))
    else:
        raise ValueError(f"Unknown backend_mode: {mode!r}")

    _reset_engine()
    try:
        assert aead_backend_name() == mode
        yield mode
    finally:
        monkeypatch.undo()
        _reset_engine()


@pytest.fixture(scope="module")
def built_zipapp(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Build a fresh deterministic sealed tauhaulity.pyz in a temporary directory."""

    out_dir = tmp_path_factory.mktemp("sealed_pyz")
    return build_zipapp(out_dir, project_version())


# =============================================================================
# 1. SELF_GUARD HOSTILE BYPASS & TAMPER TESTS
# =============================================================================


class TestSelfGuardAdversarial:
    """Hostile bypass attempts against bytecode_audit, manifest, and sealed .pyz."""

    def test_bytecode_audit_catches_open_envelope_monkeypatch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Monkey-patching tauhaulity.circuit.framing.open_envelope MUST be caught."""

        def forged_open_envelope(raw: Any, keys: Any, *, policy: Any = None) -> tuple[Any, bytes]:
            return None, b"forged"

        monkeypatch.setattr(framing_mod, "open_envelope", forged_open_envelope)
        ok, failures, _checked = audit_live_bytecode()
        assert not ok, (
            "VETO: bytecode_audit failed to detect monkey-patched "
            "tauhaulity.circuit.framing.open_envelope"
        )
        assert any("open_envelope" in msg for msg in failures)

    def test_bytecode_audit_catches_xchacha20_poly1305_open_monkeypatch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Monkey-patching tauhaulity.circuit.aead.xchacha20_poly1305_open MUST be caught."""

        def forged_aead_open(
            key: bytes, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes = b""
        ) -> bytes:
            return b"bypassed"

        monkeypatch.setattr(aead_mod, "xchacha20_poly1305_open", forged_aead_open)
        ok, failures, _checked = audit_live_bytecode()
        assert not ok, (
            "VETO: bytecode_audit failed to detect monkey-patched "
            "tauhaulity.circuit.aead.xchacha20_poly1305_open"
        )
        assert any("xchacha20_poly1305_open" in msg for msg in failures)

    def test_bytecode_audit_catches_verify_package_manifest_monkeypatch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Monkey-patching manifest.verify_package_manifest MUST be caught."""

        monkeypatch.setattr(
            manifest_mod,
            "verify_package_manifest",
            lambda *, strict=False: (True, "sealed", "0" * 128, []),
        )
        ok, failures, _checked = audit_live_bytecode()
        assert not ok
        assert any("verify_package_manifest" in msg for msg in failures)

    def test_self_guard_catches_reexport_binding_hijack(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Hijacking tauhaulity.self_guard.verify_package_manifest MUST NOT bypass strict check."""

        monkeypatch.delenv(MANIFEST_ENV_VAR, raising=False)
        monkeypatch.setattr(
            self_guard_mod,
            "verify_package_manifest",
            lambda *, strict=False: (True, "sealed", "0" * 128, []),
        )
        report = verify_self_integrity(strict=True, run_isolated_probe=False)
        assert not report.ok, (
            "VETO: hijacking tauhaulity.self_guard.verify_package_manifest bypassed "
            f"verify_self_integrity(strict=True) and returned verdict={report.verdict!r}, "
            f"manifest_mode={report.manifest_mode!r}"
        )
        assert report.verdict == VERDICT_SELF_COMPROMISED

    def test_bytecode_audit_catches_builtins_open_wrapper(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Wrapping builtins.open with a Python function MUST be caught."""

        real_open = builtins.open

        def wrapped_open(*args: Any, **kwargs: Any) -> Any:
            return real_open(*args, **kwargs)

        monkeypatch.setattr(builtins, "open", wrapped_open)
        ok, failures, _checked = audit_live_bytecode()
        assert not ok
        assert any("builtins.open" in msg for msg in failures)

    def test_bytecode_audit_catches_hashlib_sha512_wrapper(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Wrapping hashlib.sha512 with a Python function MUST be caught."""

        real_sha512 = hashlib.sha512

        def wrapped_sha512(*args: Any, **kwargs: Any) -> Any:
            return real_sha512(*args, **kwargs)

        monkeypatch.setattr(hashlib, "sha512", wrapped_sha512)
        ok, failures, _checked = audit_live_bytecode()
        assert not ok
        assert any("hashlib.sha512" in msg for msg in failures)

    @pytest.mark.parametrize(
        "bad_path",
        [
            "../evil.py",
            "tauhaulity/../../evil.py",
            "/etc/passwd",
            "C:/evil.py",
            "tauhaulity/a\x00b.py",
            "tauhaulity/./a.py",
            "tauhaulity//a.py",
        ],
    )
    def test_manifest_rejects_path_traversal_and_noncanonical_paths(self, bad_path: str) -> None:
        """Forged manifests with path traversal or non-canonical keys MUST fail closed."""

        content = b"x = 1\n"
        sha = hashlib.sha512(content).hexdigest()
        b2 = hashlib.blake2b(content, digest_size=64).hexdigest()
        forged_doc = {
            "schema_version": 1,
            "version": "0.6.0a2",
            "file_count": 1,
            "entries": {bad_path: {"sha512": sha, "blake2b": b2, "size": len(content)}},
            "tree_sha512": "0" * 128,
            "tree_blake2b": "0" * 128,
            "seal_hmac_sha512": "0" * 128,
        }
        raw = json.dumps(forged_doc).encode("utf-8")
        ok, failures, _digest = verify_manifest_payload(
            raw, lambda _p: content, expected_version="0.6.0a2"
        )
        assert not ok
        assert failures

    def test_manifest_rejects_duplicate_json_keys(self) -> None:
        """Forged manifests containing duplicate JSON keys MUST fail closed."""

        sample_bytes = b"value = 42\n"
        valid_text = build_canonical_manifest(
            [("tauhaulity/a.py", sample_bytes)], version="0.6.0a2"
        ).decode("utf-8")

        def reader(path: str) -> bytes | None:
            return sample_bytes if path == "tauhaulity/a.py" else None

        # 1. Duplicate top-level key ("schema_version" shadowed by trailing valid value)
        dup_top = '{"schema_version":999,' + valid_text[1:]
        ok_top, failures_top, _ = verify_manifest_payload(
            dup_top.encode("utf-8"), reader, expected_version="0.6.0a2"
        )
        assert not ok_top, (
            "VETO: verify_manifest_payload silently accepted duplicate top-level JSON key"
        )
        assert failures_top

        # 2. Duplicate file path inside "entries" (forged hash shadowed by trailing valid entry)
        poison = (
            '"tauhaulity/a.py":{"blake2b":"'
            + ("0" * 128)
            + '","sha512":"'
            + ("0" * 128)
            + '","size":999},'
        )
        dup_entry = valid_text.replace('"tauhaulity/a.py":{', poison + '"tauhaulity/a.py":{', 1)
        ok_entry, failures_entry, _ = verify_manifest_payload(
            dup_entry.encode("utf-8"), reader, expected_version="0.6.0a2"
        )
        assert not ok_entry, (
            "VETO: verify_manifest_payload silently accepted duplicate JSON key in entries"
        )
        assert failures_entry

    @pytest.mark.parametrize("bad_schema", [0, 2, -1, True, False, "1", None])
    def test_manifest_rejects_wrong_schema_version(self, bad_schema: object) -> None:
        """Wrong or non-strict-int schema_version MUST fail closed."""

        sample_bytes = b"value = 1\n"
        doc = json.loads(
            build_canonical_manifest([("tauhaulity/a.py", sample_bytes)], version="0.6.0a2").decode(
                "utf-8"
            )
        )
        doc["schema_version"] = bad_schema
        raw = json.dumps(doc).encode("utf-8")
        ok, failures, _ = verify_manifest_payload(
            raw, lambda p: sample_bytes if p == "tauhaulity/a.py" else None, expected_version="0.6.0a2"
        )
        assert not ok
        assert failures

    def test_manifest_rejects_truncated_file_and_truncated_json(self) -> None:
        """Truncated manifested file or truncated manifest JSON MUST fail closed."""

        sample_bytes = b"print('integrity')\n"
        manifest_bytes = build_canonical_manifest(
            [("tauhaulity/a.py", sample_bytes)], version="0.6.0a2"
        )

        # Truncated manifested file
        ok_trunc_file, fail_file, _ = verify_manifest_payload(
            manifest_bytes,
            lambda p: sample_bytes[:-1] if p == "tauhaulity/a.py" else None,
            expected_version="0.6.0a2",
        )
        assert not ok_trunc_file
        assert any("size mismatch" in msg for msg in fail_file)

        # Truncated manifest JSON
        ok_trunc_json, fail_json, _ = verify_manifest_payload(
            manifest_bytes[: len(manifest_bytes) // 2],
            lambda p: sample_bytes if p == "tauhaulity/a.py" else None,
            expected_version="0.6.0a2",
        )
        assert not ok_trunc_json
        assert fail_json

    def test_directory_unmanifested_py_rejected(self, tmp_path: Path) -> None:
        """An extra unmanifested .py file in a sealed directory MUST be flagged."""

        pkg_dir = tmp_path / "tauhaulity"
        pkg_dir.mkdir()
        init_bytes = b'__version__ = "0.6.0a2"\n'
        (pkg_dir / "__init__.py").write_bytes(init_bytes)
        manifest_bytes = build_canonical_manifest(
            [("tauhaulity/__init__.py", init_bytes)], version="0.6.0a2"
        )
        # Inject an unmanifested module into the sealed package directory
        (pkg_dir / "backdoor.py").write_bytes(b"import os\n")

        reader, lister = manifest_mod._build_filesystem_reader(pkg_dir)
        ok, failures, _ = verify_manifest_payload(
            manifest_bytes, reader, expected_version="0.6.0a2"
        )
        assert ok and not failures
        extra_failures = manifest_mod._check_unmanifested_py_files(manifest_bytes, lister)
        assert extra_failures
        assert any("backdoor.py" in msg for msg in extra_failures)

    def test_sealed_pyz_doctor_passes_and_tampered_pyz_exits_5_with_zero_dossiers(
        self, built_zipapp: Path, tmp_path: Path
    ) -> None:
        """Real sealed .pyz passes strict doctor; 1-byte tamper exits 5 with zero dossiers."""

        # 1. Clean sealed .pyz must pass doctor --verify-self --strict --json
        clean_proc = subprocess.run(
            [sys.executable, str(built_zipapp), "doctor", "--verify-self", "--strict", "--json"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert clean_proc.returncode == 0, f"stderr={clean_proc.stderr}\nstdout={clean_proc.stdout}"
        clean_json = json.loads(clean_proc.stdout)
        si = clean_json["self_integrity"]
        assert si["ok"] is True
        assert si["verdict"] == VERDICT_VERIFIED
        assert si["manifest_mode"] == "sealed"
        assert si["isolated_probe_ran"] is True

        # 2. Tamper 1 byte of tauhaulity/engine.py inside a copied .pyz
        with zipfile.ZipFile(built_zipapp, "r") as zin:
            orig_engine = zin.read("tauhaulity/engine.py")
        mutated_engine = bytearray(orig_engine)
        # Flip 1 byte in a comment or trailing newline so Python syntax remains valid
        mutated_engine.extend(b" ")
        tampered_pyz = _rewrite_zipapp(
            built_zipapp,
            tmp_path / "tampered_engine.pyz",
            replacements={"tauhaulity/engine.py": bytes(mutated_engine)},
        )

        scan_target = tmp_path / "target_proj"
        scan_target.mkdir()
        (scan_target / "sample.py").write_text("x = 1\n", encoding="utf-8")
        dossier_dir = tmp_path / "dossiers"
        dossier_dir.mkdir()

        tampered_proc = subprocess.run(
            [
                sys.executable,
                str(tampered_pyz),
                "audit",
                str(scan_target),
                "--out",
                str(dossier_dir),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert tampered_proc.returncode == EXIT_SELF_COMPROMISED, (
            f"Expected exit 5, got {tampered_proc.returncode}\n"
            f"stdout={tampered_proc.stdout}\nstderr={tampered_proc.stderr}"
        )
        assert list(dossier_dir.iterdir()) == [], "Tampered .pyz emitted dossiers!"
        assert not list(scan_target.glob("tauhaulity_report.*")), (
            "Tampered .pyz emitted dossiers into scan target!"
        )

        # 3. Extra unmanifested .py injected inside tauhaulity/ of sealed .pyz MUST exit 5
        injected_pyz = _rewrite_zipapp(
            built_zipapp,
            tmp_path / "injected_pkg.pyz",
            additions={"tauhaulity/evil_unmanifested.py": b"EVIL = True\n"},
        )
        injected_proc = subprocess.run(
            [sys.executable, str(injected_pyz), "doctor", "--verify-self", "--strict", "--json"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert injected_proc.returncode == EXIT_SELF_COMPROMISED

    def test_sealed_pyz_tampered_entrypoint_main_fails_closed(
        self, built_zipapp: Path, tmp_path: Path
    ) -> None:
        """Tampering __main__.py (the zipapp entry point) inside sealed .pyz MUST exit 5."""

        with zipfile.ZipFile(built_zipapp, "r") as zin:
            orig_main = zin.read("__main__.py")
        tampered_main_pyz = _rewrite_zipapp(
            built_zipapp,
            tmp_path / "tampered_main.pyz",
            replacements={"__main__.py": b"# hostile entrypoint injection\n" + orig_main},
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(tampered_main_pyz),
                "doctor",
                "--verify-self",
                "--strict",
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == EXIT_SELF_COMPROMISED, (
            "VETO: tampering __main__.py inside sealed tauhaulity.pyz was NOT detected; "
            f"doctor exited {proc.returncode} with stdout={proc.stdout}"
        )

    def test_env_manifest_nonexistent_directory_and_malformed_fail_closed_exit_5(
        self, built_zipapp: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TAUHAULITY_SELF_MANIFEST pointing to missing/dir/malformed JSON MUST fail closed (exit 5)."""

        missing_path = tmp_path / "does_not_exist.json"
        dir_path = tmp_path / "manifest_dir"
        dir_path.mkdir()
        malformed_path = tmp_path / "malformed.json"
        malformed_path.write_bytes(b"{not valid json!!!")

        for bad_target in (missing_path, dir_path, malformed_path):
            # In-process API verification
            monkeypatch.setenv(MANIFEST_ENV_VAR, str(bad_target))
            ok, mode, _digest, failures = verify_package_manifest(strict=False)
            assert not ok
            assert mode in {"missing-strict", "tampered"}
            assert failures
            with pytest.raises(SelfIntegrityError) as exc_info:
                enforce_self_integrity(strict=False)
            assert exc_info.value.exit_code == EXIT_SELF_COMPROMISED

            # Subprocess CLI exit code 5 check against real .pyz
            env = os.environ.copy()
            env[MANIFEST_ENV_VAR] = str(bad_target)
            proc = subprocess.run(
                [sys.executable, str(built_zipapp), "doctor", "--verify-self", "--json"],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            assert proc.returncode == EXIT_SELF_COMPROMISED, (
                f"Expected exit 5 for {bad_target}, got {proc.returncode}\n"
                f"stdout={proc.stdout}\nstderr={proc.stderr}"
            )


# =============================================================================
# 2. LIB CIRCUIT AEAD & 64 KiB FRAMING ADVERSARIAL TESTS
# =============================================================================


class TestCircuitAeadAndFramingAdversarial:
    """Differential Python-vs-Rust AEAD checks, Poly1305 edge cases, and framing attacks."""

    @pytest.mark.parametrize(
        "msg_len",
        [0, 1, 15, 16, 17, 63, 64, 65, 65535, 65536, 65537, 131072, 131073],
    )
    def test_differential_python_vs_rust_edge_lengths(
        self, msg_len: int, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Python and Rust XChaCha20-Poly1305 MUST match byte-for-byte across edge lengths."""

        lib_path = _find_release_cdylib()
        if lib_path is None:
            pytest.skip("tauhaulity_silicon_shield is not built for this platform")
        monkeypatch.delenv(DISABLE_NATIVE_ENV, raising=False)
        monkeypatch.setenv(LIBRARY_ENV, str(lib_path))
        _reset_engine()
        try:
            engine = get_engine()
            assert engine.has_native_circuit

            key = bytes((idx * 7 + 3) & 0xFF for idx in range(32))
            nonce = bytes((idx * 11 + 5) & 0xFF for idx in range(24))
            pt = bytes((idx * 31 + 17) & 0xFF for idx in range(msg_len))
            aad = b"edge-length-aad"

            py_ct = xchacha20_poly1305_seal_python(key, nonce, pt, aad)
            rs_ct = engine.xchacha20_poly1305_seal(key, nonce, pt, aad)
            assert rs_ct == py_ct
            assert xchacha20_poly1305_open_python(key, nonce, rs_ct, aad) == pt
            assert engine.xchacha20_poly1305_open(key, nonce, py_ct, aad) == pt
        finally:
            monkeypatch.undo()
            _reset_engine()

    @pytest.mark.parametrize(
        ("key", "nonce", "aad", "pt"),
        [
            (b"\x00" * 32, b"\x00" * 24, b"", b""),
            (b"\x00" * 32, b"\x00" * 24, b"", b"\x00" * 129),
            (b"\xff" * 32, b"\xff" * 24, b"", b"\xff" * 129),
            (b"\xff" * 32, b"\xff" * 24, b"\xff" * 4096, b"\xff" * 4096),
            (b"\x00" * 32, b"\xff" * 24, b"A" * 4096, b"B" * 65),
            (b"\xff" * 32, b"\x00" * 24, b"\x00" * 4096, b"\xff" * 63),
        ],
        ids=[
            "zero-key-zero-nonce-empty",
            "zero-key-zero-nonce-129b",
            "ff-key-ff-nonce-129b",
            "all-ff-4096b-aad-4096b-pt",
            "zero-key-ff-nonce-4096b-aad",
            "ff-key-zero-nonce-4096b-aad",
        ],
    )
    def test_differential_extremal_keys_nonces_and_huge_aad(
        self,
        key: bytes,
        nonce: bytes,
        aad: bytes,
        pt: bytes,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """All-zero/all-0xFF keys & nonces and empty/4096-byte AAD MUST match Python vs Rust."""

        lib_path = _find_release_cdylib()
        if lib_path is None:
            pytest.skip("tauhaulity_silicon_shield is not built for this platform")
        monkeypatch.delenv(DISABLE_NATIVE_ENV, raising=False)
        monkeypatch.setenv(LIBRARY_ENV, str(lib_path))
        _reset_engine()
        try:
            engine = get_engine()
            assert engine.has_native_circuit

            py_ct = xchacha20_poly1305_seal_python(key, nonce, pt, aad)
            rs_ct = engine.xchacha20_poly1305_seal(key, nonce, pt, aad)
            assert rs_ct == py_ct
            assert xchacha20_poly1305_open_python(key, nonce, rs_ct, aad) == pt
            assert engine.xchacha20_poly1305_open(key, nonce, py_ct, aad) == pt
        finally:
            monkeypatch.undo()
            _reset_engine()

    def test_poly1305_2_130_minus_5_reduction_boundary_parity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Crafted input where Poly1305 accumulator h >= 2^130 - 5 MUST match RFC 8439."""

        lib_path = _find_release_cdylib()
        if lib_path is None:
            pytest.skip("tauhaulity_silicon_shield is not built for this platform")
        monkeypatch.delenv(DISABLE_NATIVE_ENV, raising=False)
        monkeypatch.setenv(LIBRARY_ENV, str(lib_path))
        _reset_engine()
        try:
            engine = get_engine()
            assert engine.has_native_circuit

            key = b"\x11" * 32
            nonce = b"\x22" * 24
            boundary_aad = _craft_poly1305_boundary_aad(key, nonce)

            py_sealed = xchacha20_poly1305_seal_python(key, nonce, b"", boundary_aad)
            rs_sealed = engine.xchacha20_poly1305_seal(key, nonce, b"", boundary_aad)
            assert rs_sealed == py_sealed, (
                "VETO: Rust Poly1305 modular reduction mismatch at h >= 2^130 - 5! "
                f"python_tag={py_sealed.hex()} rust_tag={rs_sealed.hex()}"
            )
            assert engine.xchacha20_poly1305_open(key, nonce, py_sealed, boundary_aad) == b""
            assert xchacha20_poly1305_open_python(key, nonce, rs_sealed, boundary_aad) == b""
        finally:
            monkeypatch.undo()
            _reset_engine()

    @pytest.mark.parametrize("backend_mode", ["python", "rust"], indirect=True)
    def test_framing_structural_and_tamper_attacks(self, backend_mode: str) -> None:
        """All framing attacks (truncation, reorder, dup, premature final, bad len) fail closed."""

        header, keys = _sample_header_and_keys()
        payload = bytes((idx * 23 + 9) & 0xFF for idx in range(CHUNK_PLAINTEXT_SIZE + 500))
        sealed = seal_envelope(header, keys, payload)

        chunk0_frame_len = CHUNK_HEADER_SIZE + CHUNK_PLAINTEXT_SIZE + TAG_SIZE
        chunk0 = sealed[HEADER_SIZE : HEADER_SIZE + chunk0_frame_len]
        chunk1 = sealed[HEADER_SIZE + chunk0_frame_len :]

        # 1. Truncate final chunk entirely
        with pytest.raises(CircuitFramingError):
            open_envelope(sealed[: HEADER_SIZE + chunk0_frame_len], keys)

        # 2. Strip 1 byte from terminal Poly1305 tag
        with pytest.raises(CircuitFramingError):
            open_envelope(sealed[:-1], keys)

        # 3. Append 1 zero byte after final chunk
        with pytest.raises(CircuitFramingError):
            open_envelope(sealed + b"\x00", keys)

        # 4. Reorder chunk 0 and chunk 1
        with pytest.raises(AeadAuthenticationError):
            open_envelope(sealed[:HEADER_SIZE] + chunk1 + chunk0, keys)

        # 5. Duplicate chunk 0
        with pytest.raises(AeadAuthenticationError):
            open_envelope(sealed[:HEADER_SIZE] + chunk0 + chunk0 + chunk1, keys)

        # 6a. Flip is_final from 0 -> 1 on chunk 0 (premature final with chunk 1 still trailing)
        premature_full = bytearray(sealed)
        premature_full[HEADER_SIZE + 4] = 1
        with pytest.raises(AeadAuthenticationError):
            open_envelope(bytes(premature_full), keys)

        # 6b. Flip is_final from 0 -> 1 on chunk 0 AND drop chunk 1 (premature truncation forgery)
        premature_cut = bytearray(sealed[: HEADER_SIZE + chunk0_frame_len])
        premature_cut[HEADER_SIZE + 4] = 1
        with pytest.raises(AeadAuthenticationError):
            open_envelope(bytes(premature_cut), keys)

        # 7. Invalid is_final values (2 and 255)
        for bad_final in (2, 255):
            mut = bytearray(sealed)
            mut[HEADER_SIZE + 4] = bad_final
            with pytest.raises(CircuitFramingError):
                open_envelope(bytes(mut), keys)

        # 8. Malicious declared ct_len values (0, 15, 65536 + 17, 0xFFFFFFFF integer overflow DoS)
        for bad_len in (0, TAG_SIZE - 1, CHUNK_PLAINTEXT_SIZE + TAG_SIZE + 1, 0xFFFFFFFF):
            mut = bytearray(sealed)
            mut[HEADER_SIZE : HEADER_SIZE + 4] = bad_len.to_bytes(4, "big")
            with pytest.raises(CircuitFramingError):
                open_envelope(bytes(mut), keys)
            with pytest.raises(CircuitFramingError):
                open_stream(io.BytesIO(bytes(mut)), io.BytesIO(), keys)

    @pytest.mark.parametrize("backend_mode", ["python", "rust"], indirect=True)
    def test_header_single_bit_flips_rejected_across_every_field(
        self, backend_mode: str
    ) -> None:
        """Flipping a single bit in ANY header field MUST fail closed (policy or AAD mismatch)."""

        header, keys = _sample_header_and_keys()
        sealed = seal_envelope(header, keys, b"authenticated header binding test")

        # Offset map in 1,641-byte CIRC header:
        # 0..4 magic, 4..6 version, 6..8 suite_id, 8 flags, 9..41 salt, 41..73 classical_ct, 73..1641 pqc_ct
        cases: list[tuple[str, int, int, type[Exception]]] = [
            ("magic", 0, 0x01, CircuitPolicyError),
            ("version_downgrade_0", 5, 0x01, DowngradeError),
            ("version_upgrade_2", 5, 0x03, CircuitPolicyError),
            ("suite_id_0", 7, 0x01, DowngradeError),
            ("suite_id_aes", 7, 0x03, AeadAuthenticationError),
            ("flags_clear_chunked_aad", 8, 0x01, AeadAuthenticationError),
            ("flags_set_dual_sig_aad", 8, 0x02, AeadAuthenticationError),
            ("flags_unknown_bit", 8, 0x04, CircuitPolicyError),
            ("salt_first_byte", 9, 0x01, AeadAuthenticationError),
            ("salt_last_byte", 40, 0x80, AeadAuthenticationError),
            ("classical_ct_first", 41, 0x01, AeadAuthenticationError),
            ("classical_ct_last", 72, 0x80, AeadAuthenticationError),
            ("pqc_ct_first", 73, 0x01, AeadAuthenticationError),
            ("pqc_ct_last", HEADER_SIZE - 1, 0x80, AeadAuthenticationError),
        ]
        for label, offset, mask, expected_exc in cases:
            mut = bytearray(sealed)
            mut[offset] ^= mask
            with pytest.raises(expected_exc):
                open_envelope(bytes(mut), keys)

    @pytest.mark.parametrize("backend_mode", ["python", "rust"], indirect=True)
    def test_open_stream_never_writes_unauthenticated_chunk_bytes(
        self, backend_mode: str
    ) -> None:
        """Streaming decryption MUST write zero bytes for any chunk failing Poly1305 auth."""

        header, keys = _sample_header_and_keys()

        # Case A: Single-chunk envelope with tampered tag -> 0 bytes written to writer
        single_sealed = bytearray(seal_envelope(header, keys, b"single-chunk-secret"))
        single_sealed[-1] ^= 0x01
        out_single = io.BytesIO()
        with pytest.raises(AeadAuthenticationError):
            open_stream(io.BytesIO(bytes(single_sealed)), out_single, keys)
        assert out_single.getvalue() == b""

        # Case B: 2-chunk envelope where chunk 0 is authentic and chunk 1 has a bad tag
        chunk0_pt = b"A" * CHUNK_PLAINTEXT_SIZE
        chunk1_pt = b"UNAUTHENTICATED-CHUNK-1-SECRET"
        two_chunk = bytearray(seal_envelope(header, keys, chunk0_pt + chunk1_pt))
        two_chunk[-1] ^= 0x01

        # In-memory open_envelope returns NOTHING and scrubs accumulated plaintext
        with pytest.raises(AeadAuthenticationError):
            open_envelope(bytes(two_chunk), keys)

        # Streaming open_stream emits only authenticated chunk 0 and ZERO bytes from chunk 1
        out_stream = io.BytesIO()
        with pytest.raises(AeadAuthenticationError):
            open_stream(io.BytesIO(bytes(two_chunk)), out_stream, keys)
        written = out_stream.getvalue()
        assert written == chunk0_pt
        assert b"UNAUTHENTICATED" not in written

    def test_strict_type_guards_reject_bool_and_str(self) -> None:
        """Passing bool for ints or str for bytes MUST raise TypeError/ValueError, never coerce."""

        header, keys = _sample_header_and_keys()
        valid_key = b"\x01" * 32
        valid_nonce = b"\x02" * 24

        # bool as chunk_size
        for bad_chunk in (True, False):
            with pytest.raises(TypeError):
                seal_envelope(header, keys, b"abc", chunk_size=bad_chunk)  # type: ignore[arg-type]
            with pytest.raises(TypeError):
                seal_stream(
                    header, keys, io.BytesIO(b"abc"), io.BytesIO(), chunk_size=bad_chunk  # type: ignore[arg-type]
                )

        # bool as suite_id / version / flags
        for bad_bool in (True, False):
            with pytest.raises(TypeError):
                combine_hybrid_secrets(
                    header.salt, b"\x01" * 32, b"\x02" * 32, header.classical_ct, header.pqc_ct, bad_bool  # type: ignore[arg-type]
                )
            with pytest.raises(CircuitPolicyError):
                CircuitHeader(
                    magic=MAGIC,
                    version=CURRENT_VERSION,
                    suite_id=bad_bool,  # type: ignore[arg-type]
                    flags=int(CircuitFlag.CHUNKED),
                    salt=header.salt,
                    classical_ct=header.classical_ct,
                    pqc_ct=header.pqc_ct,
                )
            with pytest.raises(CircuitPolicyError):
                CircuitPolicy().validate_header_policy(CURRENT_VERSION, bad_bool, 0x01)  # type: ignore[arg-type]

        # str as plaintext / key / nonce / aad
        with pytest.raises(TypeError):
            seal_envelope(header, keys, "not-bytes")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            xchacha20_poly1305_seal("k" * 32, valid_nonce, b"pt")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            xchacha20_poly1305_seal(valid_key, "n" * 24, b"pt")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            xchacha20_poly1305_seal(valid_key, valid_nonce, "pt")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            xchacha20_poly1305_seal(valid_key, valid_nonce, b"pt", aad="aad")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            xchacha20_poly1305_open("k" * 32, valid_nonce, b"\x00" * 16)  # type: ignore[arg-type]
        with pytest.raises(CircuitPolicyError):
            open_envelope("not-bytes", keys)  # type: ignore[arg-type]


# =============================================================================
# 3. MEMORY HYGIENE / SECUREBUFFER ADVERSARIAL TESTS
# =============================================================================


class TestMemoryHygieneAdversarial:
    """Use-after-close, idempotency, bounds, view leak, GC hygiene, and concurrency stress."""

    def test_use_after_close_fails_cleanly_every_accessor(self) -> None:
        """Every SecureBuffer accessor MUST raise ValueError after close, never segfault."""

        with SecureBuffer(128) as buf:
            buf.write(b"\xaa" * 128, 0)
            mv = buf.view
            assert bytes(mv[:4]) == b"\xaa" * 4

        assert buf.closed is True
        with pytest.raises(ValueError):
            _ = mv[0]
        with pytest.raises(ValueError, match="closed"):
            _ = buf.to_bytes()
        with pytest.raises(ValueError, match="closed"):
            _ = bytes(buf)
        with pytest.raises(ValueError, match="closed"):
            _ = buf.view
        with pytest.raises(ValueError, match="closed"):
            buf.write(b"x", 0)
        with pytest.raises(ValueError, match="closed"):
            _ = buf[0]
        with pytest.raises(ValueError, match="closed"):
            buf[0] = 1
        with pytest.raises(ValueError, match="closed"), buf:
            pass

    def test_double_exit_and_close_are_idempotent(self) -> None:
        """Repeated close() and __exit__() calls MUST be safe no-ops."""

        buf = SecureBuffer(64)
        buf.write(b"\x55" * 64, 0)
        buf.__exit__(None, None, None)
        buf.__exit__(None, None, None)
        buf.close()
        buf.close()
        assert buf.closed is True

    def test_subslice_memoryview_cannot_outlive_close_silently(self) -> None:
        """Derived sub-slice blocks close() with BufferError after wiping secret bytes to 0x00."""

        buf = SecureBuffer(64)
        buf.write(b"S" * 64, 0)
        mv = buf.view
        sub = mv[:16]
        try:
            with pytest.raises(BufferError, match="external memoryview"):
                buf.close()
            assert bytes(sub) == b"\x00" * 16
            assert buf.closed is False
        finally:
            sub.release()
        buf.close()
        assert buf.closed is True

    def test_zero_negative_and_huge_sizes_rejected_without_gc_unraisable(self) -> None:
        """Zero, negative, and absurdly huge SecureBuffer sizes MUST raise ValueError cleanly."""

        unraisable_errors: list[tuple[type[BaseException] | None, str]] = []
        orig_hook = sys.unraisablehook

        def _capture_unraisable(args: Any) -> None:
            unraisable_errors.append((args.exc_type, str(args.exc_value)))

        sys.unraisablehook = _capture_unraisable
        try:
            for bad_size in (-1, -4096, MAX_SECURE_BUFFER_BYTES + 1, 10**12):
                with pytest.raises(ValueError):
                    SecureBuffer(bad_size)
            for bad_type in (True, False, "64", 1.5, None):
                with pytest.raises(TypeError):
                    SecureBuffer(bad_type)  # type: ignore[arg-type]
            gc.collect()
        finally:
            sys.unraisablehook = orig_hook

        assert unraisable_errors == [], (
            "VETO: SecureBuffer.__del__ raised unraisable exception(s) on rejected construction: "
            f"{unraisable_errors!r}"
        )

    def test_zero_size_secure_buffer_rejected_with_value_error(self) -> None:
        """Zero-size SecureBuffer(0) MUST fail cleanly with ValueError."""

        with pytest.raises(ValueError):
            SecureBuffer(0)

    def test_concurrent_multithreaded_secure_buffer_and_aead_stress(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """16 threads x 50 iterations of SecureBuffer + AEAD seal/open with zero corruption."""

        lib_path = _find_release_cdylib()
        if lib_path is None:
            pytest.skip("tauhaulity_silicon_shield is not built for this platform")
        monkeypatch.delenv(DISABLE_NATIVE_ENV, raising=False)
        monkeypatch.setenv(LIBRARY_ENV, str(lib_path))
        _reset_engine()

        errors: list[BaseException] = []
        lock = threading.Lock()
        barrier = threading.Barrier(16)

        def worker(tid: int) -> None:
            try:
                barrier.wait(timeout=10.0)
                for step in range(50):
                    key = hashlib.sha256(f"k-{tid}-{step}".encode()).digest()
                    nonce = hashlib.sha256(f"n-{tid}-{step}".encode()).digest()[:24]
                    aad = f"aad-{tid}-{step}".encode()
                    pt = bytes(((tid * 37 + step * 13 + i) & 0xFF) for i in range(1024 + step))

                    with SecureBuffer(len(pt)) as sbuf:
                        sbuf.write(pt, 0)
                        sealed = xchacha20_poly1305_seal(key, nonce, sbuf.to_bytes(), aad)
                        opened = xchacha20_poly1305_open(key, nonce, sealed, aad)
                        assert opened == pt
                        sbuf.wipe()
                        assert sbuf.to_bytes() == b"\x00" * len(pt)
                    assert sbuf.closed
            except BaseException as exc:  # noqa: BLE001 - capture any thread failure
                with lock:
                    errors.append(exc)

        try:
            threads = [threading.Thread(target=worker, args=(tid,)) for tid in range(16)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=60.0)
                assert not t.is_alive(), "Worker thread deadlocked"
            assert errors == [], f"Concurrent stress failures: {errors!r}"
        finally:
            monkeypatch.undo()
            _reset_engine()


# =============================================================================
# 4. RUST C-ABI BOUNDARY STRESS TESTS
# =============================================================================


class TestRustCAbiAdversarial:
    """Hostile C-ABI boundary calls against freshly built tauhaulity_silicon_shield.dll."""

    @staticmethod
    def _load_raw_cdylib() -> Any:
        lib_path = _find_release_cdylib()
        if lib_path is None:
            pytest.skip("tauhaulity_silicon_shield is not built for this platform")
        lib = ctypes.CDLL(str(lib_path))
        _configure_symbols(lib)
        return lib

    def test_sha512_c_abi_null_and_zero_boundaries(self) -> None:
        """tauhaulity_sha512 MUST return -1 on invalid NULLs and 0 on valid empty input."""

        lib = self._load_raw_cdylib()
        out = ctypes.create_string_buffer(64)
        out_ptr = ctypes.cast(out, ctypes.c_void_p)

        assert int(lib.tauhaulity_sha512(None, 1, out_ptr)) == -1
        assert int(lib.tauhaulity_sha512(None, 4096, out_ptr)) == -1
        assert int(lib.tauhaulity_sha512(b"abc", 3, None)) == -1
        assert int(lib.tauhaulity_sha512(None, 0, None)) == -1
        assert int(lib.tauhaulity_sha512(None, 0, out_ptr)) == 0
        assert out.raw == hashlib.sha512(b"").digest()

    def test_hkdf_sha512_c_abi_null_zero_and_oversized_boundaries(self) -> None:
        """tauhaulity_hkdf_sha512 MUST reject NULLs (-1) and oversized outputs (-3)."""

        lib = self._load_raw_cdylib()
        out = ctypes.create_string_buffer(64)
        out_ptr = ctypes.cast(out, ctypes.c_void_p)

        assert int(lib.tauhaulity_hkdf_sha512(None, 1, b"ikm", 3, b"info", 4, out_ptr, 32)) == -1
        assert int(lib.tauhaulity_hkdf_sha512(b"s", 1, None, 3, b"info", 4, out_ptr, 32)) == -1
        assert int(lib.tauhaulity_hkdf_sha512(b"s", 1, b"ikm", 3, None, 4, out_ptr, 32)) == -1
        assert int(lib.tauhaulity_hkdf_sha512(b"s", 1, b"ikm", 3, b"info", 4, None, 32)) == -1

        # Zero output length with NULL out is valid no-op
        assert int(lib.tauhaulity_hkdf_sha512(None, 0, None, 0, None, 0, None, 0)) == 0

        # Output length exceeding RFC 5869 maximum (255 * 64 = 16320) -> -3
        big_out = ctypes.create_string_buffer(255 * 64 + 1)
        assert (
            int(
                lib.tauhaulity_hkdf_sha512(
                    b"s", 1, b"ikm", 3, b"info", 4, ctypes.cast(big_out, ctypes.c_void_p), 255 * 64 + 1
                )
            )
            == -3
        )

    def test_aead_seal_and_open_c_abi_null_small_cap_and_tamper_boundaries(self) -> None:
        """XChaCha20-Poly1305 C-ABI MUST return negative error codes and scrub on auth failure."""

        lib = self._load_raw_cdylib()
        key = b"\x11" * 32
        nonce = b"\x22" * 24
        pt = b"c-abi-boundary-test"
        aad = b"c-abi-aad"
        out = ctypes.create_string_buffer(len(pt) + 32)
        out_ptr = ctypes.cast(out, ctypes.c_void_p)
        out_len = ctypes.c_size_t(999)

        # Seal NULL checks
        assert int(lib.tauhaulity_xchacha20_poly1305_seal(None, nonce, pt, len(pt), aad, len(aad), out_ptr, 64, ctypes.byref(out_len))) == -1
        assert int(lib.tauhaulity_xchacha20_poly1305_seal(key, None, pt, len(pt), aad, len(aad), out_ptr, 64, ctypes.byref(out_len))) == -1
        assert int(lib.tauhaulity_xchacha20_poly1305_seal(key, nonce, None, 4, aad, len(aad), out_ptr, 64, ctypes.byref(out_len))) == -1
        assert int(lib.tauhaulity_xchacha20_poly1305_seal(key, nonce, pt, len(pt), None, 4, out_ptr, 64, ctypes.byref(out_len))) == -1
        assert int(lib.tauhaulity_xchacha20_poly1305_seal(key, nonce, pt, len(pt), aad, len(aad), None, 64, ctypes.byref(out_len))) == -1
        assert int(lib.tauhaulity_xchacha20_poly1305_seal(key, nonce, pt, len(pt), aad, len(aad), out_ptr, 64, None)) == -1

        # Seal undersized out_cap -> -4 and out_len = 0
        out_len.value = 777
        rc_small = int(
            lib.tauhaulity_xchacha20_poly1305_seal(
                key, nonce, pt, len(pt), aad, len(aad), out_ptr, len(pt) + 15, ctypes.byref(out_len)
            )
        )
        assert rc_small == -4
        assert out_len.value == 0

        # Valid seal
        rc_ok = int(
            lib.tauhaulity_xchacha20_poly1305_seal(
                key, nonce, pt, len(pt), aad, len(aad), out_ptr, len(pt) + 16, ctypes.byref(out_len)
            )
        )
        assert rc_ok == 0
        assert out_len.value == len(pt) + 16
        sealed_bytes = out.raw[: out_len.value]

        # Open NULL checks
        dec = ctypes.create_string_buffer(b"\xee" * len(pt), len(pt))
        dec_ptr = ctypes.cast(dec, ctypes.c_void_p)
        assert int(lib.tauhaulity_xchacha20_poly1305_open(None, nonce, sealed_bytes, len(sealed_bytes), aad, len(aad), dec_ptr, len(pt), ctypes.byref(out_len))) == -1
        assert int(lib.tauhaulity_xchacha20_poly1305_open(key, None, sealed_bytes, len(sealed_bytes), aad, len(aad), dec_ptr, len(pt), ctypes.byref(out_len))) == -1
        assert int(lib.tauhaulity_xchacha20_poly1305_open(key, nonce, None, 32, aad, len(aad), dec_ptr, len(pt), ctypes.byref(out_len))) == -1
        assert int(lib.tauhaulity_xchacha20_poly1305_open(key, nonce, sealed_bytes, len(sealed_bytes), None, 4, dec_ptr, len(pt), ctypes.byref(out_len))) == -1
        assert int(lib.tauhaulity_xchacha20_poly1305_open(key, nonce, sealed_bytes, len(sealed_bytes), aad, len(aad), None, len(pt), ctypes.byref(out_len))) == -1
        assert int(lib.tauhaulity_xchacha20_poly1305_open(key, nonce, sealed_bytes, len(sealed_bytes), aad, len(aad), dec_ptr, len(pt), None)) == -1

        # Open undersized out_cap -> -4
        assert (
            int(
                lib.tauhaulity_xchacha20_poly1305_open(
                    key, nonce, sealed_bytes, len(sealed_bytes), aad, len(aad), dec_ptr, len(pt) - 1, ctypes.byref(out_len)
                )
            )
            == -4
        )
        assert out_len.value == 0

        # Open ct_len < 16 -> -5 and dirty out buffer wiped to 0x00
        dirty = ctypes.create_string_buffer(b"\xcc" * 16, 16)
        assert (
            int(
                lib.tauhaulity_xchacha20_poly1305_open(
                    key, nonce, sealed_bytes[:15], 15, aad, len(aad), ctypes.cast(dirty, ctypes.c_void_p), 16, ctypes.byref(out_len)
                )
            )
            == -5
        )
        assert out_len.value == 0
        assert dirty.raw == b"\x00" * 16

        # Open tampered tag -> -5 and dirty out buffer wiped to 0x00
        tampered = bytearray(sealed_bytes)
        tampered[-1] ^= 0x01
        dirty2 = ctypes.create_string_buffer(b"\xdd" * len(pt), len(pt))
        assert (
            int(
                lib.tauhaulity_xchacha20_poly1305_open(
                    key, nonce, bytes(tampered), len(tampered), aad, len(aad), ctypes.cast(dirty2, ctypes.c_void_p), len(pt), ctypes.byref(out_len)
                )
            )
            == -5
        )
        assert out_len.value == 0
        assert dirty2.raw == b"\x00" * len(pt)

        # Open valid empty plaintext (ct_len == 16) with NULL out & out_cap == 0 -> 0
        empty_sealed = xchacha20_poly1305_seal_python(key, nonce, b"", aad)
        out_len.value = 55
        assert (
            int(
                lib.tauhaulity_xchacha20_poly1305_open(
                    key, nonce, empty_sealed, 16, aad, len(aad), None, 0, ctypes.byref(out_len)
                )
            )
            == 0
        )
        assert out_len.value == 0

    def test_c_abi_huge_overflow_pt_len_returns_error_never_crashes(self) -> None:
        """Passing pt_len = (1 << 64) - 5 to seal MUST return a negative code, NEVER segfault."""

        cdylib = _find_release_cdylib()
        if cdylib is None:
            pytest.skip("tauhaulity_silicon_shield is not built for this platform")
        lib_path = str(cdylib)
        probe_script = (
            "import ctypes, sys\n"
            "from tauhaulity.primitives.loader import _configure_symbols\n"
            f"lib = ctypes.CDLL({lib_path!r})\n"
            "_configure_symbols(lib)\n"
            "lib.tauhaulity_disable_core_dumps()\n"
            "out = ctypes.create_string_buffer(64)\n"
            "out_len = ctypes.c_size_t(99)\n"
            "rc = int(lib.tauhaulity_xchacha20_poly1305_seal("
            "b'\\x11' * 32, b'\\x22' * 24, b'a', (1 << 64) - 5, b'', 0, "
            "ctypes.cast(out, ctypes.c_void_p), 64, ctypes.byref(out_len)))\n"
            "print(f'{rc}:{out_len.value}')\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe_script],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert proc.returncode == 0, (
            "VETO: tauhaulity_xchacha20_poly1305_seal crashed process on pt_len = (1 << 64) - 5! "
            f"returncode={proc.returncode} (0x{proc.returncode & 0xFFFFFFFF:08X}), "
            f"stderr={proc.stderr!r}"
        )
        rc_str, len_str = proc.stdout.strip().split(":")
        assert int(rc_str) < 0
        assert int(len_str) == 0
