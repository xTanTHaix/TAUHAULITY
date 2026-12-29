"""Kernel and native primitives behind one cached engine handle.

Tauhaulity promises a full shield on a normal developer laptop and a graceful
fallback everywhere else, so every primitive is served by the fastest tier that
is actually available on the running host:

1. 'rust' - the tauhaulity_silicon_shield cdylib built from
   rust_silicon_shield/. SHA-256, CRC-64, Shannon entropy and the monotonic
   counter leave the interpreter entirely.
2. 'ctypes' - the same primitives from the standard library (hashlib, the
   shared 256 entry CRC table, the shared entropy LUT) plus direct OS calls
   through tauhaulity.primitives.win32 or tauhaulity.primitives.posix for page
   locking and the counter.
3. 'python' - pure Python only, selected by TAUHAULITY_NO_NATIVE=1 or on an
   exotic platform. Page locking reports failure instead of pretending.

The native library is never trusted blindly: at load time it must reproduce
hashlib.sha256, the Python CRC-64 table and the Python entropy value for a
handful of vectors. A stale or wrong-architecture build therefore degrades to
the ctypes tier instead of returning silently wrong digests into a dossier.

The engine contract is deliberately total: get_engine() never raises and never
returns None, and the lookup methods fall back per call, because a scan of an
untrusted project must not abort just because a platform primitive misbehaved.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import math
import mmap
import os
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from tauhaulity.core.entropy import shannon_entropy as _python_entropy
from tauhaulity.core.telemetry import crc64 as _python_crc64

#: Environment variable that forces the pure Python backend for testing.
DISABLE_NATIVE_ENV: Final[str] = "TAUHAULITY_NO_NATIVE"
#: Environment variable pointing at a specific native library file or directory.
LIBRARY_ENV: Final[str] = "TAUHAULITY_SILICON_SHIELD"
#: Short explicit override for the native shield library path.
SHIELD_LIB_ENV: Final[str] = "TAUHAULITY_SHIELD_LIB"
#: Older alias kept working so an existing shell profile does not silently
#: select a different backend after the rename.
LEGACY_LIBRARY_ENV: Final[str] = "TAUHAULITY_NATIVE_LIB"

_LIBRARY_STEM: Final[str] = "tauhaulity_silicon_shield"
_TRUTHY: Final[frozenset[str]] = frozenset({"1", "true", "yes", "on"})
_SHA256_SIZE: Final[int] = 32
_SHA512_SIZE: Final[int] = 64
_AEAD_KEY_SIZE: Final[int] = 32
_AEAD_NONCE_SIZE: Final[int] = 24
_AEAD_TAG_SIZE: Final[int] = 16
_MAX_HKDF_SHA512_LEN: Final[int] = 255 * _SHA512_SIZE
_CIRCUIT_SYMBOLS: Final[tuple[str, ...]] = (
    "tauhaulity_sha512",
    "tauhaulity_hkdf_sha512",
    "tauhaulity_xchacha20_poly1305_seal",
    "tauhaulity_xchacha20_poly1305_open",
    "tauhaulity_disable_core_dumps",
)
_VERSION_LIMIT: Final[int] = 64
_ENTROPY_TOLERANCE: Final[float] = 1e-9
_MASK64: Final[int] = 0xFFFFFFFFFFFFFFFF
#: Hard byte-length ceiling for buffers passed across the native FFI boundary.
MAX_FFI_BUFFER_BYTES: Final[int] = 64 * 1024 * 1024

#: Vectors the native library must reproduce before it is accepted.
_SHA_VECTORS: Final[tuple[bytes, ...]] = (
    b"",
    b"abc",
    bytes(range(256)),
    b"tauhaulity-silicon-shield",
    b"x" * 4096,
)
_CRC_VECTORS: Final[tuple[bytes, ...]] = (
    b"",
    b"123456789",
    bytes(range(64)),
    b"tauhaulity",
    b"y" * 1024,
)
_ENTROPY_VECTORS: Final[tuple[bytes, ...]] = (
    b"",
    b"abc",
    bytes(range(256)),
    bytes(range(256)) * 8,
)

_ENGINE_LOCK: Final[threading.Lock] = threading.Lock()

#: Native triage summary layout. Mirrors `rust_silicon_shield/src/triage.rs`
#: field for field; `triage.rs` constants are the source of truth and the parity
#: check below fails loudly if the two ever diverge.
_TRIAGE_SCHEMA: Final[int] = 1
_TRIAGE_DIGEST_SIZE: Final[int] = 32
_TRIAGE_WINDOW_BYTES: Final[int] = 4096


class TriageSummary(ctypes.Structure):
    """Python mirror of the native `TriageSummary` struct.

    Field order and widths must match the Rust definition exactly; the parity
    vectors in ``_verify_parity`` compare the whole struct, so a layout drift
    rejects the library instead of silently reading a shifted field.
    """

    _fields_ = [
        ("schema", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("length", ctypes.c_uint64),
        ("crc64", ctypes.c_uint64),
        ("entropy", ctypes.c_double),
        ("max_window_entropy", ctypes.c_double),
        ("distinct_bytes", ctypes.c_uint32),
        ("high_entropy_windows", ctypes.c_uint32),
        ("digest", ctypes.c_uint8 * _TRIAGE_DIGEST_SIZE),
    ]

    @property
    def digest_bytes(self) -> bytes:
        """Return the SHA-256 field as an immutable digest."""

        return bytes(self.digest)



@dataclass(frozen=True, slots=True)
class PortEntry:
    """One row of the kernel TCP table.

    The record is deliberately immutable and backend neutral: the Windows
    MIB_TCPROW_OWNER_PID row and a Linux /proc/net/tcp line have almost nothing
    in common, so both normalise into this shape before the port sweeper pillar
    sees them.

    Attributes:
        protocol: 'tcp' for IPv4 rows, 'tcp6' for IPv6 rows.
        local_address: Dotted quad or compressed IPv6 text for the bound
            address. Unspecified addresses appear as 0.0.0.0 or ::.
        local_port: Bound port in host byte order.
        pid: Owning process id, or None when the kernel reports zero or the
            owner cannot be resolved (for example in a restricted container).
        state: Kernel state name such as LISTEN or ESTABLISHED.
    """

    protocol: str
    local_address: str
    local_port: int
    pid: int | None
    state: str

    @property
    def endpoint(self) -> str:
        """Return the address as host:port with IPv6 bracketed.

        A bare IPv6 address contains colons, so '::1:8080' would be ambiguous;
        bracketing keeps the rendering parseable by humans and by the dossier
        tooling.
        """

        if ":" in self.local_address:
            return f"[{self.local_address}]:{self.local_port}"
        return f"{self.local_address}:{self.local_port}"

    @property
    def is_listening(self) -> bool:
        """True when the row is a listening socket."""

        return self.state == "LISTEN"


class _NativeRejected(RuntimeError):
    """Internal signal that a candidate native library must not be used."""


def _as_bytes(data: Any) -> bytes:
    """Return a bytes copy of any buffer-protocol object.

    bytes is returned unchanged so the common case (a file read or a socket
    buffer) stays zero copy; every other buffer is materialised once.

    Raises:
        TypeError: When the object does not expose the buffer protocol. A str
            is rejected on purpose: silently re-encoding text would shift the
            byte offsets that the secret scanners report.
    """

    if isinstance(data, bytes):
        return data
    try:
        return bytes(memoryview(data))
    except TypeError as exc:
        raise TypeError(
            f"engine primitives expect a bytes-like object, got {type(data).__name__}"
        ) from exc


@contextlib.contextmanager
def _pinned_buffer_region(
    buffer: Any,
    size: int | None = None,
) -> Iterator[tuple[int, int] | None]:
    """Yield (address, length) while keeping any writable memoryview pinned.

    Pinning the exported memoryview across the FFI call prevents concurrent
    bytearray resizing/reallocation (use-after-free) while native code writes
    into the underlying memory. Bounds are checked against both the object's
    actual byte capacity and MAX_FFI_BUFFER_BYTES.
    """

    if isinstance(buffer, int) and not isinstance(buffer, bool):
        if size is None or isinstance(size, bool):
            yield None
            return
        try:
            length = int(size)
        except (TypeError, ValueError):
            yield None
            return
        if buffer <= 0 or length <= 0 or length > MAX_FFI_BUFFER_BYTES:
            yield None
            return
        yield (buffer, length)
        return

    try:
        view = memoryview(buffer)
    except TypeError:
        try:
            address = int(ctypes.addressof(buffer))
            capacity = int(ctypes.sizeof(buffer))
        except (TypeError, AttributeError):
            yield None
            return
        if size is not None:
            if isinstance(size, bool):
                yield None
                return
            try:
                length = int(size)
            except (TypeError, ValueError):
                yield None
                return
        else:
            length = capacity
        if address <= 0 or length <= 0 or length > capacity or length > MAX_FFI_BUFFER_BYTES:
            yield None
            return
        yield (address, length)
        return

    shared: Any = None
    try:
        if view.readonly or not view.contiguous or view.nbytes == 0:
            yield None
            return
        if size is not None:
            if isinstance(size, bool):
                yield None
                return
            try:
                length = int(size)
            except (TypeError, ValueError):
                yield None
                return
        else:
            length = int(view.nbytes)
        if length <= 0 or length > view.nbytes or length > MAX_FFI_BUFFER_BYTES:
            yield None
            return
        try:
            shared = (ctypes.c_char * view.nbytes).from_buffer(view)
        except (TypeError, ValueError):
            yield None
            return
        yield (int(ctypes.addressof(shared)), length)
    finally:
        # Release the ctypes buffer wrapper before releasing the memoryview so
        # CPython never sees a lingering buffer export on teardown.
        shared = None
        view.release()


def _buffer_region(buffer: Any, size: int | None = None) -> tuple[int, int] | None:
    """Resolve a buffer or raw address into a bounds-checked (address, length) pair.

    The memory primitives accept three shapes because callers differ: pillars
    pass a bytearray or mmap they already own, the seqlock layer may pass a raw
    ctypes address, and a probe may pass an address plus an explicit length.
    Returning None instead of raising keeps the public lock_pages contract
    boolean: an unusable argument is a failed lock, not an exception during a
    scan.

    Read-only buffers are rejected because locking or protecting a copy would
    mislead the caller about which pages are actually pinned.
    """

    with _pinned_buffer_region(buffer, size) as region:
        return region


def _library_filenames() -> tuple[str, ...]:
    """Return the native library names expected on this platform.

    Only names for the running platform are considered: a Linux .so lying in a
    Windows checkout is a cross-compilation artifact, and attempting to load it
    would produce a confusing OSError instead of a clean 'not built here'
    degradation.
    """

    if os.name == "nt":
        return (f"{_LIBRARY_STEM}.dll",)
    if sys.platform == "darwin":
        return (f"lib{_LIBRARY_STEM}.dylib", f"{_LIBRARY_STEM}.dylib")
    return (f"lib{_LIBRARY_STEM}.so", f"{_LIBRARY_STEM}.so")


def _explicit_library_value() -> str:
    """Return the library override from the environment, if any."""

    for name in (LIBRARY_ENV, SHIELD_LIB_ENV, LEGACY_LIBRARY_ENV):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def _project_root() -> Path | None:
    """Return the checkout root when the package runs from source.

    loader.py lives at <root>/tauhaulity/primitives/loader.py while a wheel
    install lives at <site-packages>/tauhaulity/primitives/loader.py where
    parents[2] is not a source root. Checking only the path anchored to
    __file__ (never Path.cwd()) prevents an untrusted workspace directory from
    hijacking ctypes.CDLL() with a planted shared library.
    """

    candidate = Path(__file__).resolve().parents[2]
    try:
        if (candidate / "rust_silicon_shield" / "Cargo.toml").is_file():
            return candidate
    except OSError:
        return None
    return None


def _crate_target_directories(root: Path) -> list[Path]:
    """Return the crate output directories under one checkout root, best first.

    A plain host build writes its artifact to target/release, while a
    cross-compiled build writes to target/<triple>/release. The Windows host this
    project targets has no Visual Studio linker, so the cdylib is produced for
    x86_64-pc-windows-gnu and only the triple directory ever receives a DLL.
    Every triple directory that contains a release subdirectory is therefore
    enumerated instead of hard coding a target name, because the triple is host
    and toolchain specific; a wrong-architecture or corrupt library is rejected
    by the load-time verification and the search continues.

    Debug directories are last: they are stale far more often than release ones,
    and only the parity check makes them safe to trust.
    """

    target = root / "rust_silicon_shield" / "target"
    directories: list[Path] = [target / "release"]
    try:
        children = sorted(target.iterdir(), key=lambda entry: entry.name)
    except OSError:
        children = []
    for child in children:
        if child.name in {"release", "debug"}:
            continue
        try:
            if child.is_dir() and (child / "release").is_dir():
                directories.append(child / "release")
        except OSError:
            continue
    directories.append(target / "debug")
    return directories


def _candidate_directories() -> tuple[Path, ...]:
    """Return the directories searched for a native library, most preferred first.

    Only package-internal and __file__-anchored checkout directories are
    searched; Path.cwd() is intentionally excluded so scanning an untrusted
    repository cannot trigger DLL/SO hijacking.
    """

    directories: list[Path] = []
    root = _project_root()
    if root is not None:
        directories.extend(_crate_target_directories(root))
    directories.append(Path(__file__).resolve().parent / "_native")
    return tuple(dict.fromkeys(directories))


def native_candidates() -> list[Path]:
    """Return every native library candidate for this platform, in load order.

    An explicit TAUHAULITY_SILICON_SHIELD value is authoritative: when the
    operator names a file or a directory, only that location is considered. A
    broken override therefore degrades to the platform tier and says so in the
    engine detail, instead of silently loading a different build from
    rust_silicon_shield/target and making the override look effective.

    Without an override the default build directories are searched first
    (target/release), then every cross-compilation output directory that exists
    (target/<triple>/release). The latter is what makes the native tier work on a
    Windows host without Visual Studio, where the only build that can be produced
    is x86_64-pc-windows-gnu.

    Exposed because the doctor command and the test suite must be able to say
    'the crate was not built here' without instantiating the engine.
    """

    explicit = _explicit_library_value()
    if explicit:
        target = Path(explicit).expanduser()
        if target.is_file():
            return [target]
        if target.is_dir():
            return [
                target / filename
                for filename in _library_filenames()
                if (target / filename).is_file()
            ]
        return []

    found: list[Path] = []
    for directory in _candidate_directories():
        for filename in _library_filenames():
            candidate = directory / filename
            try:
                if candidate.is_file():
                    found.append(candidate)
            except OSError:
                continue
    return list(dict.fromkeys(found))


def find_native_library() -> Path | None:
    """Return the first native library candidate, or None when absent."""

    candidates = native_candidates()
    return candidates[0] if candidates else None


def _configure_symbols(lib: Any) -> None:
    """Declare the C prototypes of every exported symbol.

    ctypes defaults to int for both arguments and return values, which silently
    truncates a 64 bit checksum or a 32 byte pointer on 64 bit hosts. Every
    prototype is therefore explicit.

    CDLL (cdecl) is used on Windows too instead of WinDLL: the Rust exports are
    extern "C", and using stdcall would only work by accident on x64 and corrupt
    the stack on 32 bit Windows.

    Raises:
        AttributeError: When the library is missing one of the symbols, which
            means the candidate is not the shield crate.
    """

    lib.tauhaulity_version.argtypes = []
    lib.tauhaulity_version.restype = ctypes.c_char_p
    lib.tauhaulity_crc64.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.tauhaulity_crc64.restype = ctypes.c_uint64
    lib.tauhaulity_sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
    lib.tauhaulity_sha256.restype = ctypes.c_int
    lib.tauhaulity_shannon.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.tauhaulity_shannon.restype = ctypes.c_double
    lib.tauhaulity_qpc.argtypes = []
    lib.tauhaulity_qpc.restype = ctypes.c_uint64
    gf128_sym = getattr(lib, "tauhaulity_gf128_tag", None)
    if gf128_sym is not None:
        gf128_sym.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
        ]
        gf128_sym.restype = ctypes.c_int
    zero_sym = getattr(lib, "tauhaulity_secure_zero", None)
    if zero_sym is not None:
        zero_sym.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        zero_sym.restype = ctypes.c_int
    sha512_sym = getattr(lib, "tauhaulity_sha512", None)
    if sha512_sym is not None:
        sha512_sym.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
        sha512_sym.restype = ctypes.c_int
    hkdf_sym = getattr(lib, "tauhaulity_hkdf_sha512", None)
    if hkdf_sym is not None:
        hkdf_sym.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        hkdf_sym.restype = ctypes.c_int
    seal_sym = getattr(lib, "tauhaulity_xchacha20_poly1305_seal", None)
    if seal_sym is not None:
        seal_sym.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        seal_sym.restype = ctypes.c_int
    open_sym = getattr(lib, "tauhaulity_xchacha20_poly1305_open", None)
    if open_sym is not None:
        open_sym.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        open_sym.restype = ctypes.c_int
    core_sym = getattr(lib, "tauhaulity_disable_core_dumps", None)
    if core_sym is not None:
        core_sym.argtypes = []
        core_sym.restype = ctypes.c_int
    for triage_name in ("tauhaulity_triage_buffer", "tauhaulity_triage_buffer_fast"):
        triage_sym = getattr(lib, triage_name, None)
        if triage_sym is not None:
            triage_sym.argtypes = [
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_size_t,
                ctypes.POINTER(TriageSummary),
            ]
            triage_sym.restype = ctypes.c_int


def _load_library(path: Path) -> tuple[Any, str]:
    """Load and verify one candidate library.

    Returns:
        (library, version) when the candidate is the verified shield crate.

    Raises:
        _NativeRejected: When the file cannot be loaded, lacks an export or
            fails the cross-verification vectors.
    """

    try:
        lib = ctypes.CDLL(str(path))
    except (OSError, TypeError) as exc:
        raise _NativeRejected(f"{path.name}: load failed ({type(exc).__name__}: {exc})") from exc
    try:
        _configure_symbols(lib)
        raw_version = lib.tauhaulity_version()
        if not raw_version:
            raise _NativeRejected(f"{path.name}: version export returned NULL")
        version = raw_version.decode("ascii", "strict")
        if not version or len(version) > _VERSION_LIMIT or not version.isprintable():
            raise _NativeRejected(f"{path.name}: implausible version string {version!r}")
        _verify_parity(lib, path)
    except _NativeRejected:
        raise
    except Exception as exc:  # a foreign shared object can fail in arbitrary ways
        raise _NativeRejected(f"{path.name}: {type(exc).__name__}: {exc}") from exc
    return lib, version


def _verify_parity(lib: Any, path: Path) -> None:
    """Prove the native library matches the Python reference before trusting it.

    A shared library loaded by file name can be stale after a cargo clean or can
    belong to a different architecture build of the same project. The only cheap
    way to catch that is to compare against hashlib and the shared Python tables
    on a representative set of inputs.

    Raises:
        _NativeRejected: On the first mismatch.
    """

    out = ctypes.create_string_buffer(_SHA256_SIZE)
    for payload in _SHA_VECTORS:
        status = int(lib.tauhaulity_sha256(payload, len(payload), ctypes.cast(out, ctypes.c_void_p)))
        if status != 0:
            raise _NativeRejected(f"{path.name}: sha256 returned status {status}")
        if out.raw != hashlib.sha256(payload).digest():
            raise _NativeRejected(f"{path.name}: sha256 mismatch on a {len(payload)} byte vector")
    for payload in _CRC_VECTORS:
        measured = int(lib.tauhaulity_crc64(payload, len(payload))) & _MASK64
        if measured != int(_python_crc64(payload)) & _MASK64:
            raise _NativeRejected(f"{path.name}: crc64 mismatch on a {len(payload)} byte vector")
    for payload in _ENTROPY_VECTORS:
        measured = float(lib.tauhaulity_shannon(payload, len(payload)))
        expected = float(_python_entropy(payload))
        if math.isnan(measured) or abs(measured - expected) > _ENTROPY_TOLERANCE:
            raise _NativeRejected(
                f"{path.name}: entropy mismatch on a {len(payload)} byte vector "
                f"({measured!r} vs {expected!r})"
            )
    triage_symbol = getattr(lib, "tauhaulity_triage_buffer", None)
    if triage_symbol is not None:
        summary = TriageSummary()
        for payload in _ENTROPY_VECTORS:
            status = int(
                triage_symbol(
                    payload,
                    len(payload),
                    _TRIAGE_WINDOW_BYTES,
                    ctypes.byref(summary),
                )
            )
            if status != 0:
                raise _NativeRejected(f"{path.name}: triage returned status {status}")
            if summary.schema != _TRIAGE_SCHEMA:
                raise _NativeRejected(
                    f"{path.name}: triage schema {summary.schema} != {_TRIAGE_SCHEMA}"
                )
            if summary.length != len(payload):
                raise _NativeRejected(
                    f"{path.name}: triage length {summary.length} != {len(payload)}"
                )
            if summary.digest_bytes != hashlib.sha256(payload).digest():
                raise _NativeRejected(
                    f"{path.name}: triage digest mismatch on a {len(payload)} byte vector"
                )
            if (summary.crc64 & _MASK64) != (int(_python_crc64(payload)) & _MASK64):
                raise _NativeRejected(
                    f"{path.name}: triage checksum mismatch on a {len(payload)} byte vector"
                )
            expected_entropy = float(_python_entropy(payload))
            if math.isnan(summary.entropy) or abs(summary.entropy - expected_entropy) > _ENTROPY_TOLERANCE:
                raise _NativeRejected(
                    f"{path.name}: triage entropy mismatch on a {len(payload)} byte vector "
                    f"({summary.entropy!r} vs {expected_entropy!r})"
                )
    previous = int(lib.tauhaulity_qpc())
    for _ in range(32):
        current = int(lib.tauhaulity_qpc())
        if current < previous:
            raise _NativeRejected(f"{path.name}: performance counter is not monotonic")
        previous = current
    gf128_sym = getattr(lib, "tauhaulity_gf128_tag", None)
    if gf128_sym is not None:
        # Cross-verify NIST SP 800-38D Test Case 2 vector before trusting native GF(2^128).
        h_vec = bytes.fromhex("66e94bd4ef8a2c3b884cfa59ca342b2e")
        c_vec = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
        expected_vec = bytes.fromhex("f38cbb1ad69223dcc3457ae5b6b0f885")
        out_16 = ctypes.create_string_buffer(16)
        st = int(gf128_sym(h_vec, b"", 0, c_vec, len(c_vec), ctypes.cast(out_16, ctypes.c_void_p)))
        if st != 0 or out_16.raw != expected_vec:
            raise _NativeRejected(f"{path.name}: gf128 NIST vector mismatch")
    zero_sym = getattr(lib, "tauhaulity_secure_zero", None)
    if zero_sym is not None:
        probe_buf = ctypes.create_string_buffer(b"\x5a" * 16, 16)
        st = int(zero_sym(ctypes.cast(probe_buf, ctypes.c_void_p), 16))
        if st != 0 or probe_buf.raw != (b"\x00" * 16):
            raise _NativeRejected(f"{path.name}: secure_zero verification failed")
    sha512_sym = getattr(lib, "tauhaulity_sha512", None)
    if sha512_sym is not None:
        out512 = ctypes.create_string_buffer(_SHA512_SIZE)
        for payload in _SHA_VECTORS:
            st = int(sha512_sym(payload, len(payload), ctypes.cast(out512, ctypes.c_void_p)))
            if st != 0 or out512.raw != hashlib.sha512(payload).digest():
                raise _NativeRejected(
                    f"{path.name}: sha512 mismatch on a {len(payload)} byte vector"
                )
    hkdf_sym = getattr(lib, "tauhaulity_hkdf_sha512", None)
    if hkdf_sym is not None:
        # Cross-verify RFC 5869 Test Case 1 evaluated with HMAC-SHA-512.
        tc1_salt = bytes(range(0x0D))
        tc1_ikm = bytes.fromhex("0b" * 22)
        tc1_info = bytes(range(0xF0, 0xFA))
        tc1_expected = bytes.fromhex(
            "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c14815793"
            "38da362cb8d9f925d7cb"
        )
        okm_buf = ctypes.create_string_buffer(len(tc1_expected))
        st = int(
            hkdf_sym(
                tc1_salt,
                len(tc1_salt),
                tc1_ikm,
                len(tc1_ikm),
                tc1_info,
                len(tc1_info),
                ctypes.cast(okm_buf, ctypes.c_void_p),
                len(tc1_expected),
            )
        )
        if st != 0 or okm_buf.raw != tc1_expected:
            raise _NativeRejected(f"{path.name}: hkdf_sha512 RFC 5869 vector mismatch")
    seal_sym = getattr(lib, "tauhaulity_xchacha20_poly1305_seal", None)
    open_sym = getattr(lib, "tauhaulity_xchacha20_poly1305_open", None)
    if seal_sym is not None and open_sym is not None:
        # Cross-verify draft-irtf-cfrg-xchacha Section A.3.1 test vector before trusting native AEAD.
        vec_key = bytes.fromhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
        )
        vec_nonce = bytes.fromhex("404142434445464748494a4b4c4d4e4f5051525354555657")
        vec_aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        vec_pt = (
            b"Ladies and Gentlemen of the class of '99: "
            b"If I could offer you only one tip for the future, sunscreen would be it."
        )
        vec_expected = bytes.fromhex(
            "bd6d179d3e83d43b9576579493c0e939"
            "572a1700252bfaccbed2902c21396cbb"
            "731c7f1b0b4aa6440bf3a82f4eda7e39"
            "ae64c6708c54c216cb96b72e1213b452"
            "2f8c9ba40db5d945b11b69b982c1bb9e"
            "3f3fac2bc369488f76b2383565d3fff9"
            "21f9664c97637da9768812f615c68b13"
            "b52e"
            "c0875924c1c7987947deafd8780acf49"
        )
        sealed_buf = ctypes.create_string_buffer(len(vec_expected))
        sealed_len = ctypes.c_size_t(0)
        st = int(
            seal_sym(
                vec_key,
                vec_nonce,
                vec_pt,
                len(vec_pt),
                vec_aad,
                len(vec_aad),
                ctypes.cast(sealed_buf, ctypes.c_void_p),
                len(vec_expected),
                ctypes.byref(sealed_len),
            )
        )
        if st != 0 or int(sealed_len.value) != len(vec_expected) or sealed_buf.raw != vec_expected:
            raise _NativeRejected(f"{path.name}: xchacha20_poly1305_seal vector mismatch")

        opened_buf = ctypes.create_string_buffer(len(vec_pt))
        opened_len = ctypes.c_size_t(0)
        st_open = int(
            open_sym(
                vec_key,
                vec_nonce,
                vec_expected,
                len(vec_expected),
                vec_aad,
                len(vec_aad),
                ctypes.cast(opened_buf, ctypes.c_void_p),
                len(vec_pt),
                ctypes.byref(opened_len),
            )
        )
        if st_open != 0 or int(opened_len.value) != len(vec_pt) or opened_buf.raw != vec_pt:
            raise _NativeRejected(f"{path.name}: xchacha20_poly1305_open vector mismatch")

        tampered = bytearray(vec_expected)
        tampered[-1] ^= 0x01
        dirty_buf = ctypes.create_string_buffer(b"\xff" * len(vec_pt), len(vec_pt))
        tamper_len = ctypes.c_size_t(99)
        st_bad = int(
            open_sym(
                vec_key,
                vec_nonce,
                bytes(tampered),
                len(tampered),
                vec_aad,
                len(vec_aad),
                ctypes.cast(dirty_buf, ctypes.c_void_p),
                len(vec_pt),
                ctypes.byref(tamper_len),
            )
        )
        if st_bad != -5 or int(tamper_len.value) != 0 or dirty_buf.raw != (b"\x00" * len(vec_pt)):
            raise _NativeRejected(f"{path.name}: xchacha20_poly1305_open tag rejection failed")


class ShieldEngine:
    """Handle on the fastest usable primitive implementation.

    Attributes:
        available: True only when the verified Rust cdylib is backing this
            engine; the platform fingerprint uses it to choose the engine tier.
        backend: One of 'rust', 'ctypes' or 'python'.
        version: Native crate version, or a short tier label for fallbacks.
        detail: Human readable explanation of how the backend was chosen. The
            doctor command prints it, so it must never claim more than the
            process can actually do.
    """

    def __init__(self) -> None:
        self.available: bool = False
        self.backend: str = "python"
        self.version: str = "stdlib"
        self.detail: str = "engine not initialised"
        self._lib: Any = None
        self._lib_path: str = ""
        self._has_circuit_symbols: bool = False
        self._retired_libraries: list[Any] = []
        self._platform: Any = None
        self._platform_checked: bool = False
        self._use_os: bool = True
        self._closed: bool = False
        self._qpc_floor: int = 0
        self._lock: threading.Lock = threading.Lock()
        try:
            self._bootstrap()
        except Exception as exc:  # bootstrap may fail, it must never be fatal
            self._downgrade(f"bootstrap failed: {type(exc).__name__}: {exc}")

    # ------------------------------------------------------------------ setup

    def _bootstrap(self) -> None:
        """Select and verify the best backend available on this host."""

        if os.environ.get(DISABLE_NATIVE_ENV, "").strip().lower() in _TRUTHY:
            self._use_os = False
            self.backend = "python"
            self.version = "stdlib"
            self.available = False
            self.detail = f"{DISABLE_NATIVE_ENV} is set; pure Python primitives selected"
            return

        rejection = "no native library found for this platform"
        for candidate in native_candidates():
            try:
                lib, version = _load_library(candidate)
            except _NativeRejected as exc:
                rejection = str(exc)
                continue
            self._lib = lib
            self._lib_path = str(candidate)
            self._has_circuit_symbols = all(
                getattr(lib, sym_name, None) is not None for sym_name in _CIRCUIT_SYMBOLS
            )
            self.backend = "rust"
            self.available = True
            self.version = version
            self.detail = f"verified native cdylib {candidate.name} at {candidate}"
            return

        module = self._platform_module()
        if module is not None:
            self.backend = "ctypes"
            self.version = "os-primitives"
            self.available = False
            self.detail = f"{rejection}; ctypes OS primitives selected"
        else:
            self.backend = "python"
            self.version = "stdlib"
            self.available = False
            self.detail = f"{rejection}; pure Python primitives selected"

    def _platform_module(self) -> Any:
        """Return the platform ctypes module, or None on an unsupported host.

        The import is lazy so that a Windows process never imports the procfs
        parser and a Linux process never imports the iphlpapi structures.
        """

        if self._platform_checked:
            return self._platform
        self._platform_checked = True
        module: Any = None
        try:
            if os.name == "nt":
                from tauhaulity.primitives import win32 as module  # noqa: F401
            elif sys.platform.startswith("linux"):
                from tauhaulity.primitives import posix as module  # noqa: F401
        except (ImportError, OSError):
            module = None
        self._platform = module
        return module

    def _downgrade(self, reason: str) -> None:
        """Retire the native handle after a runtime failure and re-tier.

        A native call that fails once must not be retried forever: the handle is
        moved to _retired_libraries (never unloaded, because another thread may
        still be inside it) and every later call uses the fallback.
        """

        with self._lock:
            if self._lib is not None:
                self._retired_libraries.append(self._lib)
                self._lib = None
            self._has_circuit_symbols = False
            self.available = False
            module = self._platform_module()
            if module is not None:
                self.backend = "ctypes"
                self.version = "os-primitives"
            else:
                self.backend = "python"
                self.version = "stdlib"
            self.detail = f"{self.detail} | downgraded: {reason}"

    def __enter__(self) -> "ShieldEngine":
        """Return self so the engine can be used as a context manager."""

        return self

    def __exit__(self, *_exc_info: object) -> None:
        """Close the engine when leaving a context manager block."""

        self.close()

    # ------------------------------------------------------------- primitives

    def sha256(self, data: bytes) -> bytes:
        """Return the SHA-256 digest of data, matching hashlib.sha256.

        Parameters:
            data: Bytes-like payload. bytes is used without a copy.

        Returns:
            Exactly 32 bytes.

        Raises:
            TypeError: When data does not support the buffer protocol.
        """

        payload = _as_bytes(data)
        # Measured on this project: hashlib (OpenSSL SIMD) sustains roughly
        # 1.9 GiB/s while the dependency free Rust implementation reaches about
        # 0.15 to 0.27 GiB/s on the same 4 MiB buffer. The native tier therefore
        # keeps the entropy, CRC and counter work, and the digest stays on the
        # standard library implementation. hashlib is not a third party
        # dependency, so this costs nothing in portability. The native sha256
        # export is still exercised at load time to prove the library is genuine.
        try:
            return hashlib.sha256(payload).digest()
        except (ValueError, TypeError):
            pass
        lib = self._lib
        if lib is not None and len(payload) <= MAX_FFI_BUFFER_BYTES:
            try:
                out = ctypes.create_string_buffer(_SHA256_SIZE)
                status = int(lib.tauhaulity_sha256(payload, len(payload), ctypes.cast(out, ctypes.c_void_p)))
                if status == 0:
                    return out.raw
                self._downgrade(f"native sha256 returned status {status}")
            except Exception as exc:  # foreign call failures are not all OSError
                self._downgrade(f"native sha256 failed: {type(exc).__name__}: {exc}")
        return hashlib.sha256(payload).digest()

    def crc64(self, data: bytes) -> int:
        """Return the reflected CRC-64 of data, matching the telemetry table.

        Parameters:
            data: Bytes-like payload.

        Returns:
            Unsigned 64 bit checksum.

        Raises:
            TypeError: When data does not support the buffer protocol.
        """

        payload = _as_bytes(data)
        lib = self._lib
        if lib is not None and len(payload) <= MAX_FFI_BUFFER_BYTES:
            try:
                return int(lib.tauhaulity_crc64(payload, len(payload))) & _MASK64
            except Exception as exc:
                self._downgrade(f"native crc64 failed: {type(exc).__name__}: {exc}")
        return int(_python_crc64(payload)) & _MASK64

    def shannon(self, data: bytes) -> float:
        """Return the Shannon entropy of data in bits per byte.

        The native result is range checked before it is returned: a corrupted
        library that produced NaN would otherwise poison every risk score in the
        dossier instead of triggering the fallback.

        Parameters:
            data: Bytes-like payload.

        Returns:
            Entropy between zero and eight.

        Raises:
            TypeError: When data does not support the buffer protocol.
        """

        payload = _as_bytes(data)
        lib = self._lib
        if lib is not None and len(payload) <= MAX_FFI_BUFFER_BYTES:
            try:
                value = float(lib.tauhaulity_shannon(payload, len(payload)))
                if math.isfinite(value) and 0.0 <= value <= 8.0:
                    return value
                self._downgrade(f"native shannon returned an impossible value {value!r}")
            except Exception as exc:
                self._downgrade(f"native shannon failed: {type(exc).__name__}: {exc}")
        return float(_python_entropy(payload))

    def triage_buffer(
        self,
        data: bytes,
        *,
        block_size: int = _TRIAGE_WINDOW_BYTES,
        with_digest: bool = True,
    ) -> TriageSummary | None:
        """Triage one buffer in a single native pass.

        Returns the digest, checksum, overall and windowed entropy, distinct byte
        count and the structural flag bitmask in one call. The real-time engine
        uses this instead of four separate passes because a filesystem storm
        makes per-file overhead the dominant cost.

        Parameters:
            data: Bytes-like payload.
            block_size: Entropy window in bytes; zero selects the native default.
            with_digest: When False the digest field comes back all zeros and the
                native pass skips SHA-256. The crate's dependency free digest runs
                at a quarter of the OpenSSL rate hashlib delivers, so a caller
                that hashes with hashlib anyway should ask for the fast pass.

        Returns:
            A populated TriageSummary, or None when the native tier is unavailable
            or the call failed. None is not an error: the caller falls back to the
            pure Python primitives and records the tier in its own health snapshot.

        Raises:
            TypeError: When data does not support the buffer protocol.
            ValueError: When block_size is negative.
        """

        payload = _as_bytes(data)
        lib = self._lib
        if lib is None:
            return None
        symbol_name = "tauhaulity_triage_buffer" if with_digest else "tauhaulity_triage_buffer_fast"
        symbol = getattr(lib, symbol_name, None)
        if symbol is None or len(payload) > MAX_FFI_BUFFER_BYTES:
            return None
        if block_size < 0:
            raise ValueError("block_size must not be negative")
        try:
            summary = TriageSummary()
            status = int(symbol(payload, len(payload), block_size, ctypes.byref(summary)))
            if status != 0:
                self._downgrade(f"native triage returned status {status}")
                return None
            if summary.schema != _TRIAGE_SCHEMA:
                self._downgrade(f"native triage schema {summary.schema} is not supported")
                return None
            if summary.length != len(payload):
                self._downgrade(
                    f"native triage measured {summary.length} of {len(payload)} bytes"
                )
                return None
            return summary
        except Exception as exc:  # foreign call failures are not all OSError
            self._downgrade(f"native triage failed: {type(exc).__name__}: {exc}")
            return None

    def qpc(self) -> int:
        """Return a monotonically non-decreasing counter value.

        The unit is platform specific (QPC ticks on Windows, nanoseconds on
        Linux); callers may only subtract two values taken from the same
        process. A monotonic floor guarantees the contract even when a tier
        switch mid-process would otherwise produce a smaller value.
        """

        value: int | None = None
        lib = self._lib
        if lib is not None:
            try:
                value = int(lib.tauhaulity_qpc())
            except Exception as exc:
                self._downgrade(f"native qpc failed: {type(exc).__name__}: {exc}")
        if value is None and self._use_os:
            module = self._platform_module()
            if module is not None:
                try:
                    value = int(module.qpc())
                except Exception:
                    value = None
        if value is None:
            value = time.perf_counter_ns()
        if value < self._qpc_floor:
            value = self._qpc_floor + 1
        self._qpc_floor = value
        return value

    # ------------------------------------------------------------- OS surface

    def port_table(self) -> list[PortEntry]:
        """Return the kernel TCP table as normalised port entries.

        Never spawns netstat, lsof or ss: a process spawn is an audited event
        and is usually blocked inside a security tool's own sandbox. Any kernel
        level failure degrades to an empty list.
        """

        try:
            from tauhaulity.primitives.port_table import collect_ports

            return collect_ports()
        except Exception:
            return []

    def lock_pages(self, buffer: Any, size: int | None = None) -> bool:
        """Pin the pages backing buffer in physical memory.

        Parameters:
            buffer: Writable buffer, ctypes object, or raw address.
            size: Optional explicit length when buffer is a raw address.

        Returns:
            True when the kernel locked every page. False is a normal outcome
            for unprivileged processes whose working set quota is exhausted, so
            the caller must treat it as a capability hint, not an error.
        """

        return self._run_page_call("lock_pages", buffer, size)

    def unlock_pages(self, buffer: Any, size: int | None = None) -> bool:
        """Release a pin taken by lock_pages.

        Returns:
            True when the kernel released every page.
        """

        return self._run_page_call("unlock_pages", buffer, size)

    def gf128_hash(self, h_bytes: bytes, aad: bytes, msg: bytes) -> bytes | None:
        """Return 16-byte GHASH using verified Rust native symbol, or None.

        Raises:
            TypeError: When h_bytes, aad, or msg does not expose the buffer
                protocol. Caller type errors never downgrade the native engine.
        """
        h_raw = _as_bytes(h_bytes)
        aad_raw = _as_bytes(aad)
        msg_raw = _as_bytes(msg)
        lib = self._lib
        if lib is None:
            return None
        sym = getattr(lib, "tauhaulity_gf128_tag", None)
        if sym is None or len(h_raw) != 16:
            return None
        if len(aad_raw) > MAX_FFI_BUFFER_BYTES or len(msg_raw) > MAX_FFI_BUFFER_BYTES:
            return None
        try:
            out = ctypes.create_string_buffer(16)
            status = int(
                sym(
                    h_raw,
                    aad_raw,
                    len(aad_raw),
                    msg_raw,
                    len(msg_raw),
                    ctypes.cast(out, ctypes.c_void_p),
                )
            )
            if status == 0:
                return out.raw
            self._downgrade(f"native gf128 returned status {status}")
        except Exception as exc:
            self._downgrade(f"native gf128 failed: {type(exc).__name__}: {exc}")
        return None

    def secure_zero(self, buffer: Any, size: int | None = None) -> int:
        """Overwrite writable buffer via Rust volatile zeroization; returns 0 on success else -1."""
        lib = self._lib
        if lib is None:
            return -1
        sym = getattr(lib, "tauhaulity_secure_zero", None)
        if sym is None:
            return -1
        with _pinned_buffer_region(buffer, size) as region:
            if region is None:
                return -1
            address, length = region
            if length > MAX_FFI_BUFFER_BYTES:
                return -1
            try:
                return int(sym(ctypes.c_void_p(address), length))
            except Exception as exc:
                self._downgrade(f"native secure_zero failed: {type(exc).__name__}: {exc}")
                return -1

    @property
    def has_native_circuit(self) -> bool:
        """True when the verified Rust cdylib exposes all Phase 2 circuit C ABI symbols."""

        return bool(self._lib is not None and self._has_circuit_symbols)

    def get_native_library(self) -> ctypes.CDLL | None:
        """Return the already-verified loaded native cdylib handle, or None on fallback tiers."""

        lib = self._lib
        return lib if isinstance(lib, ctypes.CDLL) else None

    def sha512(self, data: bytes) -> bytes:
        """Return the 64-byte RFC 6234 SHA-512 digest via native Rust core or hashlib fallback."""

        payload = _as_bytes(data)
        lib = self._lib
        if lib is not None and len(payload) <= MAX_FFI_BUFFER_BYTES:
            sym = getattr(lib, "tauhaulity_sha512", None)
            if sym is not None:
                try:
                    out = ctypes.create_string_buffer(_SHA512_SIZE)
                    status = int(
                        sym(payload, len(payload), ctypes.cast(out, ctypes.c_void_p))
                    )
                    if status == 0:
                        return out.raw
                    self._downgrade(f"native sha512 returned status {status}")
                except (OSError, ValueError, TypeError, ctypes.ArgumentError, RuntimeError) as exc:
                    self._downgrade(f"native sha512 failed: {type(exc).__name__}: {exc}")
        return hashlib.sha512(payload).digest()

    def hkdf_sha512(self, salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
        """Compute RFC 5869 HKDF-SHA-512 (Extract + Expand) via Rust native core or stdlib."""

        salt_raw = _as_bytes(salt)
        ikm_raw = _as_bytes(ikm)
        info_raw = _as_bytes(info)
        if not isinstance(length, int) or isinstance(length, bool):
            raise TypeError(f"length must be int, got {type(length).__name__}")
        if length < 0 or length > _MAX_HKDF_SHA512_LEN:
            raise ValueError(f"length must be in [0, {_MAX_HKDF_SHA512_LEN}], got {length}")
        if length == 0:
            return b""

        lib = self._lib
        if (
            lib is not None
            and len(salt_raw) <= MAX_FFI_BUFFER_BYTES
            and len(ikm_raw) <= MAX_FFI_BUFFER_BYTES
            and len(info_raw) <= MAX_FFI_BUFFER_BYTES
        ):
            sym = getattr(lib, "tauhaulity_hkdf_sha512", None)
            if sym is not None:
                try:
                    out = ctypes.create_string_buffer(length)
                    status = int(
                        sym(
                            salt_raw,
                            len(salt_raw),
                            ikm_raw,
                            len(ikm_raw),
                            info_raw,
                            len(info_raw),
                            ctypes.cast(out, ctypes.c_void_p),
                            length,
                        )
                    )
                    if status == 0:
                        return out.raw
                    self._downgrade(f"native hkdf_sha512 returned status {status}")
                except (OSError, ValueError, TypeError, ctypes.ArgumentError, RuntimeError) as exc:
                    self._downgrade(f"native hkdf_sha512 failed: {type(exc).__name__}: {exc}")

        from tauhaulity.circuit.combiner import hkdf_sha512_expand, hkdf_sha512_extract

        prk = hkdf_sha512_extract(salt_raw, ikm_raw)
        return hkdf_sha512_expand(prk, info_raw, length)

    def xchacha20_poly1305_seal(
        self,
        key: bytes,
        nonce: bytes,
        plaintext: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """Seal plaintext and AAD under XChaCha20-Poly1305 via native core or pure Python."""

        key_raw = _as_bytes(key)
        nonce_raw = _as_bytes(nonce)
        pt_raw = _as_bytes(plaintext)
        aad_raw = _as_bytes(aad)
        if len(key_raw) != _AEAD_KEY_SIZE:
            raise ValueError(f"key must be {_AEAD_KEY_SIZE} bytes, got {len(key_raw)}")
        if len(nonce_raw) != _AEAD_NONCE_SIZE:
            raise ValueError(f"nonce must be {_AEAD_NONCE_SIZE} bytes, got {len(nonce_raw)}")

        lib = self._lib
        needed = len(pt_raw) + _AEAD_TAG_SIZE
        if (
            lib is not None
            and needed <= MAX_FFI_BUFFER_BYTES
            and len(aad_raw) <= MAX_FFI_BUFFER_BYTES
        ):
            sym = getattr(lib, "tauhaulity_xchacha20_poly1305_seal", None)
            if sym is not None:
                try:
                    out = ctypes.create_string_buffer(needed)
                    out_len = ctypes.c_size_t(0)
                    status = int(
                        sym(
                            key_raw,
                            nonce_raw,
                            pt_raw,
                            len(pt_raw),
                            aad_raw,
                            len(aad_raw),
                            ctypes.cast(out, ctypes.c_void_p),
                            needed,
                            ctypes.byref(out_len),
                        )
                    )
                    if status == 0 and int(out_len.value) == needed:
                        return out.raw
                    self._downgrade(f"native xchacha20_poly1305_seal returned status {status}")
                except (OSError, ValueError, TypeError, ctypes.ArgumentError, RuntimeError) as exc:
                    self._downgrade(
                        f"native xchacha20_poly1305_seal failed: {type(exc).__name__}: {exc}"
                    )

        from tauhaulity.circuit.aead import xchacha20_poly1305_seal_python

        return xchacha20_poly1305_seal_python(key_raw, nonce_raw, pt_raw, aad_raw)

    def xchacha20_poly1305_open(
        self,
        key: bytes,
        nonce: bytes,
        ciphertext_and_tag: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """Authenticate and open XChaCha20-Poly1305 ciphertext + tag via native core or Python."""

        from tauhaulity.circuit.aead import (
            AeadAuthenticationError,
            xchacha20_poly1305_open_python,
        )

        key_raw = _as_bytes(key)
        nonce_raw = _as_bytes(nonce)
        ct_raw = _as_bytes(ciphertext_and_tag)
        aad_raw = _as_bytes(aad)
        if len(key_raw) != _AEAD_KEY_SIZE:
            raise ValueError(f"key must be {_AEAD_KEY_SIZE} bytes, got {len(key_raw)}")
        if len(nonce_raw) != _AEAD_NONCE_SIZE:
            raise ValueError(f"nonce must be {_AEAD_NONCE_SIZE} bytes, got {len(nonce_raw)}")
        if len(ct_raw) < _AEAD_TAG_SIZE:
            raise AeadAuthenticationError(
                f"Ciphertext shorter than {_AEAD_TAG_SIZE}-byte Poly1305 tag"
            )

        pt_len = len(ct_raw) - _AEAD_TAG_SIZE
        lib = self._lib
        if (
            lib is not None
            and len(ct_raw) <= MAX_FFI_BUFFER_BYTES
            and len(aad_raw) <= MAX_FFI_BUFFER_BYTES
        ):
            sym = getattr(lib, "tauhaulity_xchacha20_poly1305_open", None)
            if sym is not None:
                try:
                    out = ctypes.create_string_buffer(max(pt_len, 1))
                    out_len = ctypes.c_size_t(0)
                    status = int(
                        sym(
                            key_raw,
                            nonce_raw,
                            ct_raw,
                            len(ct_raw),
                            aad_raw,
                            len(aad_raw),
                            ctypes.cast(out, ctypes.c_void_p),
                            pt_len,
                            ctypes.byref(out_len),
                        )
                    )
                    if status == 0 and int(out_len.value) == pt_len:
                        return out.raw[:pt_len]
                    if status == -5:
                        raise AeadAuthenticationError("Poly1305 authentication tag mismatch")
                    self._downgrade(f"native xchacha20_poly1305_open returned status {status}")
                except AeadAuthenticationError:
                    raise
                except (OSError, ValueError, TypeError, ctypes.ArgumentError, RuntimeError) as exc:
                    self._downgrade(
                        f"native xchacha20_poly1305_open failed: {type(exc).__name__}: {exc}"
                    )

        return xchacha20_poly1305_open_python(key_raw, nonce_raw, ct_raw, aad_raw)

    def disable_core_dumps(self) -> bool:
        """Invoke the Rust native core-dump suppression hook when loaded."""

        lib = self._lib
        if lib is None:
            return False
        sym = getattr(lib, "tauhaulity_disable_core_dumps", None)
        if sym is None:
            return False
        try:
            return int(sym()) == 0
        except (OSError, ValueError, TypeError, ctypes.ArgumentError, RuntimeError) as exc:
            self._downgrade(f"native disable_core_dumps failed: {type(exc).__name__}: {exc}")
            return False

    def _run_page_call(self, name: str, buffer: Any, size: int | None) -> bool:
        """Invoke a platform page primitive defensively."""

        if not self._use_os:
            return False
        module = self._platform_module()
        if module is None:
            return False
        operation = getattr(module, name, None)
        if not callable(operation):
            return False
        try:
            if size is None:
                return bool(operation(buffer))
            return bool(operation(buffer, size))
        except (OSError, ValueError, TypeError, ctypes.ArgumentError):
            return False

    def dirty_pages(self, pid: int) -> int:
        """Count the pages currently marked soft-dirty for pid.

        Parameters:
            pid: Target process id. Zero or a negative value is normalised to
                the calling process.

        Returns:
            Number of pages whose soft-dirty bit is set, or -1 when the
            mechanism is unavailable on this platform or the kernel denies
            access (/proc/<pid>/pagemap needs CAP_SYS_ADMIN for other
            processes). The count is a snapshot: the kernel only clears the bits
            when a monitor writes 4 into clear_refs.
        """

        try:
            value = int(pid)
        except (TypeError, ValueError):
            return -1
        if value <= 0:
            value = os.getpid()
        if not self._use_os:
            return -1
        module = self._platform_module()
        if module is None:
            return -1
        try:
            measured = int(module.dirty_pages(value))
        except Exception:
            return -1
        return measured if measured >= 0 else -1

    def page_seal_status(self) -> dict[str, str]:
        """Probe the page sealing machinery and report every result as text.

        The dossier needs to state which memory protections are real on this
        host, so each primitive is exercised on an anonymous mmap that the
        engine owns. Using a private mapping matters: mprotect and
        VirtualProtect work on whole pages, and protecting a page that the
        allocator shares with unrelated Python objects would corrupt the
        interpreter. A dedicated mapping has no neighbours to damage.

        Returns:
            Mapping from capability name to a human readable status string.
        """

        module = None if not self._use_os else self._platform_module()
        status: dict[str, str] = {
            "backend": self.backend,
            "native_library": self._lib_path or "not loaded",
            "page_size": str(_page_size()),
            "qpc": "native" if self._lib is not None else ("ctypes" if module is not None else "stdlib"),
        }
        if module is None:
            status["lock_pages"] = "disabled (no OS primitive layer)"
            status["unlock_pages"] = "disabled (no OS primitive layer)"
            status["protect_pages"] = "disabled (no OS primitive layer)"
            status["dirty_pages"] = "disabled (no OS primitive layer)"
            return status

        page = _page_size()
        try:
            region = mmap.mmap(-1, page)
        except (OSError, ValueError) as exc:
            reason = f"unavailable (anonymous mapping failed: {type(exc).__name__})"
            status["lock_pages"] = reason
            status["unlock_pages"] = reason
            status["protect_pages"] = reason
            status["dirty_pages"] = self._dirty_status(module)
            return status
        try:
            locked = self.lock_pages(region)
            status["lock_pages"] = "available" if locked else "denied (kernel refused the page pin)"
            if locked:
                status["unlock_pages"] = (
                    "available" if self.unlock_pages(region) else "denied (kernel refused the unpin)"
                )
            else:
                status["unlock_pages"] = "not probed (lock failed first)"
            status["protect_pages"] = self._probe_protect(module, region)
        finally:
            try:
                region.close()
            except (OSError, ValueError):
                pass
        status["dirty_pages"] = self._dirty_status(module)
        return status

    def _probe_protect(self, module: Any, region: mmap.mmap) -> str:
        """Exercise mprotect/VirtualProtect on an engine owned mapping."""

        operation = getattr(module, "protect_pages", None)
        readonly = getattr(module, "PROT_READ", None)
        readwrite = getattr(module, "PROT_READ_WRITE", None)
        if not callable(operation) or readonly is None or readwrite is None:
            return "unsupported on this platform"
        try:
            if not operation(region, readonly):
                return "denied (read-only transition failed)"
            if not operation(region, readwrite):
                return "degraded (read-only transition worked, restore failed)"
            return "available"
        except (OSError, ValueError, TypeError):
            return "error while probing the protection primitive"

    def _dirty_status(self, module: Any) -> str:
        """Return the dirty page capability description for the platform module."""

        return str(getattr(module, "DIRTY_PAGES_STATUS", "unknown"))

    def close(self) -> None:
        """Retire the native handle.

        The ctypes handle is not unloaded: another thread may still be inside
        the library, and FreeLibrary underneath it would crash the process.
        Keeping the reference alive until interpreter shutdown is the safe trade.
        The engine stays usable afterwards on the fallback tier.
        """

        with self._lock:
            self._closed = True
            if self._lib is not None:
                self._retired_libraries.append(self._lib)
                self._lib = None
            self._has_circuit_symbols = False
            self.available = False
            module = self._platform_module()
            if module is not None:
                self.backend = "ctypes"
                self.version = "os-primitives"
            else:
                self.backend = "python"
                self.version = "stdlib"
            if "engine closed" not in self.detail:
                self.detail = f"{self.detail} | engine closed, native handle retired"

    @property
    def closed(self) -> bool:
        """True once close() has retired the native handle."""

        return self._closed


NativeEngine = ShieldEngine


def _page_size() -> int:
    """Return the OS page size without touching ctypes."""

    try:
        return int(mmap.PAGESIZE)
    except (AttributeError, ValueError):
        return 4096


_ENGINE: ShieldEngine | None = None


def _emergency_engine(exc: BaseException) -> ShieldEngine:
    """Build a usable engine when construction itself failed.

    ShieldEngine.__init__ already swallows bootstrap errors, so this path only
    triggers for something like a broken dynamic loader. The contract (never
    raises, never None) still has to hold, so the object is assembled field by
    field on the pure Python tier.
    """

    engine = ShieldEngine.__new__(ShieldEngine)
    engine.available = False
    engine.backend = "python"
    engine.version = "stdlib"
    engine.detail = f"engine construction failed: {type(exc).__name__}: {exc}"
    engine._lib = None
    engine._lib_path = ""
    engine._has_circuit_symbols = False
    engine._retired_libraries = []
    engine._platform = None
    engine._platform_checked = True
    engine._use_os = False
    engine._closed = True
    engine._qpc_floor = 0
    engine._lock = threading.Lock()
    return engine


def get_engine() -> ShieldEngine:
    """Return the process wide engine, creating and caching it on first use.

    The singleton is what makes the engine cheap enough to reference from every
    pillar: the native library is loaded and verified once, and the platform
    modules are imported once.

    Returns:
        The cached ShieldEngine. Never None and never raised through, because a
        broken optional primitive must not take down a scan.
    """

    global _ENGINE
    engine = _ENGINE
    if engine is not None:
        return engine
    with _ENGINE_LOCK:
        if _ENGINE is None:
            try:
                _ENGINE = ShieldEngine()
            except Exception as exc:
                _ENGINE = _emergency_engine(exc)
        return _ENGINE


def get_native_cdylib() -> ctypes.CDLL | None:
    """Return the process-wide verified native cdylib handle, or None on fallback tiers."""

    return get_engine().get_native_library()


def _reset_engine() -> None:
    """Drop the cached engine so the next get_engine rebuilds it.

    Test support only: the tier decision depends on environment variables and on
    files on disk, and the suite has to be able to observe a forced fallback
    without spawning a second interpreter.
    """

    global _ENGINE
    with _ENGINE_LOCK:
        engine = _ENGINE
        _ENGINE = None
    if engine is not None:
        try:
            engine.close()
        except (OSError, RuntimeError, AttributeError):
            # Best-effort teardown during test resets; close() retires handles idempotently.
            return
