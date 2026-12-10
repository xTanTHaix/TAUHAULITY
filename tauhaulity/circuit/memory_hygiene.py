"""OS memory hygiene primitives: volatile buffer wiping, core-dump suppression, and SecureBuffer."""

from __future__ import annotations

import contextlib
import ctypes
import mmap
import os
import sys
from typing import Any, Final, Self

from tauhaulity.primitives.loader import MAX_FFI_BUFFER_BYTES, get_engine

#: Hard byte-length ceiling for a single SecureBuffer allocation (64 MiB).
MAX_SECURE_BUFFER_BYTES: Final[int] = MAX_FFI_BUFFER_BYTES

#: Win32 SetErrorMode flags suppressing crash dialogs and critical error boxes.
_SEM_FAILCRITICALERRORS: Final[int] = 0x0001
_SEM_NOGPFAULTERRORBOX: Final[int] = 0x0002


def _page_size() -> int:
    """Return the host OS page size, falling back to 4096 bytes."""

    try:
        size = int(mmap.PAGESIZE)
        if size >= 4096 and (size & (size - 1)) == 0:
            return size
    except (AttributeError, ValueError, TypeError):
        pass
    return 4096


def _is_released(view: memoryview) -> bool:
    """Return True when ``view`` has already been released."""

    try:
        _ = view.nbytes
    except ValueError:
        return True
    return False


def _memset_zero_memoryview(view: memoryview) -> bool:
    """Zero a writable contiguous memoryview in-place via ctypes.memset."""

    if view.readonly or not view.contiguous:
        return False
    length = view.nbytes
    if length == 0:
        return True
    shared: Any = None
    try:
        shared = (ctypes.c_char * length).from_buffer(view)
        ctypes.memset(ctypes.addressof(shared), 0, length)
        return True
    except (TypeError, ValueError, OSError):
        return False
    finally:
        shared = None


def wipe_bytes_buffer(buf: bytearray) -> None:
    """Overwrite every byte of a mutable bytearray with 0x00 and verify zeroization.

    Prefers the verified Rust volatile-zero FFI symbol via ``get_engine().secure_zero``
    and falls back to ``ctypes.memset`` on a pinned buffer view when the native
    core is disabled or unavailable.

    Args:
        buf: Mutable ``bytearray`` to wipe in-place.

    Raises:
        TypeError: If ``buf`` is not a ``bytearray``.
        RuntimeError: If post-wipe verification detects any remaining non-zero byte.
    """

    if not isinstance(buf, bytearray):
        raise TypeError(f"wipe_bytes_buffer expects bytearray, got {type(buf).__name__}")
    length = len(buf)
    if length == 0:
        return

    engine = get_engine()
    wiped = engine.secure_zero(buf) == 0
    if not wiped:
        view = memoryview(buf)
        try:
            wiped = _memset_zero_memoryview(view)
        finally:
            view.release()

    if not wiped or any(buf):
        buf[:] = b"\x00" * length

    if any(buf):
        raise RuntimeError("Memory hygiene invariant violated: buffer remained non-zero after wipe")


def disable_core_dumps() -> dict[str, object]:
    """Suppress OS core dumps and crash error dialogs without crashing in sandboxes.

    Returns:
        Structured dictionary with keys:
        - ``disabled`` (bool): Whether at least one OS/native suppression succeeded.
        - ``native`` (bool): Whether the Rust native core-dump hook succeeded.
        - ``method`` (str): Primary OS mechanism applied.
        - ``platform`` (str): Current ``sys.platform`` identifier.
        - ``detail`` (str): Diagnostic detail suitable for telemetry/doctor output.
    """

    native_ok = False
    try:
        native_ok = bool(get_engine().disable_core_dumps())
    except (OSError, RuntimeError, AttributeError, ValueError, TypeError):
        native_ok = False

    os_ok = False
    method = "none"
    details: list[str] = []

    if os.name == "posix":
        method = "resource.setrlimit(RLIMIT_CORE)"
        try:
            import resource

            rlimit_core = getattr(resource, "RLIMIT_CORE", None)
            if rlimit_core is not None:
                resource.setrlimit(rlimit_core, (0, 0))
                os_ok = True
                details.append("RLIMIT_CORE set to (0, 0)")
            else:
                details.append("RLIMIT_CORE unavailable on this POSIX runtime")
        except (ImportError, OSError, ValueError) as exc:
            details.append(f"setrlimit denied ({type(exc).__name__}: {exc})")
    elif os.name == "nt":
        method = "kernel32.SetErrorMode"
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
            kernel32.SetErrorMode.argtypes = [ctypes.c_uint32]
            kernel32.SetErrorMode.restype = ctypes.c_uint32
            prev = int(kernel32.SetErrorMode(0))
            kernel32.SetErrorMode(prev | _SEM_FAILCRITICALERRORS | _SEM_NOGPFAULTERRORBOX)
            os_ok = True
            details.append("SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX enabled")
        except (OSError, AttributeError) as exc:
            details.append(f"SetErrorMode unavailable ({type(exc).__name__}: {exc})")
    else:
        details.append(f"unsupported platform {sys.platform}")

    if native_ok:
        details.insert(0, "native core-dump suppression active")

    return {
        "disabled": bool(native_ok or os_ok),
        "native": native_ok,
        "method": method if os_ok else ("native" if native_ok else method),
        "platform": sys.platform,
        "detail": "; ".join(details) if details else "no suppression mechanism applied",
    }


def _platform_protect_helpers() -> tuple[Any, int, int] | None:
    """Return (protect_pages_fn, noaccess_prot, readwrite_prot) when available."""

    try:
        if os.name == "nt":
            from tauhaulity.primitives import win32

            return (win32.protect_pages, win32.PAGE_NOACCESS, win32.PAGE_READWRITE)
        if sys.platform.startswith("linux"):
            from tauhaulity.primitives import posix

            return (posix.protect_pages, posix.PROT_NONE, posix.PROT_READ_WRITE)
    except (ImportError, OSError, AttributeError):
        return None
    return None


class SecureBuffer:
    """Context-managed secret buffer with guard pages, page pinning, and guaranteed wipe.

    Allocates an anonymous page-backed ``mmap`` framed by leading and trailing
    no-access guard pages (when OS page protection is available) and attempts
    ``VirtualLock`` / ``mlock`` via ``ShieldEngine``. Falls back cleanly to a
    ``bytearray`` when OS mapping is denied.

    Exiting the context manager (or garbage collection) unconditionally wipes
    all active bytes to ``0x00``, releases tracked ``memoryview`` slices,
    unlocks pinned pages, restores guard pages, and closes the underlying mapping.
    """

    def __init__(self, size: int) -> None:
        self._size: int = 0
        self._closed: bool = True
        self._is_locked: bool = False
        self._has_guard_pages: bool = False
        self._mapping: mmap.mmap | None = None
        self._fallback: bytearray | None = None
        self._page_size: int = 4096
        self._data_offset: int = 0
        self._data_pages_len: int = 0
        self._base_addr: int = 0
        self._data_addr: int = 0
        self._views: list[memoryview] = []

        if not isinstance(size, int) or isinstance(size, bool):
            raise TypeError(f"size must be int, got {type(size).__name__}")
        if size < 1:
            raise ValueError("SecureBuffer size must be >= 1")
        if size > MAX_SECURE_BUFFER_BYTES:
            raise ValueError(
                f"size must be in [1, {MAX_SECURE_BUFFER_BYTES}], got {size}"
            )

        self._size = size
        self._page_size = _page_size()
        self._allocate_guarded_or_fallback(size)
        self._closed = False

    def _allocate_guarded_or_fallback(self, size: int) -> None:
        """Attempt guard-paged mmap allocation with RAM pin; degrade to bytearray on failure."""

        page = self._page_size
        data_pages_len = ((size + page - 1) // page) * page
        helpers = _platform_protect_helpers()
        engine = get_engine()
        use_os = bool(getattr(engine, "_use_os", True))

        if helpers is not None and use_os:
            protect_fn, noaccess_prot, readwrite_prot = helpers
            total_len = page + data_pages_len + page
            mapping: mmap.mmap | None = None
            probe_arr: Any = None
            try:
                mapping = mmap.mmap(-1, total_len)
                probe_arr = (ctypes.c_char * total_len).from_buffer(mapping)
                base_addr = int(ctypes.addressof(probe_arr))
                probe_arr = None

                lead_ok = bool(protect_fn(base_addr, noaccess_prot, page))
                trail_addr = base_addr + page + data_pages_len
                trail_ok = bool(protect_fn(trail_addr, noaccess_prot, page))
                if lead_ok and trail_ok:
                    data_addr = base_addr + page
                    locked = bool(engine.lock_pages(data_addr, data_pages_len))
                    self._mapping = mapping
                    self._data_offset = page
                    self._data_pages_len = data_pages_len
                    self._base_addr = base_addr
                    self._data_addr = data_addr
                    self._has_guard_pages = True
                    self._is_locked = locked
                    return

                # Undo partial guard protection before closing.
                if lead_ok:
                    protect_fn(base_addr, readwrite_prot, page)
                if trail_ok:
                    protect_fn(trail_addr, readwrite_prot, page)
                mapping.close()
                mapping = None
            except (OSError, ValueError, TypeError, BufferError):
                probe_arr = None
                if mapping is not None:
                    with contextlib.suppress(OSError, ValueError, BufferError):
                        mapping.close()

        # Fallback: plain anonymous mmap (without guard pages) or bytearray.
        fallback_mapping: mmap.mmap | None = None
        fallback_probe: Any = None
        try:
            fallback_mapping = mmap.mmap(-1, data_pages_len)
            fallback_probe = (ctypes.c_char * data_pages_len).from_buffer(fallback_mapping)
            base_addr = int(ctypes.addressof(fallback_probe))
            fallback_probe = None
            locked = bool(engine.lock_pages(base_addr, data_pages_len)) if use_os else False
            self._mapping = fallback_mapping
            self._data_offset = 0
            self._data_pages_len = data_pages_len
            self._base_addr = base_addr
            self._data_addr = base_addr
            self._has_guard_pages = False
            self._is_locked = locked
            return
        except (OSError, ValueError, TypeError, BufferError):
            fallback_probe = None
            if fallback_mapping is not None:
                with contextlib.suppress(OSError, ValueError, BufferError):
                    fallback_mapping.close()
            self._fallback = bytearray(size)
            self._has_guard_pages = False
            self._is_locked = False

    def _require_open(self) -> None:
        if self._closed:
            raise ValueError("SecureBuffer is already closed")

    @property
    def size(self) -> int:
        """Logical byte capacity of this buffer."""

        return self._size

    @property
    def is_locked(self) -> bool:
        """True when OS page pinning (VirtualLock/mlock) succeeded."""

        return self._is_locked

    @property
    def has_guard_pages(self) -> bool:
        """True when leading and trailing no-access guard pages are active."""

        return self._has_guard_pages

    @property
    def closed(self) -> bool:
        """True once ``close()`` has wiped and released the backing storage."""

        return self._closed

    @property
    def view(self) -> memoryview:
        """Return a writable ``memoryview`` over the logical secret region."""

        self._require_open()
        self._views = [v for v in self._views if not _is_released(v)]
        if self._mapping is not None:
            raw_view = memoryview(self._mapping)
            try:
                sliced = raw_view[self._data_offset : self._data_offset + self._size]
            finally:
                raw_view.release()
            self._views.append(sliced)
            return sliced
        if self._fallback is None:
            raise RuntimeError("SecureBuffer backing store is not initialized")
        mv = memoryview(self._fallback)
        self._views.append(mv)
        return mv

    def write(self, data: bytes | bytearray | memoryview, offset: int = 0) -> int:
        """Copy ``data`` into the buffer starting at ``offset`` and return bytes written."""

        self._require_open()
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise ValueError(f"offset must be a non-negative int, got {offset!r}")
        raw_src = memoryview(data)
        cast_src: memoryview | None = None
        try:
            if raw_src.ndim != 1 or raw_src.itemsize != 1:
                cast_src = raw_src.cast("B")
                src = cast_src
            else:
                src = raw_src
            end = offset + len(src)
            if end > self._size:
                raise ValueError(
                    f"write of {len(src)} bytes at offset {offset} exceeds buffer size {self._size}"
                )
            if self._mapping is not None:
                start = self._data_offset + offset
                self._mapping[start : start + len(src)] = src
            else:
                if self._fallback is None:
                    raise RuntimeError("SecureBuffer backing store is not initialized")
                self._fallback[offset:end] = src
            return len(src)
        finally:
            if cast_src is not None:
                cast_src.release()
            raw_src.release()

    def to_bytes(self) -> bytes:
        """Return an immutable ``bytes`` copy of the current buffer contents."""

        self._require_open()
        if self._mapping is not None:
            return bytes(self._mapping[self._data_offset : self._data_offset + self._size])
        if self._fallback is None:
            raise RuntimeError("SecureBuffer backing store is not initialized")
        return bytes(self._fallback)

    def wipe(self) -> None:
        """Zero every byte in the buffer in-place and verify all bytes are 0x00."""

        if self._closed or self._size == 0:
            return
        if self._mapping is not None:
            engine = get_engine()
            wiped = (
                self._data_addr > 0
                and self._data_pages_len > 0
                and engine.secure_zero(self._data_addr, self._data_pages_len) == 0
            )
            if not wiped and self._data_addr > 0 and self._data_pages_len > 0:
                ctypes.memset(self._data_addr, 0, self._data_pages_len)
            segment = self._mapping[self._data_offset : self._data_offset + self._size]
            if any(segment):
                self._mapping[self._data_offset : self._data_offset + self._size] = (
                    b"\x00" * self._size
                )
            if any(self._mapping[self._data_offset : self._data_offset + self._size]):
                raise RuntimeError("SecureBuffer wipe verification failed")
            return

        if self._fallback is not None:
            wipe_bytes_buffer(self._fallback)

    def _release_views(self) -> None:
        """Release all tracked memoryviews so mmap.close() never fails with BufferError."""

        for mv in self._views:
            try:
                mv.release()
            except (ValueError, BufferError):
                pass
        self._views.clear()

    def close(self) -> None:
        """Idempotently wipe, unlock, unprotect guard pages, and release storage.

        Raises:
            BufferError: If external derived ``memoryview`` slices remain exported.
                All active bytes are wiped to ``0x00`` before raising, and ``closed``
                remains ``False`` so the caller can release the slices and retry ``close()``.
        """

        if self._closed:
            return
        wipe_error: BaseException | None = None
        try:
            self.wipe()
        except (OSError, RuntimeError, ValueError, TypeError, BufferError) as exc:
            wipe_error = exc

        self._release_views()
        engine = get_engine()
        if self._mapping is not None:
            if self._is_locked and self._data_addr > 0 and self._data_pages_len > 0:
                with contextlib.suppress(
                    OSError, RuntimeError, AttributeError, ValueError, TypeError
                ):
                    engine.unlock_pages(self._data_addr, self._data_pages_len)
                self._is_locked = False
            if self._has_guard_pages and self._base_addr > 0:
                helpers = _platform_protect_helpers()
                if helpers is not None:
                    protect_fn, _noaccess, readwrite_prot = helpers
                    with contextlib.suppress(
                        OSError, RuntimeError, AttributeError, ValueError, TypeError
                    ):
                        protect_fn(self._base_addr, readwrite_prot, self._page_size)
                        trail_addr = self._base_addr + self._page_size + self._data_pages_len
                        protect_fn(trail_addr, readwrite_prot, self._page_size)
                self._has_guard_pages = False
            try:
                self._mapping.close()
            except BufferError as exc:
                raise BufferError(
                    "cannot close SecureBuffer while external memoryview slices are still "
                    "exported; buffer contents were wiped to zero"
                ) from exc
            except (OSError, ValueError):
                pass
            self._mapping = None
        if self._fallback is not None:
            with contextlib.suppress(OSError, RuntimeError, ValueError, TypeError):
                wipe_bytes_buffer(self._fallback)
            try:
                self._fallback.clear()
            except BufferError as exc:
                raise BufferError(
                    "cannot close SecureBuffer while external memoryview slices are still "
                    "exported; buffer contents were wiped to zero"
                ) from exc
            self._fallback = None
        self._base_addr = 0
        self._data_addr = 0
        self._closed = True
        if wipe_error is not None:
            raise wipe_error

    def __len__(self) -> int:
        return self._size

    def __bytes__(self) -> bytes:
        return self.to_bytes()

    def __getitem__(self, key: int | slice) -> int | bytes:
        self._require_open()
        if self._mapping is not None:
            data = self._mapping[self._data_offset : self._data_offset + self._size]
            return data[key]
        if self._fallback is None:
            raise RuntimeError("SecureBuffer backing store is not initialized")
        if isinstance(key, slice):
            return bytes(self._fallback[key])
        return self._fallback[key]

    def __setitem__(self, key: int | slice, value: Any) -> None:
        self._require_open()
        if self._mapping is not None:
            mv = self.view
            try:
                mv[key] = value
            finally:
                mv.release()
                if mv in self._views:
                    self._views.remove(mv)
            return
        if self._fallback is None:
            raise RuntimeError("SecureBuffer backing store is not initialized")
        self._fallback[key] = value

    def __enter__(self) -> Self:
        self._require_open()
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()

    def __del__(self) -> None:
        with contextlib.suppress(BufferError, OSError, ValueError):
            self.close()
