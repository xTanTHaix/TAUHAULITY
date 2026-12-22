"""Regression tests for WeakSet/WeakKeyDictionary native ABI caches (anti-id()-reuse)."""

from __future__ import annotations

import ctypes
import gc

from tauhaulity.circuit._native_abi import (
    _CONFIGURED_LIBS,
    _PARITY_CACHE,
    _check_native_mldsa87_parity,
    _check_native_slhdsa_parity,
    _configure_phase3_symbols,
    _get_parity_cache,
    _set_parity_cache,
)


class _DummySym:
    """Minimal symbol stub accepting ctypes argtypes/restype assignments."""

    argtypes: object = None
    restype: object = None


class _DummyLib:
    """Minimal CDLL stub exporting only tauhaulity_dudect_ct_eq_tstat."""

    def __init__(self) -> None:
        self.tauhaulity_dudect_ct_eq_tstat = _DummySym()


def test_phase3_symbol_config_and_parity_cache_evict_after_gc() -> None:
    """GC'd CDLL instances must not poison prototypes or parity cache on address reuse."""

    first = _DummyLib()
    _configure_phase3_symbols(first)  # type: ignore[arg-type]
    assert first.tauhaulity_dudect_ct_eq_tstat.restype is ctypes.c_double
    assert first.tauhaulity_dudect_ct_eq_tstat.argtypes == [ctypes.c_size_t]
    assert _get_parity_cache(first, "mldsa87") is None  # type: ignore[arg-type]
    _set_parity_cache(first, "mldsa87", True)  # type: ignore[arg-type]
    assert _get_parity_cache(first, "mldsa87") is True  # type: ignore[arg-type]
    assert first in _CONFIGURED_LIBS
    assert first in _PARITY_CACHE

    # Second call on the same live instance hits the fast-path cache.
    _configure_phase3_symbols(first)  # type: ignore[arg-type]

    # Missing PQC symbols record False cleanly through weak parity helpers.
    assert _check_native_mldsa87_parity(first) is True  # type: ignore[arg-type]
    assert _check_native_slhdsa_parity(first) is False  # type: ignore[arg-type]
    assert _check_native_slhdsa_parity(first) is False  # type: ignore[arg-type]

    del first
    gc.collect()

    second = _DummyLib()
    assert second not in _CONFIGURED_LIBS
    assert _get_parity_cache(second, "mldsa87") is None  # type: ignore[arg-type]
    _configure_phase3_symbols(second)  # type: ignore[arg-type]
    assert second.tauhaulity_dudect_ct_eq_tstat.restype is ctypes.c_double
    assert second.tauhaulity_dudect_ct_eq_tstat.argtypes == [ctypes.c_size_t]
    assert _check_native_mldsa87_parity(second) is False  # type: ignore[arg-type]
    assert _check_native_mldsa87_parity(second) is False  # type: ignore[arg-type]
