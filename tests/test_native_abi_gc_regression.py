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
    mldsa87_keygen_python,
    slhdsa_sha2_128s_keygen_python,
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


def test_native_pqc_parity_failure_branches_populate_weak_cache() -> None:
    """Exercise ML-DSA-87 and SLH-DSA parity error branches against stub CDLLs."""

    class _FailKeygenLib:
        tauhaulity_mldsa87_keygen = staticmethod(lambda *_: -1)
        tauhaulity_mldsa87_sign = staticmethod(lambda *_: 0)
        tauhaulity_mldsa87_verify = staticmethod(lambda *_: 0)
        tauhaulity_slhdsa_sha2_128s_keygen = staticmethod(lambda *_: -1)
        tauhaulity_slhdsa_sha2_128s_sign = staticmethod(lambda *_: 0)
        tauhaulity_slhdsa_sha2_128s_verify = staticmethod(lambda *_: 0)

    fail_kg = _FailKeygenLib()
    assert _check_native_mldsa87_parity(fail_kg) is False  # type: ignore[arg-type]
    assert _check_native_slhdsa_parity(fail_kg) is False  # type: ignore[arg-type]

    class _MismatchKeyLib:
        tauhaulity_mldsa87_keygen = staticmethod(lambda *_: 0)
        tauhaulity_mldsa87_sign = staticmethod(lambda *_: 0)
        tauhaulity_mldsa87_verify = staticmethod(lambda *_: 0)
        tauhaulity_slhdsa_sha2_128s_keygen = staticmethod(lambda *_: 0)
        tauhaulity_slhdsa_sha2_128s_sign = staticmethod(lambda *_: 0)
        tauhaulity_slhdsa_sha2_128s_verify = staticmethod(lambda *_: 0)

    mismatch = _MismatchKeyLib()
    assert _check_native_mldsa87_parity(mismatch) is False  # type: ignore[arg-type]
    assert _check_native_slhdsa_parity(mismatch) is False  # type: ignore[arg-type]

    mldsa_pk, mldsa_sk = mldsa87_keygen_python(b"\x42" * 32)
    slh_pk, slh_sk = slhdsa_sha2_128s_keygen_python(b"\x11" * 16, b"\x22" * 16, b"\x33" * 16)

    def _mldsa_kg_ok(_xi: bytes, pk_ptr: ctypes.c_void_p, sk_ptr: ctypes.c_void_p) -> int:
        ctypes.memmove(pk_ptr, mldsa_pk, len(mldsa_pk))
        ctypes.memmove(sk_ptr, mldsa_sk, len(mldsa_sk))
        return 0

    def _slh_kg_ok(
        _s: bytes, _p: bytes, _pub: bytes, pk_ptr: ctypes.c_void_p, sk_ptr: ctypes.c_void_p
    ) -> int:
        ctypes.memmove(pk_ptr, slh_pk, len(slh_pk))
        ctypes.memmove(sk_ptr, slh_sk, len(slh_sk))
        return 0

    class _FailSignLib:
        tauhaulity_mldsa87_keygen = staticmethod(_mldsa_kg_ok)
        tauhaulity_mldsa87_sign = staticmethod(lambda *_: -1)
        tauhaulity_mldsa87_verify = staticmethod(lambda *_: 0)
        tauhaulity_slhdsa_sha2_128s_keygen = staticmethod(_slh_kg_ok)
        tauhaulity_slhdsa_sha2_128s_sign = staticmethod(lambda *_: -1)
        tauhaulity_slhdsa_sha2_128s_verify = staticmethod(lambda *_: 0)

    fail_sg = _FailSignLib()
    assert _check_native_mldsa87_parity(fail_sg) is False  # type: ignore[arg-type]
    assert _check_native_slhdsa_parity(fail_sg) is False  # type: ignore[arg-type]
