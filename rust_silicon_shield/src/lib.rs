//! Native core of the TAUHAULITY silicon shield.
//!
//! This crate is the "FULL_RUST_PY_SHIELD" tier: a dependency free `cdylib`
//! that the Python loader binds through `ctypes`. It owns the hot primitives
//! and the Phase 2 LIB Circuit cryptographic core (SHA-512, HKDF-SHA-512,
//! XChaCha20-Poly1305 AEAD, chunked envelope framing, and memory hygiene)
//! with zero external Cargo dependencies.
//!
//! # C ABI contract
//!
//! Every exported symbol is `extern "C"`, panics never cross the boundary and
//! no export allocates memory that the caller must free:
//!
//! | symbol | signature | notes |
//! |---|---|---|
//! | `tauhaulity_version` | `() -> *const c_char` | static NUL terminated version |
//! | `tauhaulity_crc64` | `(*const u8, usize) -> u64` | reflected CRC-64, init 0 |
//! | `tauhaulity_sha256` | `(*const u8, usize, *mut u8) -> c_int` | writes 32 bytes, 0 on success |
//! | `tauhaulity_shannon` | `(*const u8, usize) -> f64` | bits per byte |
//! | `tauhaulity_qpc` | `() -> u64` | monotonic counter, unit is platform specific |
//! | `tauhaulity_gf128_tag` | `(*const u8, *const u8, usize, *const u8, usize, *mut u8) -> c_int` | 16-byte NIST GHASH over GF(2^128) |
//! | `tauhaulity_secure_zero` | `(*mut u8, usize) -> c_int` | volatile memory zeroization |
//! | `tauhaulity_sha512` | `(*const u8, usize, *mut u8) -> c_int` | writes 64-byte SHA-512 digest |
//! | `tauhaulity_hkdf_sha512` | `(*const u8, usize, *const u8, usize, *const u8, usize, *mut u8, usize) -> c_int` | RFC 5869 HKDF-SHA-512 |
//! | `tauhaulity_xchacha20_poly1305_seal` | `(key32, nonce24, pt, pt_len, aad, aad_len, out, out_cap, out_len) -> c_int` | XChaCha20-Poly1305 AEAD seal |
//! | `tauhaulity_xchacha20_poly1305_open` | `(key32, nonce24, ct, ct_len, aad, aad_len, out, out_cap, out_len) -> c_int` | XChaCha20-Poly1305 AEAD open |
//! | `tauhaulity_disable_core_dumps` | `() -> c_int` | suppress OS core dumps / crash dialogs |
//!
//! A null data pointer is answered with a neutral value (zero checksum, zero
//! entropy, -1 status) instead of dereferencing, because a Python side bug that
//! passes `None` must not turn into a process wide access violation. The
//! Python loader additionally cross-verifies the digest and checksum against
//! `hashlib` and the pure Python table before it trusts this library at all.

pub mod circuit;
pub mod crc64;
pub mod gf128;
pub mod qpc;
pub mod scrub;
pub mod sha256;
pub mod shannon;

use std::ffi::{c_char, c_int};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

/// Semantic version of the native core, compiled into the library.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum byte length permitted across the C ABI (`isize::MAX` per `slice::from_raw_parts`).
const MAX_FFI_LEN: usize = isize::MAX as usize;

/// NUL terminated version string returned by ::tauhaulity_version.
///
/// The trailing NUL is part of the ABI: Python reads the symbol with
/// `ctypes.c_char_p` and would otherwise consume adjacent read-only data.
const VERSION_C: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

/// Return the static version string of this library.
///
/// # Safety
///
/// The returned pointer refers to immutable static storage and stays valid for
/// the lifetime of the process; the caller must not write through it or free it.
#[no_mangle]
pub extern "C" fn tauhaulity_version() -> *const c_char {
    VERSION_C.as_ptr() as *const c_char
}

/// Return the reflected CRC-64 (ECMA-182 polynomial, init 0) of a buffer.
///
/// # Safety
///
/// `data` must point to at least `len` readable bytes, or be null. A null
/// pointer returns zero, which is the checksum of an empty buffer.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_crc64(data: *const u8, len: usize) -> u64 {
    if data.is_null() || len > MAX_FFI_LEN {
        return 0;
    }
    if len == 0 {
        return 0;
    }
    let measured = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `data` is non-null, `len <= isize::MAX`, and caller guarantees readability.
        let bytes = unsafe { slice::from_raw_parts(data, len) };
        crc64::checksum(bytes)
    }));
    measured.unwrap_or(0)
}

/// Write the 32 byte SHA-256 digest of a buffer into `out`.
///
/// # Safety
///
/// `data` must point to at least `len` readable bytes and `out` must point
/// to at least 32 writable bytes. Returns 0 on success, -1 for a null pointer
/// or length exceeding `isize::MAX`, and -2 when the round function panicked
/// (only reachable through a bug).
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_sha256(data: *const u8, len: usize, out: *mut u8) -> c_int {
    if data.is_null() || out.is_null() || len > MAX_FFI_LEN {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let bytes = if len == 0 {
            &[]
        } else {
            // SAFETY: `data` is non-null, `len <= isize::MAX`, and caller guarantees readability.
            unsafe { slice::from_raw_parts(data, len) }
        };
        let digest = sha256::digest(bytes);
        // SAFETY: Caller guarantees `out` points to 32 writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len()) };
    }));
    match outcome {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Return the Shannon entropy of a buffer in bits per byte.
///
/// # Safety
///
/// `data` must point to at least `len` readable bytes, or be null. A null
/// pointer or length exceeding `isize::MAX` returns zero, the entropy of an
/// empty buffer.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_shannon(data: *const u8, len: usize) -> f64 {
    if data.is_null() || len > MAX_FFI_LEN {
        return 0.0;
    }
    if len == 0 {
        return 0.0;
    }
    let measured = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `data` is non-null, `len <= isize::MAX`, and caller guarantees readability.
        let bytes = unsafe { slice::from_raw_parts(data, len) };
        shannon::entropy(bytes)
    }));
    measured.unwrap_or(0.0)
}

/// Return a monotonically non-decreasing counter value.
///
/// The unit is QPC ticks on Windows and nanoseconds elsewhere, so only
/// differences within one process are meaningful.
#[no_mangle]
pub extern "C" fn tauhaulity_qpc() -> u64 {
    qpc::counter()
}

/// Write the 16-byte NIST SP 800-38D GHASH(H, aad, msg) digest over GF(2^128) into `out`.
///
/// # Safety
///
/// `h_key` must point to 16 readable bytes and `out` must point to 16 writable bytes.
/// `aad` and `msg` may be empty only when their lengths are zero (`aad_len == 0` /
/// `msg_len == 0`). Returns 0 on success, -1 on null pointer, and -2 on panic.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_gf128_tag(
    h_key: *const u8,
    aad: *const u8,
    aad_len: usize,
    msg: *const u8,
    msg_len: usize,
    out: *mut u8,
) -> c_int {
    if h_key.is_null()
        || out.is_null()
        || aad_len > MAX_FFI_LEN
        || msg_len > MAX_FFI_LEN
        || (aad_len > 0 && aad.is_null())
        || (msg_len > 0 && msg.is_null())
    {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller guarantees `h_key` points to 16 readable bytes.
        let h_slice = unsafe { slice::from_raw_parts(h_key, 16) };
        let mut h_arr = [0u8; 16];
        h_arr.copy_from_slice(h_slice);
        let aad_slice = if aad_len == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `aad` points to `aad_len` readable bytes.
            unsafe { slice::from_raw_parts(aad, aad_len) }
        };
        let msg_slice = if msg_len == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `msg` points to `msg_len` readable bytes.
            unsafe { slice::from_raw_parts(msg, msg_len) }
        };
        let tag = gf128::ghash(&h_arr, aad_slice, msg_slice);
        // SAFETY: Caller guarantees `out` points to 16 writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(tag.as_ptr(), out, 16) };
    }));
    match outcome {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Zero `len` writable bytes at `ptr` using volatile stores plus compiler fence.
///
/// # Safety
///
/// When `len > 0`, `ptr` must be valid for writes of `len` bytes. Returns 0 on
/// success, -1 on null pointer (when `len > 0`), and -2 on panic.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_secure_zero(ptr: *mut u8, len: usize) -> c_int {
    if len == 0 {
        return 0;
    }
    if ptr.is_null() || len > MAX_FFI_LEN {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller guarantees `ptr` points to `len` writable bytes.
        let buf = unsafe { slice::from_raw_parts_mut(ptr, len) };
        scrub::zero_slice(buf);
    }));
    match outcome {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Write the 64-byte RFC 6234 SHA-512 digest of `data[..len]` into `out[..64]`.
///
/// # Safety
///
/// `out` must point to at least 64 writable bytes. When `len > 0`, `data` must
/// point to at least `len` readable bytes. Returns `0` on success, `-1` on null
/// pointer, and `-2` if an internal panic occurs.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_sha512(data: *const u8, len: usize, out: *mut u8) -> c_int {
    if out.is_null() || len > MAX_FFI_LEN || (len > 0 && data.is_null()) {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let bytes = if len == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `data` is valid for `len` readable bytes.
            unsafe { slice::from_raw_parts(data, len) }
        };
        let mut digest = circuit::sha512::sha512(bytes);
        // SAFETY: Caller guarantees `out` is valid for 64 writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len()) };
        circuit::mem_hygiene::volatile_zero(&mut digest);
    }));
    match outcome {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Compute RFC 5869 HKDF-SHA-512 (Extract + Expand) into `out[..out_len]`.
///
/// # Safety
///
/// Every non-zero-length input pointer (`salt`, `ikm`, `info`) must be valid
/// for reads of its respective length, and when `out_len > 0`, `out` must be
/// valid for writes of `out_len` bytes. Returns `0` on success, `-1` on null
/// pointer, `-2` on panic, and `-3` when `out_len > 255 * 64`.
#[no_mangle]
#[allow(unsafe_code)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tauhaulity_hkdf_sha512(
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    if (salt_len > 0 && salt.is_null())
        || (ikm_len > 0 && ikm.is_null())
        || (info_len > 0 && info.is_null())
        || (out_len > 0 && out.is_null())
        || salt_len > MAX_FFI_LEN
        || ikm_len > MAX_FFI_LEN
        || info_len > MAX_FFI_LEN
    {
        return -1;
    }
    if out_len > circuit::sha512::MAX_HKDF_EXPAND_LEN {
        return -3;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let salt_slice = if salt_len == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `salt` is valid for `salt_len` readable bytes.
            unsafe { slice::from_raw_parts(salt, salt_len) }
        };
        let ikm_slice = if ikm_len == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `ikm` is valid for `ikm_len` readable bytes.
            unsafe { slice::from_raw_parts(ikm, ikm_len) }
        };
        let info_slice = if info_len == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `info` is valid for `info_len` readable bytes.
            unsafe { slice::from_raw_parts(info, info_len) }
        };
        let out_slice = if out_len == 0 {
            &mut []
        } else {
            // SAFETY: Caller guarantees `out` is valid for `out_len` writable bytes.
            unsafe { slice::from_raw_parts_mut(out, out_len) }
        };
        let mut prk = circuit::sha512::hkdf_sha512_extract(salt_slice, ikm_slice);
        let status = match circuit::sha512::hkdf_sha512_expand(&prk, info_slice, out_slice) {
            Ok(()) => 0,
            Err(_) => -3,
        };
        circuit::mem_hygiene::volatile_zero(&mut prk);
        status
    }));
    outcome.unwrap_or(-2)
}

/// Seal `pt[..pt_len]` and `aad[..aad_len]` using XChaCha20-Poly1305 into `out[..out_cap]`.
///
/// # Safety
///
/// `key` must point to 32 readable bytes, `nonce` to 24 readable bytes, `out`
/// to `out_cap` writable non-overlapping bytes, and `out_len` to a valid
/// writable `usize`. Non-zero `pt_len`/`aad_len` require valid readable pointers.
/// Returns `0` on success, `-1` on null pointer, `-2` on panic, `-3` on crypto
/// error, and `-4` when `out_cap < pt_len + 16`.
#[no_mangle]
#[allow(unsafe_code)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tauhaulity_xchacha20_poly1305_seal(
    key: *const u8,
    nonce: *const u8,
    pt: *const u8,
    pt_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> c_int {
    if key.is_null()
        || nonce.is_null()
        || out.is_null()
        || out_len.is_null()
        || (pt_len > 0 && pt.is_null())
        || (aad_len > 0 && aad.is_null())
    {
        return -1;
    }
    if pt_len > MAX_FFI_LEN || aad_len > MAX_FFI_LEN || out_cap > MAX_FFI_LEN {
        // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
        unsafe {
            *out_len = 0;
        }
        return -3;
    }
    let required_cap = match pt_len.checked_add(circuit::xchacha20_poly1305::TAG_SIZE) {
        Some(total) if total <= MAX_FFI_LEN => total,
        _ => {
            // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
            unsafe {
                *out_len = 0;
            }
            return -3;
        }
    };
    if (pt_len.div_ceil(64) as u64) > u64::from(u32::MAX) {
        // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
        unsafe {
            *out_len = 0;
        }
        return -3;
    }
    if out_cap < required_cap {
        // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
        unsafe {
            *out_len = 0;
        }
        return -4;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let mut key_arr = [0u8; 32];
        let mut nonce_arr = [0u8; 24];
        // SAFETY: Caller guarantees `key` has 32 readable bytes.
        key_arr.copy_from_slice(unsafe { slice::from_raw_parts(key, 32) });
        // SAFETY: Caller guarantees `nonce` has 24 readable bytes.
        nonce_arr.copy_from_slice(unsafe { slice::from_raw_parts(nonce, 24) });

        let pt_slice = if pt_len == 0 {
            &[]
        } else {
            // SAFETY: `pt` is non-null, `pt_len <= isize::MAX`, and caller guarantees readability.
            unsafe { slice::from_raw_parts(pt, pt_len) }
        };
        let aad_slice = if aad_len == 0 {
            &[]
        } else {
            // SAFETY: `aad` is non-null, `aad_len <= isize::MAX`, and caller guarantees readability.
            unsafe { slice::from_raw_parts(aad, aad_len) }
        };
        // SAFETY: `out` is non-null, `required_cap <= out_cap <= isize::MAX`, and caller guarantees writability.
        let out_slice = unsafe { slice::from_raw_parts_mut(out, required_cap) };

        let result = circuit::xchacha20_poly1305::xchacha20_poly1305_seal(
            &key_arr, &nonce_arr, pt_slice, aad_slice, out_slice,
        );
        circuit::mem_hygiene::volatile_zero(&mut key_arr);
        circuit::mem_hygiene::volatile_zero(&mut nonce_arr);

        match result {
            Ok(written) => {
                // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
                unsafe {
                    *out_len = written;
                }
                0
            }
            Err(circuit::CircuitError::OutputBufferTooSmall) => {
                // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
                unsafe {
                    *out_len = 0;
                }
                -4
            }
            Err(_) => {
                // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
                unsafe {
                    *out_len = 0;
                }
                -3
            }
        }
    }));
    outcome.unwrap_or(-2)
}

/// Authenticate and open `ct[..ct_len]` with `aad[..aad_len]` using XChaCha20-Poly1305.
///
/// # Safety
///
/// `key` must point to 32 readable bytes, `nonce` to 24 readable bytes, and
/// `out_len` to a writable `usize`. When `ct_len > 16`, `out` must point to
/// `out_cap` writable non-overlapping bytes. Returns `0` on success, `-1` on
/// null pointer, `-2` on panic, `-3` on crypto error, `-4` when `out_cap` is
/// too small, and `-5` on Poly1305 authentication failure.
#[no_mangle]
#[allow(unsafe_code)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tauhaulity_xchacha20_poly1305_open(
    key: *const u8,
    nonce: *const u8,
    ct: *const u8,
    ct_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> c_int {
    if key.is_null()
        || nonce.is_null()
        || out_len.is_null()
        || (ct_len > 0 && ct.is_null())
        || (aad_len > 0 && aad.is_null())
        || (ct_len > circuit::xchacha20_poly1305::TAG_SIZE && out.is_null())
    {
        return -1;
    }
    if ct_len > MAX_FFI_LEN || aad_len > MAX_FFI_LEN || out_cap > MAX_FFI_LEN {
        // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
        unsafe {
            *out_len = 0;
        }
        return -3;
    }
    if ct_len < circuit::xchacha20_poly1305::TAG_SIZE {
        if !out.is_null() && out_cap > 0 {
            // SAFETY: `out` is non-null, `out_cap <= isize::MAX`, and caller guarantees writability.
            let out_slice = unsafe { slice::from_raw_parts_mut(out, out_cap) };
            circuit::mem_hygiene::volatile_zero(out_slice);
        }
        // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
        unsafe {
            *out_len = 0;
        }
        return -5;
    }
    let pt_len = ct_len - circuit::xchacha20_poly1305::TAG_SIZE;
    if pt_len > out_cap {
        // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
        unsafe {
            *out_len = 0;
        }
        return -4;
    }
    if (pt_len.div_ceil(64) as u64) > u64::from(u32::MAX) {
        // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
        unsafe {
            *out_len = 0;
        }
        return -3;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let mut key_arr = [0u8; 32];
        let mut nonce_arr = [0u8; 24];
        // SAFETY: Caller guarantees `key` has 32 readable bytes.
        key_arr.copy_from_slice(unsafe { slice::from_raw_parts(key, 32) });
        // SAFETY: Caller guarantees `nonce` has 24 readable bytes.
        nonce_arr.copy_from_slice(unsafe { slice::from_raw_parts(nonce, 24) });

        // SAFETY: `ct` is non-null (`ct_len >= 16`), `ct_len <= isize::MAX`, and caller guarantees readability.
        let ct_slice = unsafe { slice::from_raw_parts(ct, ct_len) };
        let aad_slice = if aad_len == 0 {
            &[]
        } else {
            // SAFETY: `aad` is non-null, `aad_len <= isize::MAX`, and caller guarantees readability.
            unsafe { slice::from_raw_parts(aad, aad_len) }
        };
        let out_slice = if pt_len == 0 {
            &mut []
        } else {
            // SAFETY: `out` is non-null (`ct_len > 16`), `pt_len <= out_cap <= isize::MAX`, and caller guarantees writability.
            unsafe { slice::from_raw_parts_mut(out, pt_len) }
        };

        let result = circuit::xchacha20_poly1305::xchacha20_poly1305_open(
            &key_arr, &nonce_arr, ct_slice, aad_slice, out_slice,
        );
        circuit::mem_hygiene::volatile_zero(&mut key_arr);
        circuit::mem_hygiene::volatile_zero(&mut nonce_arr);

        match result {
            Ok(written) => {
                // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
                unsafe {
                    *out_len = written;
                }
                0
            }
            Err(circuit::CircuitError::AuthFailed) => {
                // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
                unsafe {
                    *out_len = 0;
                }
                -5
            }
            Err(circuit::CircuitError::OutputBufferTooSmall) => {
                // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
                unsafe {
                    *out_len = 0;
                }
                -4
            }
            Err(_) => {
                // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
                unsafe {
                    *out_len = 0;
                }
                -3
            }
        }
    }));
    outcome.unwrap_or(-2)
}

/// Suppress OS core dumps / crash dialogs for the current process.
///
/// Returns `0` when suppression succeeded, `-1` when denied or unsupported,
/// and `-2` on internal panic.
#[no_mangle]
pub extern "C" fn tauhaulity_disable_core_dumps() -> c_int {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let status = circuit::mem_hygiene::disable_core_dumps();
        if status.disabled {
            0
        } else {
            -1
        }
    }));
    outcome.unwrap_or(-2)
}

#[cfg(test)]
mod tests {
    use super::{
        tauhaulity_crc64, tauhaulity_disable_core_dumps, tauhaulity_gf128_tag,
        tauhaulity_hkdf_sha512, tauhaulity_qpc, tauhaulity_secure_zero, tauhaulity_sha256,
        tauhaulity_sha512, tauhaulity_shannon, tauhaulity_version,
        tauhaulity_xchacha20_poly1305_open, tauhaulity_xchacha20_poly1305_seal, VERSION,
    };
    use std::ffi::CStr;

    #[test]
    fn version_export_is_nul_terminated_and_matches_manifest() {
        let pointer = tauhaulity_version();
        assert!(!pointer.is_null());
        let rendered = unsafe { CStr::from_ptr(pointer) }
            .to_str()
            .expect("version is ASCII");
        assert_eq!(rendered, VERSION);
        assert!(!rendered.is_empty());
    }

    #[test]
    fn null_pointers_are_answered_with_neutral_values() {
        unsafe {
            assert_eq!(tauhaulity_crc64(std::ptr::null(), 16), 0);
            assert_eq!(tauhaulity_shannon(std::ptr::null(), 16), 0.0);
            let mut out = [0u8; 32];
            assert_eq!(tauhaulity_sha256(std::ptr::null(), 0, out.as_mut_ptr()), -1);
            let payload = b"abc";
            assert_eq!(
                tauhaulity_sha256(payload.as_ptr(), payload.len(), std::ptr::null_mut()),
                -1
            );
        }
    }

    #[test]
    fn ffi_digest_matches_pure_rust_digest() {
        let payload = b"tauhaulity native shield";
        let mut out = [0u8; 32];
        let status =
            unsafe { tauhaulity_sha256(payload.as_ptr(), payload.len(), out.as_mut_ptr()) };
        assert_eq!(status, 0);
        assert_eq!(out, crate::sha256::digest(payload));
    }

    #[test]
    fn ffi_scalar_exports_match_module_functions() {
        let payload: Vec<u8> = (0u8..=255).collect();
        unsafe {
            assert_eq!(
                tauhaulity_crc64(payload.as_ptr(), payload.len()),
                crate::crc64::checksum(&payload)
            );
            let ffi_entropy = tauhaulity_shannon(payload.as_ptr(), payload.len());
            let pure_entropy = crate::shannon::entropy(&payload);
            assert!(
                (ffi_entropy - pure_entropy).abs() <= 1e-12,
                "shannon FFI mismatch: ffi={ffi_entropy}, pure={pure_entropy}"
            );
        }
    }

    #[test]
    fn empty_buffer_is_accepted() {
        // A zero length buffer with a valid but empty pointer exercises the
        // from_raw_parts(ptr, 0) path that a naive implementation gets wrong.
        let empty: [u8; 0] = [];
        let mut out = [0u8; 32];
        unsafe {
            assert_eq!(tauhaulity_crc64(empty.as_ptr(), 0), 0);
            assert_eq!(tauhaulity_shannon(empty.as_ptr(), 0), 0.0);
            assert_eq!(tauhaulity_sha256(empty.as_ptr(), 0, out.as_mut_ptr()), 0);
        }
        assert_eq!(
            out,
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55
            ]
        );
    }

    #[test]
    fn qpc_export_is_monotonic() {
        let mut previous = tauhaulity_qpc();
        for _ in 0..1000 {
            let current = tauhaulity_qpc();
            assert!(current >= previous);
            previous = current;
        }
    }

    #[test]
    fn gf128_and_secure_zero_exports_honor_null_and_vectors() {
        let h = [
            0x66u8, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
            0x2b, 0x2e,
        ];
        let c = [
            0x03u8, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
            0xfe, 0x78,
        ];
        let expected = [
            0xf3u8, 0x8c, 0xbb, 0x1a, 0xd6, 0x92, 0x23, 0xdc, 0xc3, 0x45, 0x7a, 0xe5, 0xb6, 0xb0,
            0xf8, 0x85,
        ];
        let mut out = [0u8; 16];
        unsafe {
            assert_eq!(
                tauhaulity_gf128_tag(
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    c.as_ptr(),
                    c.len(),
                    out.as_mut_ptr()
                ),
                -1
            );
            assert_eq!(
                tauhaulity_gf128_tag(
                    h.as_ptr(),
                    std::ptr::null(),
                    0,
                    c.as_ptr(),
                    c.len(),
                    out.as_mut_ptr()
                ),
                0
            );
            assert_eq!(out, expected);

            assert_eq!(tauhaulity_secure_zero(std::ptr::null_mut(), 8), -1);
            assert_eq!(tauhaulity_secure_zero(std::ptr::null_mut(), 0), 0);
            assert_eq!(tauhaulity_secure_zero(out.as_mut_ptr(), out.len()), 0);
        }
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    fn phase2_ffi_exports_honor_null_and_roundtrip() {
        let mut digest = [0u8; 64];
        unsafe {
            assert_eq!(
                tauhaulity_sha512(std::ptr::null(), 4, digest.as_mut_ptr()),
                -1
            );
            assert_eq!(
                tauhaulity_sha512(b"abc".as_ptr(), 3, std::ptr::null_mut()),
                -1
            );
            assert_eq!(
                tauhaulity_sha512(b"abc".as_ptr(), 3, digest.as_mut_ptr()),
                0
            );
        }
        assert_eq!(digest, crate::circuit::sha512::sha512(b"abc"));

        let mut okm = [0u8; 42];
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00u8..0x0d).collect();
        let info: Vec<u8> = (0xf0u8..0xfa).collect();
        unsafe {
            assert_eq!(
                tauhaulity_hkdf_sha512(
                    salt.as_ptr(),
                    salt.len(),
                    ikm.as_ptr(),
                    ikm.len(),
                    info.as_ptr(),
                    info.len(),
                    okm.as_mut_ptr(),
                    okm.len()
                ),
                0
            );
        }
        let prk = crate::circuit::sha512::hkdf_sha512_extract(&salt, &ikm);
        let mut expected_okm = [0u8; 42];
        crate::circuit::sha512::hkdf_sha512_expand(&prk, &info, &mut expected_okm).expect("expand");
        assert_eq!(okm, expected_okm);

        let key = [0x11u8; 32];
        let nonce = [0x22u8; 24];
        let pt = b"tauhaulity phase 2 ffi aead test";
        let aad = b"header-aad";
        let mut sealed = vec![0u8; pt.len() + 16];
        let mut sealed_len: usize = 0;
        let mut opened = vec![0u8; pt.len()];
        let mut opened_len: usize = 0;

        unsafe {
            assert_eq!(
                tauhaulity_xchacha20_poly1305_seal(
                    key.as_ptr(),
                    nonce.as_ptr(),
                    pt.as_ptr(),
                    pt.len(),
                    aad.as_ptr(),
                    aad.len(),
                    sealed.as_mut_ptr(),
                    sealed.len(),
                    &mut sealed_len
                ),
                0
            );
            assert_eq!(sealed_len, pt.len() + 16);

            assert_eq!(
                tauhaulity_xchacha20_poly1305_open(
                    key.as_ptr(),
                    nonce.as_ptr(),
                    sealed.as_ptr(),
                    sealed_len,
                    aad.as_ptr(),
                    aad.len(),
                    opened.as_mut_ptr(),
                    opened.len(),
                    &mut opened_len
                ),
                0
            );
            assert_eq!(opened_len, pt.len());
            assert_eq!(opened.as_slice(), pt);

            sealed[0] ^= 0x01;
            assert_eq!(
                tauhaulity_xchacha20_poly1305_open(
                    key.as_ptr(),
                    nonce.as_ptr(),
                    sealed.as_ptr(),
                    sealed_len,
                    aad.as_ptr(),
                    aad.len(),
                    opened.as_mut_ptr(),
                    opened.len(),
                    &mut opened_len
                ),
                -5
            );
            assert_eq!(opened_len, 0);
            assert!(opened.iter().all(|&b| b == 0));
        }

        let _restore_dumpable = crate::circuit::mem_hygiene::RestoreDumpableGuard::new();
        let rc = tauhaulity_disable_core_dumps();
        #[cfg(windows)]
        assert_eq!(rc, 0);
        let _ = rc;
    }

    #[test]
    fn ffi_rejects_isize_max_and_overflow_lengths_before_slice_creation() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 24];
        let one_byte = [0xAAu8; 1];
        let mut out = [0u8; 64];
        let mut out_len: usize = 99;
        let over_isize = (isize::MAX as usize) + 1;

        unsafe {
            // Seal with overflowing pt_len = usize::MAX - 4 and out_cap = 64 must fail cleanly.
            let rc_seal_overflow = tauhaulity_xchacha20_poly1305_seal(
                key.as_ptr(),
                nonce.as_ptr(),
                one_byte.as_ptr(),
                usize::MAX - 4,
                std::ptr::null(),
                0,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            );
            assert!(rc_seal_overflow < 0);
            assert_eq!(out_len, 0);

            // Seal with aad_len > isize::MAX must fail cleanly.
            out_len = 77;
            let rc_seal_aad = tauhaulity_xchacha20_poly1305_seal(
                key.as_ptr(),
                nonce.as_ptr(),
                one_byte.as_ptr(),
                1,
                one_byte.as_ptr(),
                over_isize,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            );
            assert!(rc_seal_aad < 0);
            assert_eq!(out_len, 0);

            // Open with huge ct_len > isize::MAX must fail cleanly before slicing.
            out_len = 55;
            let rc_open_overflow = tauhaulity_xchacha20_poly1305_open(
                key.as_ptr(),
                nonce.as_ptr(),
                one_byte.as_ptr(),
                usize::MAX,
                std::ptr::null(),
                0,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            );
            assert!(rc_open_overflow < 0);
            assert_eq!(out_len, 0);

            // Open with ct_len - 16 > out_cap must return -4 before slicing `ct`.
            out_len = 44;
            let rc_open_small = tauhaulity_xchacha20_poly1305_open(
                key.as_ptr(),
                nonce.as_ptr(),
                one_byte.as_ptr(),
                out.len() + 17,
                std::ptr::null(),
                0,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            );
            assert_eq!(rc_open_small, -4);
            assert_eq!(out_len, 0);

            // HKDF with out_len = usize::MAX must return -3 without slicing `out`.
            let rc_hkdf_max = tauhaulity_hkdf_sha512(
                one_byte.as_ptr(),
                1,
                one_byte.as_ptr(),
                1,
                one_byte.as_ptr(),
                1,
                out.as_mut_ptr(),
                usize::MAX,
            );
            assert_eq!(rc_hkdf_max, -3);

            // All other C-ABI exports must reject lengths > isize::MAX safely.
            assert_eq!(tauhaulity_crc64(one_byte.as_ptr(), over_isize), 0);
            assert_eq!(tauhaulity_shannon(one_byte.as_ptr(), over_isize), 0.0);
            assert_eq!(
                tauhaulity_sha256(one_byte.as_ptr(), over_isize, out.as_mut_ptr()),
                -1
            );
            assert_eq!(
                tauhaulity_sha512(one_byte.as_ptr(), over_isize, out.as_mut_ptr()),
                -1
            );
            assert_eq!(
                tauhaulity_gf128_tag(
                    key.as_ptr(),
                    one_byte.as_ptr(),
                    over_isize,
                    std::ptr::null(),
                    0,
                    out.as_mut_ptr()
                ),
                -1
            );
            assert_eq!(tauhaulity_secure_zero(out.as_mut_ptr(), over_isize), -1);
        }
    }
}
