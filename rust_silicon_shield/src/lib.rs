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
//! | `tauhaulity_aes256_gcm_seal` | `(key32, nonce12, pt, pt_len, aad, aad_len, out, out_cap, out_len) -> c_int` | Constant-time AES-256-GCM seal |
//! | `tauhaulity_aes256_gcm_open` | `(key32, nonce12, ct, ct_len, aad, aad_len, out, out_cap, out_len) -> c_int` | Constant-time AES-256-GCM open |
//! | `tauhaulity_x25519_public_key` | `(secret32, out_pk32) -> c_int` | RFC 7748 X25519 public key |
//! | `tauhaulity_x25519_shared_secret` | `(secret32, peer_pk32, out_ss32) -> c_int` | RFC 7748 X25519 ECDH (rejects low-order) |
//! | `tauhaulity_ed25519_public_key` | `(seed32, out_pk32) -> c_int` | RFC 8032 Ed25519 public key |
//! | `tauhaulity_ed25519_sign` | `(seed32, msg, msg_len, out_sig64) -> c_int` | RFC 8032 Ed25519 sign |
//! | `tauhaulity_ed25519_verify` | `(pk32, msg, msg_len, sig64) -> c_int` | RFC 8032 Ed25519 verify (0 valid, -5 invalid) |
//! | `tauhaulity_mlkem1024_keygen` | `(d32, z32, out_ek1568, out_dk3168) -> c_int` | FIPS 203 ML-KEM-1024 KeyGen_internal |
//! | `tauhaulity_mlkem1024_encaps` | `(ek1568, m32, out_ct1568, out_ss32) -> c_int` | FIPS 203 ML-KEM-1024 Encaps_internal |
//! | `tauhaulity_mlkem1024_decaps` | `(dk3168, ct1568, out_ss32) -> c_int` | FIPS 203 ML-KEM-1024 Decaps_internal |
//! | `tauhaulity_mldsa87_keygen` | `(xi32, out_pk2592, out_sk4896) -> c_int` | FIPS 204 ML-DSA-87 KeyGen_internal |
//! | `tauhaulity_mldsa87_sign` | `(sk4896, msg, msg_len, rnd32, out_sig4627) -> c_int` | FIPS 204 ML-DSA-87 Sign_internal |
//! | `tauhaulity_mldsa87_verify` | `(pk2592, msg, msg_len, sig4627) -> c_int` | FIPS 204 ML-DSA-87 Verify_internal |
//! | `tauhaulity_slhdsa_sha2_128s_keygen` | `(sk_seed16, sk_prf16, pk_seed16, out_pk32, out_sk64) -> c_int` | FIPS 205 SLH-DSA-SHA2-128s KeyGen |
//! | `tauhaulity_slhdsa_sha2_128s_sign` | `(sk64, msg, msg_len, opt_rand16, out_sig7856) -> c_int` | FIPS 205 SLH-DSA-SHA2-128s Sign |
//! | `tauhaulity_slhdsa_sha2_128s_verify` | `(pk32, msg, msg_len, sig7856) -> c_int` | FIPS 205 SLH-DSA-SHA2-128s Verify |
//! | `tauhaulity_dudect_ct_eq_tstat` | `(iterations: usize) -> f64` | Dudect Welch's t-stat for `ct_eq_16` |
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
pub mod triage;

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
        || (aad_len as u64) > gf128::MAX_GCM_AAD_LEN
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

/// Triage one buffer in a single pass and write the summary into `out`.
///
/// # Safety
///
/// `data` must point to at least `len` readable bytes, or be null. `out` must
/// point to a writable [`triage::TriageSummary`], or be null. Returns 0 on
/// success, -1 on a null output pointer or an oversized length, -2 on panic.
///
/// The caller owns the output buffer; this function never retains the input
/// pointer and never allocates.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_triage_buffer(
    data: *const u8,
    len: usize,
    block_size: usize,
    out: *mut triage::TriageSummary,
) -> c_int {
    if out.is_null() {
        return -1;
    }
    let summary = if data.is_null() || len > MAX_FFI_LEN {
        // A null or oversized input is answered with the empty summary rather
        // than a dereference, matching the neutral-value convention every other
        // export uses so a Python side bug cannot become an access violation.
        if data.is_null() {
            triage::TriageSummary::empty()
        } else {
            return -1;
        }
    } else {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `data` is non-null and `len <= isize::MAX`; the caller
            // guarantees the bytes are readable for that length.
            let bytes = unsafe { slice::from_raw_parts(data, len) };
            triage::triage(bytes, block_size)
        }));
        match outcome {
            Ok(value) => value,
            Err(_) => return -2,
        }
    };
    // SAFETY: `out` is non-null and the caller guarantees it points to a
    // writable TriageSummary of the exact layout this crate defines.
    unsafe {
        out.write(summary);
    }
    0
}

/// Triage one buffer without the SHA-256 digest.
///
/// # Safety
///
/// Same contract as [`tauhaulity_triage_buffer`]. The `digest` field of the
/// written summary is all zeros; every other field is a real measurement.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_triage_buffer_fast(
    data: *const u8,
    len: usize,
    block_size: usize,
    out: *mut triage::TriageSummary,
) -> c_int {
    if out.is_null() {
        return -1;
    }
    let summary = if data.is_null() {
        triage::TriageSummary::empty()
    } else if len > MAX_FFI_LEN {
        return -1;
    } else {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `data` is non-null and `len <= isize::MAX`; the caller
            // guarantees the bytes are readable for that length.
            let bytes = unsafe { slice::from_raw_parts(data, len) };
            triage::triage_without_digest(bytes, block_size)
        }));
        match outcome {
            Ok(value) => value,
            Err(_) => return -2,
        }
    };
    // SAFETY: `out` is non-null and the caller guarantees it points to a
    // writable TriageSummary of the exact layout this crate defines.
    unsafe {
        out.write(summary);
    }
    0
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

/// Seal `pt[..pt_len]` and `aad[..aad_len]` using constant-time AES-256-GCM into `out[..out_cap]`.
///
/// # Safety
///
/// `key` must point to 32 readable bytes, `nonce` to 12 readable bytes, `out` to
/// `out_cap` writable non-overlapping bytes, and `out_len` to a valid writable `usize`.
/// Returns `0` on success, `-1` on null pointer, `-2` on panic, `-3` on length/crypto error,
/// and `-4` when `out_cap < pt_len + 16`.
#[no_mangle]
#[allow(unsafe_code)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tauhaulity_aes256_gcm_seal(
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
    if pt_len > MAX_FFI_LEN
        || aad_len > MAX_FFI_LEN
        || out_cap > MAX_FFI_LEN
        || (pt_len as u64) > circuit::aes256_gcm::MAX_GCM_PLAINTEXT_LEN
        || (aad_len as u64) > circuit::aes256_gcm::MAX_GCM_AAD_LEN
    {
        // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
        unsafe {
            *out_len = 0;
        }
        return -3;
    }
    let required_cap = match pt_len.checked_add(circuit::aes256_gcm::TAG_SIZE) {
        Some(total) if total <= MAX_FFI_LEN => total,
        _ => {
            // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
            unsafe {
                *out_len = 0;
            }
            return -3;
        }
    };
    if out_cap < required_cap {
        // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
        unsafe {
            *out_len = 0;
        }
        return -4;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let mut key_arr = [0u8; 32];
        let mut nonce_arr = [0u8; 12];
        // SAFETY: Caller guarantees `key` points to 32 readable bytes.
        key_arr.copy_from_slice(unsafe { slice::from_raw_parts(key, 32) });
        // SAFETY: Caller guarantees `nonce` points to 12 readable bytes.
        nonce_arr.copy_from_slice(unsafe { slice::from_raw_parts(nonce, 12) });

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
        // SAFETY: `out` is non-null, `required_cap <= out_cap <= isize::MAX`, caller guarantees writability.
        let out_slice = unsafe { slice::from_raw_parts_mut(out, required_cap) };

        let result = circuit::aes256_gcm::aes256_gcm_seal(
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

/// Authenticate and open `ct[..ct_len]` with `aad[..aad_len]` using constant-time AES-256-GCM.
///
/// # Safety
///
/// `key` must point to 32 readable bytes, `nonce` to 12 readable bytes, and `out_len`
/// to a valid writable `usize`. When `ct_len > 16`, `out` must point to `out_cap`
/// writable non-overlapping bytes. Returns `0` on success, `-1` on null pointer,
/// `-2` on panic, `-3` on length/crypto error, `-4` on undersized `out_cap`, and
/// `-5` on authentication tag failure.
#[no_mangle]
#[allow(unsafe_code)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tauhaulity_aes256_gcm_open(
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
        || (ct_len > circuit::aes256_gcm::TAG_SIZE && out.is_null())
    {
        return -1;
    }
    if ct_len > MAX_FFI_LEN
        || aad_len > MAX_FFI_LEN
        || (aad_len as u64) > circuit::aes256_gcm::MAX_GCM_AAD_LEN
        || out_cap > MAX_FFI_LEN
    {
        // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
        unsafe {
            *out_len = 0;
        }
        return -3;
    }
    if ct_len < circuit::aes256_gcm::TAG_SIZE {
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
    let pt_len = ct_len - circuit::aes256_gcm::TAG_SIZE;
    if (pt_len as u64) > circuit::aes256_gcm::MAX_GCM_PLAINTEXT_LEN {
        // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
        unsafe {
            *out_len = 0;
        }
        return -3;
    }
    if pt_len > out_cap {
        // SAFETY: Caller guarantees `out_len` is a valid writable pointer.
        unsafe {
            *out_len = 0;
        }
        return -4;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let mut key_arr = [0u8; 32];
        let mut nonce_arr = [0u8; 12];
        // SAFETY: Caller guarantees `key` points to 32 readable bytes.
        key_arr.copy_from_slice(unsafe { slice::from_raw_parts(key, 32) });
        // SAFETY: Caller guarantees `nonce` points to 12 readable bytes.
        nonce_arr.copy_from_slice(unsafe { slice::from_raw_parts(nonce, 12) });

        // SAFETY: `ct` is non-null (`ct_len >= 16`), `ct_len <= isize::MAX`, caller guarantees readability.
        let ct_slice = unsafe { slice::from_raw_parts(ct, ct_len) };
        let aad_slice = if aad_len == 0 {
            &[]
        } else {
            // SAFETY: `aad` is non-null, `aad_len <= isize::MAX`, caller guarantees readability.
            unsafe { slice::from_raw_parts(aad, aad_len) }
        };
        let out_slice = if pt_len == 0 {
            &mut []
        } else {
            // SAFETY: `out` is non-null (`ct_len > 16`), `pt_len <= out_cap <= isize::MAX`.
            unsafe { slice::from_raw_parts_mut(out, pt_len) }
        };

        let result = circuit::aes256_gcm::aes256_gcm_open(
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

/// Derive a 32-byte RFC 7748 X25519 public key from `secret[..32]` into `out_pk[..32]`.
///
/// # Safety
///
/// `secret` must point to 32 readable bytes and `out_pk` to 32 writable bytes.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_x25519_public_key(secret: *const u8, out_pk: *mut u8) -> c_int {
    if secret.is_null() || out_pk.is_null() {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut sk = [0u8; 32];
        // SAFETY: Caller guarantees `secret` points to 32 readable bytes.
        sk.copy_from_slice(unsafe { slice::from_raw_parts(secret, 32) });
        let pk = circuit::curve25519::x25519_public_key(&sk);
        circuit::mem_hygiene::volatile_zero(&mut sk);
        // SAFETY: Caller guarantees `out_pk` points to 32 writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(pk.as_ptr(), out_pk, 32) };
    }));
    match outcome {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Compute a 32-byte RFC 7748 X25519 shared secret into `out_ss[..32]`, rejecting low-order points.
///
/// # Safety
///
/// `secret` and `peer_pk` must point to 32 readable bytes; `out_ss` to 32 writable bytes.
/// Returns `0` on success, `-1` on null pointer, `-2` on panic, and `-3` on all-zero low-order output.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_x25519_shared_secret(
    secret: *const u8,
    peer_pk: *const u8,
    out_ss: *mut u8,
) -> c_int {
    if secret.is_null() || peer_pk.is_null() || out_ss.is_null() {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let mut sk = [0u8; 32];
        let mut pk = [0u8; 32];
        // SAFETY: Caller guarantees `secret` and `peer_pk` each point to 32 readable bytes.
        sk.copy_from_slice(unsafe { slice::from_raw_parts(secret, 32) });
        pk.copy_from_slice(unsafe { slice::from_raw_parts(peer_pk, 32) });
        let res = circuit::curve25519::x25519_shared_secret(&sk, &pk);
        circuit::mem_hygiene::volatile_zero(&mut sk);
        match res {
            Ok(mut ss) => {
                // SAFETY: Caller guarantees `out_ss` points to 32 writable bytes.
                unsafe { std::ptr::copy_nonoverlapping(ss.as_ptr(), out_ss, 32) };
                circuit::mem_hygiene::volatile_zero(&mut ss);
                0
            }
            Err(_) => {
                // SAFETY: Caller guarantees `out_ss` points to 32 writable bytes.
                let out_slice = unsafe { slice::from_raw_parts_mut(out_ss, 32) };
                circuit::mem_hygiene::volatile_zero(out_slice);
                -3
            }
        }
    }));
    outcome.unwrap_or(-2)
}

/// Derive a 32-byte RFC 8032 Ed25519 public key from `seed[..32]` into `out_pk[..32]`.
///
/// # Safety
///
/// `seed` must point to 32 readable bytes and `out_pk` to 32 writable bytes.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_ed25519_public_key(seed: *const u8, out_pk: *mut u8) -> c_int {
    if seed.is_null() || out_pk.is_null() {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut seed_arr = [0u8; 32];
        // SAFETY: Caller guarantees `seed` points to 32 readable bytes.
        seed_arr.copy_from_slice(unsafe { slice::from_raw_parts(seed, 32) });
        let pk = circuit::curve25519::ed25519_public_key(&seed_arr);
        circuit::mem_hygiene::volatile_zero(&mut seed_arr);
        // SAFETY: Caller guarantees `out_pk` points to 32 writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(pk.as_ptr(), out_pk, 32) };
    }));
    match outcome {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Sign `msg[..msg_len]` with RFC 8032 Ed25519 using `seed[..32]` into `out_sig[..64]`.
///
/// # Safety
///
/// `seed` must point to 32 readable bytes, `out_sig` to 64 writable bytes, and when
/// `msg_len > 0`, `msg` to `msg_len` readable bytes.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_ed25519_sign(
    seed: *const u8,
    msg: *const u8,
    msg_len: usize,
    out_sig: *mut u8,
) -> c_int {
    if seed.is_null()
        || out_sig.is_null()
        || msg_len > MAX_FFI_LEN
        || (msg_len > 0 && msg.is_null())
    {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut seed_arr = [0u8; 32];
        // SAFETY: Caller guarantees `seed` points to 32 readable bytes.
        seed_arr.copy_from_slice(unsafe { slice::from_raw_parts(seed, 32) });
        let msg_slice = if msg_len == 0 {
            &[]
        } else {
            // SAFETY: `msg` is non-null, `msg_len <= isize::MAX`, caller guarantees readability.
            unsafe { slice::from_raw_parts(msg, msg_len) }
        };
        let sig = circuit::curve25519::ed25519_sign(&seed_arr, msg_slice);
        circuit::mem_hygiene::volatile_zero(&mut seed_arr);
        // SAFETY: Caller guarantees `out_sig` points to 64 writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(sig.as_ptr(), out_sig, 64) };
    }));
    match outcome {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Verify an RFC 8032 Ed25519 signature `sig[..64]` over `msg[..msg_len]` under `pk[..32]`.
///
/// # Safety
///
/// `pk` must point to 32 readable bytes, `sig` to 64 readable bytes, and when `msg_len > 0`,
/// `msg` to `msg_len` readable bytes. Returns `0` when valid, `-5` when invalid, `-1` on null
/// pointer or length exceeding `isize::MAX`, and `-2` on panic.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_ed25519_verify(
    pk: *const u8,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
) -> c_int {
    if pk.is_null() || sig.is_null() || msg_len > MAX_FFI_LEN || (msg_len > 0 && msg.is_null()) {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let mut pk_arr = [0u8; 32];
        let mut sig_arr = [0u8; 64];
        // SAFETY: Caller guarantees `pk` (32B) and `sig` (64B) are readable.
        pk_arr.copy_from_slice(unsafe { slice::from_raw_parts(pk, 32) });
        sig_arr.copy_from_slice(unsafe { slice::from_raw_parts(sig, 64) });
        let msg_slice = if msg_len == 0 {
            &[]
        } else {
            // SAFETY: `msg` is non-null, `msg_len <= isize::MAX`, caller guarantees readability.
            unsafe { slice::from_raw_parts(msg, msg_len) }
        };
        if circuit::curve25519::ed25519_verify(&pk_arr, msg_slice, &sig_arr) {
            0
        } else {
            -5
        }
    }));
    outcome.unwrap_or(-2)
}

/// Generate a FIPS 203 `ML-KEM-1024` keypair (`out_ek[..1568]`, `out_dk[..3168]`) from `d[..32]` and `z[..32]`.
///
/// # Safety
///
/// `d` and `z` must each point to 32 readable bytes; `out_ek` to 1568 writable bytes;
/// `out_dk` to 3168 writable bytes.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_mlkem1024_keygen(
    d: *const u8,
    z: *const u8,
    out_ek: *mut u8,
    out_dk: *mut u8,
) -> c_int {
    if d.is_null() || z.is_null() || out_ek.is_null() || out_dk.is_null() {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut d_arr = [0u8; 32];
        let mut z_arr = [0u8; 32];
        // SAFETY: Caller guarantees `d` and `z` each point to 32 readable bytes.
        d_arr.copy_from_slice(unsafe { slice::from_raw_parts(d, 32) });
        z_arr.copy_from_slice(unsafe { slice::from_raw_parts(z, 32) });
        let (ek, mut dk) = circuit::ml_kem1024::keygen_internal(&d_arr, &z_arr);
        circuit::mem_hygiene::volatile_zero(&mut d_arr);
        circuit::mem_hygiene::volatile_zero(&mut z_arr);
        // SAFETY: Caller guarantees `out_ek` (1568B) and `out_dk` (3168B) are writable.
        unsafe {
            std::ptr::copy_nonoverlapping(ek.as_ptr(), out_ek, circuit::ml_kem1024::EK_SIZE);
            std::ptr::copy_nonoverlapping(dk.as_ptr(), out_dk, circuit::ml_kem1024::DK_SIZE);
        }
        circuit::mem_hygiene::volatile_zero(&mut dk);
    }));
    match outcome {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Encapsulate under FIPS 203 `ML-KEM-1024` (`ek[..1568]`, `m[..32]`) into `out_ct[..1568]` and `out_ss[..32]`.
///
/// # Safety
///
/// `ek` (1568B) and `m` (32B) must be readable; `out_ct` (1568B) and `out_ss` (32B) writable.
/// Returns `0` on success, `-1` on null pointer, `-2` on panic, and `-3` when `ek` fails modulus checks.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_mlkem1024_encaps(
    ek: *const u8,
    m: *const u8,
    out_ct: *mut u8,
    out_ss: *mut u8,
) -> c_int {
    if ek.is_null() || m.is_null() || out_ct.is_null() || out_ss.is_null() {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let mut ek_arr = [0u8; circuit::ml_kem1024::EK_SIZE];
        let mut m_arr = [0u8; 32];
        // SAFETY: Caller guarantees `ek` (1568B) and `m` (32B) are readable.
        ek_arr.copy_from_slice(unsafe { slice::from_raw_parts(ek, circuit::ml_kem1024::EK_SIZE) });
        m_arr.copy_from_slice(unsafe { slice::from_raw_parts(m, 32) });

        let res = circuit::ml_kem1024::encaps_internal(&ek_arr, &m_arr);
        circuit::mem_hygiene::volatile_zero(&mut m_arr);
        match res {
            Ok((ct, mut ss)) => {
                // SAFETY: Caller guarantees `out_ct` (1568B) and `out_ss` (32B) are writable.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        ct.as_ptr(),
                        out_ct,
                        circuit::ml_kem1024::CT_SIZE,
                    );
                    std::ptr::copy_nonoverlapping(
                        ss.as_ptr(),
                        out_ss,
                        circuit::ml_kem1024::SS_SIZE,
                    );
                }
                circuit::mem_hygiene::volatile_zero(&mut ss);
                0
            }
            Err(_) => {
                // SAFETY: Caller guarantees `out_ss` (32B) is writable.
                let ss_slice =
                    unsafe { slice::from_raw_parts_mut(out_ss, circuit::ml_kem1024::SS_SIZE) };
                circuit::mem_hygiene::volatile_zero(ss_slice);
                -3
            }
        }
    }));
    outcome.unwrap_or(-2)
}

/// Decapsulate FIPS 203 `ML-KEM-1024` (`dk[..3168]`, `ct[..1568]`) into `out_ss[..32]`.
///
/// # Safety
///
/// `dk` (3168B) and `ct` (1568B) must be readable; `out_ss` (32B) writable.
/// Returns `0` on success (including implicit rejection), `-1` on null pointer,
/// `-2` on panic, and `-3` when `dk` fails `H(ek)` or modulus validation.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_mlkem1024_decaps(
    dk: *const u8,
    ct: *const u8,
    out_ss: *mut u8,
) -> c_int {
    if dk.is_null() || ct.is_null() || out_ss.is_null() {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let mut dk_arr = [0u8; circuit::ml_kem1024::DK_SIZE];
        let mut ct_arr = [0u8; circuit::ml_kem1024::CT_SIZE];
        // SAFETY: Caller guarantees `dk` (3168B) and `ct` (1568B) are readable.
        dk_arr.copy_from_slice(unsafe { slice::from_raw_parts(dk, circuit::ml_kem1024::DK_SIZE) });
        ct_arr.copy_from_slice(unsafe { slice::from_raw_parts(ct, circuit::ml_kem1024::CT_SIZE) });

        let res = circuit::ml_kem1024::decaps_internal(&dk_arr, &ct_arr);
        circuit::mem_hygiene::volatile_zero(&mut dk_arr);
        match res {
            Ok(mut ss) => {
                // SAFETY: Caller guarantees `out_ss` (32B) is writable.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        ss.as_ptr(),
                        out_ss,
                        circuit::ml_kem1024::SS_SIZE,
                    );
                }
                circuit::mem_hygiene::volatile_zero(&mut ss);
                0
            }
            Err(_) => {
                // SAFETY: Caller guarantees `out_ss` (32B) is writable.
                let ss_slice =
                    unsafe { slice::from_raw_parts_mut(out_ss, circuit::ml_kem1024::SS_SIZE) };
                circuit::mem_hygiene::volatile_zero(ss_slice);
                -3
            }
        }
    }));
    outcome.unwrap_or(-2)
}

/// Generate a FIPS 204 `ML-DSA-87` keypair (`out_pk[..2592]`, `out_sk[..4896]`) from `xi[..32]`.
///
/// # Safety
///
/// `xi` (32B) must be readable; `out_pk` (2592B) and `out_sk` (4896B) must be writable.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_mldsa87_keygen(
    xi: *const u8,
    out_pk: *mut u8,
    out_sk: *mut u8,
) -> c_int {
    if xi.is_null() || out_pk.is_null() || out_sk.is_null() {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut xi_arr = [0u8; 32];
        // SAFETY: Caller guarantees `xi` points to 32 readable bytes.
        xi_arr.copy_from_slice(unsafe { slice::from_raw_parts(xi, 32) });
        let (pk, mut sk) = circuit::ml_dsa87::keygen_internal(&xi_arr);
        circuit::mem_hygiene::volatile_zero(&mut xi_arr);
        // SAFETY: Caller guarantees `out_pk` (2592B) and `out_sk` (4896B) are writable.
        unsafe {
            std::ptr::copy_nonoverlapping(pk.as_ptr(), out_pk, circuit::ml_dsa87::PK_SIZE);
            std::ptr::copy_nonoverlapping(sk.as_ptr(), out_sk, circuit::ml_dsa87::SK_SIZE);
        }
        circuit::mem_hygiene::volatile_zero(&mut sk);
    }));
    match outcome {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Sign `msg[..msg_len]` with FIPS 204 `ML-DSA-87` (`sk[..4896]`, `rnd[..32]`) into `out_sig[..4627]`.
///
/// # Safety
///
/// `sk` (4896B) and `rnd` (32B) must be readable; `out_sig` (4627B) writable; when
/// `msg_len > 0`, `msg` must point to `msg_len` readable bytes.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_mldsa87_sign(
    sk: *const u8,
    msg: *const u8,
    msg_len: usize,
    rnd: *const u8,
    out_sig: *mut u8,
) -> c_int {
    if sk.is_null()
        || rnd.is_null()
        || out_sig.is_null()
        || msg_len > MAX_FFI_LEN
        || (msg_len > 0 && msg.is_null())
    {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let mut sk_arr = [0u8; circuit::ml_dsa87::SK_SIZE];
        let mut rnd_arr = [0u8; 32];
        // SAFETY: Caller guarantees `sk` (4896B) and `rnd` (32B) are readable.
        sk_arr.copy_from_slice(unsafe { slice::from_raw_parts(sk, circuit::ml_dsa87::SK_SIZE) });
        rnd_arr.copy_from_slice(unsafe { slice::from_raw_parts(rnd, 32) });
        let msg_slice = if msg_len == 0 {
            &[]
        } else {
            // SAFETY: `msg` is non-null, `msg_len <= isize::MAX`, caller guarantees readability.
            unsafe { slice::from_raw_parts(msg, msg_len) }
        };

        let res = circuit::ml_dsa87::sign_internal(&sk_arr, msg_slice, &rnd_arr);
        circuit::mem_hygiene::volatile_zero(&mut sk_arr);
        circuit::mem_hygiene::volatile_zero(&mut rnd_arr);

        match res {
            Ok(sig) => {
                // SAFETY: Caller guarantees `out_sig` (4627B) is writable.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        sig.as_ptr(),
                        out_sig,
                        circuit::ml_dsa87::SIG_SIZE,
                    );
                }
                0
            }
            Err(_) => -3,
        }
    }));
    outcome.unwrap_or(-2)
}

/// Verify a FIPS 204 `ML-DSA-87` signature `sig[..4627]` over `msg[..msg_len]` under `pk[..2592]`.
///
/// # Safety
///
/// `pk` (2592B) and `sig` (4627B) must be readable; when `msg_len > 0`, `msg` must point to
/// `msg_len` readable bytes. Returns `0` when valid, `-5` when invalid, `-1` on null pointer
/// or length exceeding `isize::MAX`, and `-2` on panic.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_mldsa87_verify(
    pk: *const u8,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
) -> c_int {
    if pk.is_null() || sig.is_null() || msg_len > MAX_FFI_LEN || (msg_len > 0 && msg.is_null()) {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let mut pk_arr = [0u8; circuit::ml_dsa87::PK_SIZE];
        let mut sig_arr = [0u8; circuit::ml_dsa87::SIG_SIZE];
        // SAFETY: Caller guarantees `pk` (2592B) and `sig` (4627B) are readable.
        pk_arr.copy_from_slice(unsafe { slice::from_raw_parts(pk, circuit::ml_dsa87::PK_SIZE) });
        sig_arr.copy_from_slice(unsafe { slice::from_raw_parts(sig, circuit::ml_dsa87::SIG_SIZE) });
        let msg_slice = if msg_len == 0 {
            &[]
        } else {
            // SAFETY: `msg` is non-null, `msg_len <= isize::MAX`, caller guarantees readability.
            unsafe { slice::from_raw_parts(msg, msg_len) }
        };
        if circuit::ml_dsa87::verify_internal(&pk_arr, msg_slice, &sig_arr) {
            0
        } else {
            -5
        }
    }));
    outcome.unwrap_or(-2)
}

/// Generate a FIPS 205 `SLH-DSA-SHA2-128s` keypair (`out_pk[..32]`, `out_sk[..64]`).
///
/// # Safety
///
/// `sk_seed`, `sk_prf`, `pk_seed` must each point to 16 readable bytes; `out_pk` (32B) and
/// `out_sk` (64B) must be writable.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_slhdsa_sha2_128s_keygen(
    sk_seed: *const u8,
    sk_prf: *const u8,
    pk_seed: *const u8,
    out_pk: *mut u8,
    out_sk: *mut u8,
) -> c_int {
    if sk_seed.is_null()
        || sk_prf.is_null()
        || pk_seed.is_null()
        || out_pk.is_null()
        || out_sk.is_null()
    {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut s_seed = [0u8; circuit::slh_dsa::N];
        let mut s_prf = [0u8; circuit::slh_dsa::N];
        let mut p_seed = [0u8; circuit::slh_dsa::N];
        // SAFETY: Caller guarantees each seed pointer has 16 readable bytes.
        s_seed.copy_from_slice(unsafe { slice::from_raw_parts(sk_seed, circuit::slh_dsa::N) });
        s_prf.copy_from_slice(unsafe { slice::from_raw_parts(sk_prf, circuit::slh_dsa::N) });
        p_seed.copy_from_slice(unsafe { slice::from_raw_parts(pk_seed, circuit::slh_dsa::N) });

        let (pk, mut sk) = circuit::slh_dsa::keygen_internal(&s_seed, &s_prf, &p_seed);
        circuit::mem_hygiene::volatile_zero(&mut s_seed);
        circuit::mem_hygiene::volatile_zero(&mut s_prf);
        // SAFETY: Caller guarantees `out_pk` (32B) and `out_sk` (64B) are writable.
        unsafe {
            std::ptr::copy_nonoverlapping(pk.as_ptr(), out_pk, circuit::slh_dsa::PK_SIZE);
            std::ptr::copy_nonoverlapping(sk.as_ptr(), out_sk, circuit::slh_dsa::SK_SIZE);
        }
        circuit::mem_hygiene::volatile_zero(&mut sk);
    }));
    match outcome {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Sign `msg[..msg_len]` with FIPS 205 `SLH-DSA-SHA2-128s` (`sk[..64]`, `opt_rand[..16]`) into `out_sig[..7856]`.
///
/// # Safety
///
/// `sk` (64B) and `opt_rand` (16B) must be readable; `out_sig` (7856B) writable; when
/// `msg_len > 0`, `msg` must point to `msg_len` readable bytes.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_slhdsa_sha2_128s_sign(
    sk: *const u8,
    msg: *const u8,
    msg_len: usize,
    opt_rand: *const u8,
    out_sig: *mut u8,
) -> c_int {
    if sk.is_null()
        || opt_rand.is_null()
        || out_sig.is_null()
        || msg_len > MAX_FFI_LEN
        || (msg_len > 0 && msg.is_null())
    {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut sk_arr = [0u8; circuit::slh_dsa::SK_SIZE];
        let mut opt_arr = [0u8; circuit::slh_dsa::N];
        // SAFETY: Caller guarantees `sk` (64B) and `opt_rand` (16B) are readable.
        sk_arr.copy_from_slice(unsafe { slice::from_raw_parts(sk, circuit::slh_dsa::SK_SIZE) });
        opt_arr.copy_from_slice(unsafe { slice::from_raw_parts(opt_rand, circuit::slh_dsa::N) });
        let msg_slice = if msg_len == 0 {
            &[]
        } else {
            // SAFETY: `msg` is non-null, `msg_len <= isize::MAX`, caller guarantees readability.
            unsafe { slice::from_raw_parts(msg, msg_len) }
        };

        let sig = circuit::slh_dsa::sign_internal(&sk_arr, msg_slice, &opt_arr);
        circuit::mem_hygiene::volatile_zero(&mut sk_arr);
        circuit::mem_hygiene::volatile_zero(&mut opt_arr);
        // SAFETY: Caller guarantees `out_sig` (7856B) is writable.
        unsafe {
            std::ptr::copy_nonoverlapping(sig.as_ptr(), out_sig, circuit::slh_dsa::SIG_SIZE);
        }
    }));
    match outcome {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Verify a FIPS 205 `SLH-DSA-SHA2-128s` signature `sig[..7856]` over `msg[..msg_len]` under `pk[..32]`.
///
/// # Safety
///
/// `pk` (32B) and `sig` (7856B) must be readable; when `msg_len > 0`, `msg` must point to
/// `msg_len` readable bytes. Returns `0` when valid, `-5` when invalid, `-1` on null pointer
/// or length exceeding `isize::MAX`, and `-2` on panic.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn tauhaulity_slhdsa_sha2_128s_verify(
    pk: *const u8,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
) -> c_int {
    if pk.is_null() || sig.is_null() || msg_len > MAX_FFI_LEN || (msg_len > 0 && msg.is_null()) {
        return -1;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let mut pk_arr = [0u8; circuit::slh_dsa::PK_SIZE];
        let mut sig_arr = [0u8; circuit::slh_dsa::SIG_SIZE];
        // SAFETY: Caller guarantees `pk` (32B) and `sig` (7856B) are readable.
        pk_arr.copy_from_slice(unsafe { slice::from_raw_parts(pk, circuit::slh_dsa::PK_SIZE) });
        sig_arr.copy_from_slice(unsafe { slice::from_raw_parts(sig, circuit::slh_dsa::SIG_SIZE) });
        let msg_slice = if msg_len == 0 {
            &[]
        } else {
            // SAFETY: `msg` is non-null, `msg_len <= isize::MAX`, caller guarantees readability.
            unsafe { slice::from_raw_parts(msg, msg_len) }
        };
        if circuit::slh_dsa::verify(&pk_arr, msg_slice, &sig_arr) {
            0
        } else {
            -5
        }
    }));
    outcome.unwrap_or(-2)
}

/// Execute the `dudect` Welch's t-test audit over `ct_eq_16` for `iterations` samples per class.
///
/// Bounds `iterations` to `[4, 1_000_000]` to prevent untrusted callers from triggering
/// unbounded allocation; out-of-range counts return `0.0`.
#[no_mangle]
pub extern "C" fn tauhaulity_dudect_ct_eq_tstat(iterations: usize) -> f64 {
    const MAX_DUDECT_ITERATIONS: usize = 1_000_000;
    if !(4..=MAX_DUDECT_ITERATIONS).contains(&iterations) {
        return 0.0;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        circuit::dudect::run_dudect_ct_eq_audit(iterations)
    }));
    outcome.unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::{
        tauhaulity_aes256_gcm_open, tauhaulity_aes256_gcm_seal, tauhaulity_crc64,
        tauhaulity_disable_core_dumps, tauhaulity_dudect_ct_eq_tstat,
        tauhaulity_ed25519_public_key, tauhaulity_ed25519_sign, tauhaulity_ed25519_verify,
        tauhaulity_gf128_tag, tauhaulity_hkdf_sha512, tauhaulity_mldsa87_keygen,
        tauhaulity_mldsa87_sign, tauhaulity_mldsa87_verify, tauhaulity_mlkem1024_decaps,
        tauhaulity_mlkem1024_encaps, tauhaulity_mlkem1024_keygen, tauhaulity_qpc,
        tauhaulity_secure_zero, tauhaulity_sha256, tauhaulity_sha512, tauhaulity_shannon,
        tauhaulity_slhdsa_sha2_128s_keygen, tauhaulity_slhdsa_sha2_128s_sign,
        tauhaulity_slhdsa_sha2_128s_verify, tauhaulity_version, tauhaulity_x25519_public_key,
        tauhaulity_x25519_shared_secret, tauhaulity_xchacha20_poly1305_open,
        tauhaulity_xchacha20_poly1305_seal, VERSION,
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

            // Phase 3 C-ABI null and overflow guards must fail cleanly before slicing.
            let nonce12 = [0x33u8; 12];
            out_len = 99;
            assert!(
                tauhaulity_aes256_gcm_seal(
                    key.as_ptr(),
                    nonce12.as_ptr(),
                    one_byte.as_ptr(),
                    usize::MAX - 4,
                    std::ptr::null(),
                    0,
                    out.as_mut_ptr(),
                    out.len(),
                    &mut out_len
                ) < 0
            );
            assert_eq!(out_len, 0);
            out_len = 88;
            assert!(
                tauhaulity_aes256_gcm_open(
                    key.as_ptr(),
                    nonce12.as_ptr(),
                    one_byte.as_ptr(),
                    over_isize,
                    std::ptr::null(),
                    0,
                    out.as_mut_ptr(),
                    out.len(),
                    &mut out_len
                ) < 0
            );
            assert_eq!(out_len, 0);
            #[cfg(target_pointer_width = "64")]
            {
                let over_gcm_aad = (crate::gf128::MAX_GCM_AAD_LEN + 1) as usize;
                out_len = 77;
                assert_eq!(
                    tauhaulity_aes256_gcm_seal(
                        key.as_ptr(),
                        nonce12.as_ptr(),
                        one_byte.as_ptr(),
                        1,
                        one_byte.as_ptr(),
                        over_gcm_aad,
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len
                    ),
                    -3
                );
                assert_eq!(out_len, 0);
                out_len = 66;
                assert_eq!(
                    tauhaulity_aes256_gcm_open(
                        key.as_ptr(),
                        nonce12.as_ptr(),
                        out.as_ptr(),
                        16,
                        one_byte.as_ptr(),
                        over_gcm_aad,
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len
                    ),
                    -3
                );
                assert_eq!(out_len, 0);
                assert_eq!(
                    tauhaulity_gf128_tag(
                        key.as_ptr(),
                        one_byte.as_ptr(),
                        over_gcm_aad,
                        std::ptr::null(),
                        0,
                        out.as_mut_ptr()
                    ),
                    -1
                );
            }
            assert_eq!(
                tauhaulity_x25519_public_key(std::ptr::null(), out.as_mut_ptr()),
                -1
            );
            assert_eq!(
                tauhaulity_x25519_shared_secret(key.as_ptr(), std::ptr::null(), out.as_mut_ptr()),
                -1
            );
            assert_eq!(
                tauhaulity_ed25519_public_key(std::ptr::null(), out.as_mut_ptr()),
                -1
            );
            assert_eq!(
                tauhaulity_ed25519_sign(
                    key.as_ptr(),
                    one_byte.as_ptr(),
                    over_isize,
                    out.as_mut_ptr()
                ),
                -1
            );
            assert_eq!(
                tauhaulity_ed25519_verify(
                    key.as_ptr(),
                    one_byte.as_ptr(),
                    over_isize,
                    out.as_ptr()
                ),
                -1
            );
            assert_eq!(
                tauhaulity_mlkem1024_keygen(
                    std::ptr::null(),
                    key.as_ptr(),
                    out.as_mut_ptr(),
                    out.as_mut_ptr()
                ),
                -1
            );
            assert_eq!(
                tauhaulity_mlkem1024_encaps(
                    std::ptr::null(),
                    key.as_ptr(),
                    out.as_mut_ptr(),
                    out.as_mut_ptr()
                ),
                -1
            );
            assert_eq!(
                tauhaulity_mlkem1024_decaps(std::ptr::null(), key.as_ptr(), out.as_mut_ptr()),
                -1
            );
            assert_eq!(
                tauhaulity_mldsa87_keygen(std::ptr::null(), out.as_mut_ptr(), out.as_mut_ptr()),
                -1
            );
            assert_eq!(
                tauhaulity_mldsa87_sign(
                    key.as_ptr(),
                    one_byte.as_ptr(),
                    over_isize,
                    key.as_ptr(),
                    out.as_mut_ptr()
                ),
                -1
            );
            assert_eq!(
                tauhaulity_mldsa87_verify(
                    key.as_ptr(),
                    one_byte.as_ptr(),
                    over_isize,
                    out.as_ptr()
                ),
                -1
            );
            assert_eq!(
                tauhaulity_slhdsa_sha2_128s_keygen(
                    std::ptr::null(),
                    key.as_ptr(),
                    key.as_ptr(),
                    out.as_mut_ptr(),
                    out.as_mut_ptr()
                ),
                -1
            );
            assert_eq!(
                tauhaulity_slhdsa_sha2_128s_sign(
                    key.as_ptr(),
                    one_byte.as_ptr(),
                    over_isize,
                    key.as_ptr(),
                    out.as_mut_ptr()
                ),
                -1
            );
            assert_eq!(
                tauhaulity_slhdsa_sha2_128s_verify(
                    key.as_ptr(),
                    one_byte.as_ptr(),
                    over_isize,
                    out.as_ptr()
                ),
                -1
            );
            assert_eq!(tauhaulity_dudect_ct_eq_tstat(over_isize), 0.0);
        }
    }

    #[test]
    fn phase3_ffi_exports_roundtrip_and_reject_tamper() {
        let key = [0x42u8; 32];
        let nonce12 = [0x17u8; 12];
        let msg = b"tauhaulity phase 3 ffi verification";
        let aad = b"phase3-aad";

        let mut sealed = vec![0u8; msg.len() + 16];
        let mut sealed_len: usize = 0;
        let mut opened = vec![0u8; msg.len()];
        let mut opened_len: usize = 0;

        unsafe {
            assert_eq!(
                tauhaulity_aes256_gcm_seal(
                    key.as_ptr(),
                    nonce12.as_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    aad.as_ptr(),
                    aad.len(),
                    sealed.as_mut_ptr(),
                    sealed.len(),
                    &mut sealed_len
                ),
                0
            );
            assert_eq!(sealed_len, msg.len() + 16);
            assert_eq!(
                tauhaulity_aes256_gcm_open(
                    key.as_ptr(),
                    nonce12.as_ptr(),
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
            assert_eq!(opened_len, msg.len());
            assert_eq!(opened.as_slice(), msg);

            sealed[0] ^= 0x01;
            assert_eq!(
                tauhaulity_aes256_gcm_open(
                    key.as_ptr(),
                    nonce12.as_ptr(),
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
            assert!(opened.iter().all(|&b| b == 0));

            // Dudect FFI smoke check.
            #[cfg(miri)]
            let dudect_iters = 16usize;
            #[cfg(not(miri))]
            let dudect_iters = 64usize;
            let t = tauhaulity_dudect_ct_eq_tstat(dudect_iters);
            assert!(t.is_finite());

            // Heavy Curve25519 and PQC FFI roundtrips (already covered by unit tests + null/bounds
            // FFI checks above; skipped under Miri to keep CI well under 2 minutes).
            #[cfg(not(miri))]
            {
                // X25519 FFI roundtrip + low-order rejection.
                let alice_sk = [0x11u8; 32];
                let bob_sk = [0x22u8; 32];
                let mut alice_pk = [0u8; 32];
                let mut bob_pk = [0u8; 32];
                let mut ss_a = [0u8; 32];
                let mut ss_b = [0u8; 32];
                assert_eq!(
                    tauhaulity_x25519_public_key(alice_sk.as_ptr(), alice_pk.as_mut_ptr()),
                    0
                );
                assert_eq!(
                    tauhaulity_x25519_public_key(bob_sk.as_ptr(), bob_pk.as_mut_ptr()),
                    0
                );
                assert_eq!(
                    tauhaulity_x25519_shared_secret(
                        alice_sk.as_ptr(),
                        bob_pk.as_ptr(),
                        ss_a.as_mut_ptr()
                    ),
                    0
                );
                assert_eq!(
                    tauhaulity_x25519_shared_secret(
                        bob_sk.as_ptr(),
                        alice_pk.as_ptr(),
                        ss_b.as_mut_ptr()
                    ),
                    0
                );
                assert_eq!(ss_a, ss_b);
                let zeros = [0u8; 32];
                assert_eq!(
                    tauhaulity_x25519_shared_secret(
                        alice_sk.as_ptr(),
                        zeros.as_ptr(),
                        ss_a.as_mut_ptr()
                    ),
                    -3
                );

                // Ed25519 FFI roundtrip + tamper rejection.
                let seed = [0x33u8; 32];
                let mut ed_pk = [0u8; 32];
                let mut ed_sig = [0u8; 64];
                assert_eq!(
                    tauhaulity_ed25519_public_key(seed.as_ptr(), ed_pk.as_mut_ptr()),
                    0
                );
                assert_eq!(
                    tauhaulity_ed25519_sign(
                        seed.as_ptr(),
                        msg.as_ptr(),
                        msg.len(),
                        ed_sig.as_mut_ptr()
                    ),
                    0
                );
                assert_eq!(
                    tauhaulity_ed25519_verify(
                        ed_pk.as_ptr(),
                        msg.as_ptr(),
                        msg.len(),
                        ed_sig.as_ptr()
                    ),
                    0
                );
                ed_sig[0] ^= 0x01;
                assert_eq!(
                    tauhaulity_ed25519_verify(
                        ed_pk.as_ptr(),
                        msg.as_ptr(),
                        msg.len(),
                        ed_sig.as_ptr()
                    ),
                    -5
                );

                // ML-KEM-1024 FFI roundtrip.
                let d = [0x55u8; 32];
                let z = [0x66u8; 32];
                let m = [0x77u8; 32];
                let mut ek = [0u8; crate::circuit::ml_kem1024::EK_SIZE];
                let mut dk = [0u8; crate::circuit::ml_kem1024::DK_SIZE];
                let mut ct = [0u8; crate::circuit::ml_kem1024::CT_SIZE];
                let mut ss_enc = [0u8; 32];
                let mut ss_dec = [0u8; 32];
                assert_eq!(
                    tauhaulity_mlkem1024_keygen(
                        d.as_ptr(),
                        z.as_ptr(),
                        ek.as_mut_ptr(),
                        dk.as_mut_ptr()
                    ),
                    0
                );
                assert_eq!(
                    tauhaulity_mlkem1024_encaps(
                        ek.as_ptr(),
                        m.as_ptr(),
                        ct.as_mut_ptr(),
                        ss_enc.as_mut_ptr()
                    ),
                    0
                );
                assert_eq!(
                    tauhaulity_mlkem1024_decaps(dk.as_ptr(), ct.as_ptr(), ss_dec.as_mut_ptr()),
                    0
                );
                assert_eq!(ss_enc, ss_dec);

                // ML-DSA-87 FFI roundtrip.
                let xi = [0x88u8; 32];
                let rnd = [0x99u8; 32];
                let mut pk = vec![0u8; crate::circuit::ml_dsa87::PK_SIZE];
                let mut sk = vec![0u8; crate::circuit::ml_dsa87::SK_SIZE];
                let mut sig = vec![0u8; crate::circuit::ml_dsa87::SIG_SIZE];
                assert_eq!(
                    tauhaulity_mldsa87_keygen(xi.as_ptr(), pk.as_mut_ptr(), sk.as_mut_ptr()),
                    0
                );
                assert_eq!(
                    tauhaulity_mldsa87_sign(
                        sk.as_ptr(),
                        msg.as_ptr(),
                        msg.len(),
                        rnd.as_ptr(),
                        sig.as_mut_ptr()
                    ),
                    0
                );
                assert_eq!(
                    tauhaulity_mldsa87_verify(pk.as_ptr(), msg.as_ptr(), msg.len(), sig.as_ptr()),
                    0
                );
                sig[0] ^= 0x01;
                assert_eq!(
                    tauhaulity_mldsa87_verify(pk.as_ptr(), msg.as_ptr(), msg.len(), sig.as_ptr()),
                    -5
                );
            }
        }
    }
}
