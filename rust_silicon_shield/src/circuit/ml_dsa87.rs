//! Pure zero-crate FIPS 204 `ML-DSA-87` post-quantum digital signature algorithm.
//!
//! Parameters (FIPS 204 Table 1 & Table 2, Security Category 5):
//! - `n = 256`, `q = 8380417`, `d = 13`, `tau = 60`, `lambda = 256`
//! - `k = 8`, `l = 7`, `eta = 2`, `gamma1 = 2^19 = 524288`, `gamma2 = (q - 1) / 32 = 261888`
//! - `beta = 120`, `omega = 75`, `c_tilde = 64` bytes
//! - `PK_SIZE = 2592`, `SK_SIZE = 4896`, `SIG_SIZE = 4627`
//!
//! Design invariants:
//! - Exact FIPS 204 domain separation (`xi || [8, 7]` in KeyGen, `tr = H(pk, 64)`,
//!   pure ML-DSA empty-context message framing `M' = 0x00 || 0x00 || M`).
//! - Constant-time Barrett reduction modulo `q = 8380417` for NTT arithmetic.
//! - Strict hint decoding per FIPS 204 Algorithm 21 (monotonic indices, bounded
//!   count `<= omega`, zeroed unused padding bytes) and strict `||z||_inf < gamma1 - beta`.
//! - Volatile zeroization of all secret vectors (`s1, s2, t0, y, K, rho_prime, rho_pp`).

use crate::circuit::keccak::{Shake128, Shake256};
use crate::circuit::mem_hygiene::{volatile_zero, volatile_zero_u32};
use crate::circuit::CircuitError;

/// Polynomial ring dimension `n`.
const N: usize = 256;
/// Prime modulus `q = 2^23 - 2^13 + 1 = 8380417`.
const Q: u32 = 8_380_417;
/// Signed modulus helper.
const Q_I32: i32 = 8_380_417;
/// Matrix rows `k = 8`.
const K: usize = 8;
/// Matrix columns `l = 7`.
const L: usize = 7;
/// Dropped low bits `d = 13` from `t`.
const D_BITS: usize = 13;
/// Secret coefficient bound `eta = 2`.
const ETA: i32 = 2;
/// Challenge polynomial Hamming weight `tau = 60`.
const TAU: usize = 60;
/// Mask coefficient range `gamma1 = 2^19`.
const GAMMA1: i32 = 1 << 19;
/// Low-order rounding range `gamma2 = (q - 1) / 32`.
const GAMMA2: i32 = (Q_I32 - 1) / 32;
/// `2 * gamma2 = 523776`.
const TWO_GAMMA2: i32 = 2 * GAMMA2;
/// Rejection bound `beta = tau * eta = 120`.
const BETA: i32 = (TAU as i32) * ETA;
/// Maximum total number of 1-bits allowed in the hint vector `h`.
const OMEGA: usize = 75;
/// Challenge hash `c_tilde` byte length (`lambda / 4 = 64` for ML-DSA-87).
const C_TILDE_SIZE: usize = 64;

/// Encoded `ML-DSA-87` public key size in bytes (`32 + 8 * 320`).
pub const PK_SIZE: usize = 2592;
/// Encoded `ML-DSA-87` secret key size in bytes (`32 + 32 + 64 + 7*96 + 8*96 + 8*416`).
pub const SK_SIZE: usize = 4896;
/// Encoded `ML-DSA-87` signature size in bytes (`64 + 7*640 + 75 + 8`).
pub const SIG_SIZE: usize = 4627;

/// Multiplicative inverse of `256` modulo `q = 8380417` (`256 * 8347681 = 1 mod q`).
const INV_256_MOD_Q: u64 = 8_347_681;

/// Compute `base^exp mod Q` at compile time for exact FIPS 204 twiddle generation.
const fn const_mod_pow(mut base: u64, mut exp: u32) -> u32 {
    let mut acc: u64 = 1;
    let q = Q as u64;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = (acc * base) % q;
        }
        base = (base * base) % q;
        exp >>= 1;
    }
    acc as u32
}

/// 8-bit reversal `BitRev8(x)` per FIPS 204 Section 7.5.
const fn bitrev8(x: usize) -> u32 {
    let mut r = 0u32;
    let mut v = x as u32;
    let mut i = 0;
    while i < 8 {
        r = (r << 1) | (v & 1);
        v >>= 1;
        i += 1;
    }
    r
}

/// Precompute `ZETAS[m] = 1753^(BitRev8(m)) mod 8380417` for `m in 0..256` (FIPS 204 Sec 7.5).
const ZETAS: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut m = 0;
    while m < 256 {
        table[m] = const_mod_pow(1753, bitrev8(m));
        m += 1;
    }
    table
};

/// Polynomial in `Z_q[X]/(X^256 + 1)` with canonical residues in `[0, q)`.
#[derive(Clone, Copy)]
struct Poly([u32; N]);

impl Poly {
    const ZERO: Self = Self([0u32; N]);

    fn zeroize(&mut self) {
        volatile_zero_u32(&mut self.0);
    }
}

#[inline(always)]
fn mod_add(a: u32, b: u32) -> u32 {
    let sum = a + b;
    let diff = sum.wrapping_sub(Q);
    let mask = 0u32.wrapping_sub(diff >> 31);
    (sum & mask) | (diff & !mask)
}

#[inline(always)]
fn mod_sub(a: u32, b: u32) -> u32 {
    let diff = a.wrapping_sub(b);
    let mask = 0u32.wrapping_sub(diff >> 31);
    diff.wrapping_add(Q & mask)
}

/// Constant-time Barrett reduction modulo `q = 8380417` for `x < q^2`.
#[inline(always)]
fn barrett_reduce_q(x: u64) -> u32 {
    // floor(2^48 / 8380417) = 33_587_228. Error < 1 for all x < q^2.
    const BARRETT_M: u128 = 33_587_228;
    let quot = ((u128::from(x) * BARRETT_M) >> 48) as u64;
    let rem = (x - quot * u64::from(Q)) as u32;
    let diff = rem.wrapping_sub(Q);
    let mask = 0u32.wrapping_sub(diff >> 31);
    (rem & mask) | (diff & !mask)
}

#[inline(always)]
fn mod_mul(a: u32, b: u32) -> u32 {
    barrett_reduce_q(u64::from(a) * u64::from(b))
}

/// Constant-time conversion of a signed integer in `(-q, q)` to canonical `[0, q)`.
#[inline(always)]
fn signed_to_mod_q(x: i32) -> u32 {
    debug_assert!(x > -Q_I32 && x < Q_I32);
    let neg_mask = x >> 31;
    (x + (Q_I32 & neg_mask)) as u32
}

/// Constant-time centered representative `r mod+- q` in `[-(q-1)/2, (q-1)/2]`.
#[inline(always)]
fn center_mod_q(r: u32) -> i32 {
    debug_assert!(r < Q);
    const HALF: u32 = (Q - 1) / 2;
    let gt_half = HALF.wrapping_sub(r) >> 31;
    let mask = 0i32.wrapping_sub(gt_half as i32);
    (r as i32) - (Q_I32 & mask)
}

/// Branchless absolute value for non-`i32::MIN` signed integers.
#[inline(always)]
fn ct_abs_i32(x: i32) -> i32 {
    let sign = x >> 31;
    (x ^ sign).wrapping_sub(sign)
}

/// Constant-time `z mod 5` for `z < 15` without hardware division instructions.
#[inline(always)]
fn mod5_lt15(z: u8) -> i32 {
    debug_assert!(z < 15);
    let zu = u32::from(z);
    let q = (zu * 205) >> 10;
    (zu - q * 5) as i32
}

/// Volatile-zero every polynomial in a slice before drop.
fn zeroize_polys(polys: &mut [Poly]) {
    for p in polys {
        p.zeroize();
    }
}

/// Forward NTT (FIPS 204 Algorithm 41).
fn ntt(w: &mut Poly) {
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < N {
            m += 1;
            let zeta = ZETAS[m];
            for j in start..start + len {
                let t = mod_mul(zeta, w.0[j + len]);
                w.0[j + len] = mod_sub(w.0[j], t);
                w.0[j] = mod_add(w.0[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// Inverse NTT (FIPS 204 Algorithm 42).
fn inv_ntt(w: &mut Poly) {
    let mut m = 256usize;
    let mut len = 1usize;
    while len < N {
        let mut start = 0usize;
        while start < N {
            m -= 1;
            let neg_zeta = Q - ZETAS[m];
            for j in start..start + len {
                let t = w.0[j];
                w.0[j] = mod_add(t, w.0[j + len]);
                let diff = mod_sub(t, w.0[j + len]);
                w.0[j + len] = mod_mul(neg_zeta, diff);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in &mut w.0 {
        *coeff = barrett_reduce_q(u64::from(*coeff) * INV_256_MOD_Q);
    }
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = Poly::ZERO;
    for i in 0..N {
        out.0[i] = mod_add(a.0[i], b.0[i]);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = Poly::ZERO;
    for i in 0..N {
        out.0[i] = mod_sub(a.0[i], b.0[i]);
    }
    out
}

fn poly_neg(a: &Poly) -> Poly {
    let mut out = Poly::ZERO;
    for i in 0..N {
        out.0[i] = mod_sub(0, a.0[i]);
    }
    out
}

fn poly_pointwise_mul(a: &Poly, b: &Poly) -> Poly {
    let mut out = Poly::ZERO;
    for i in 0..N {
        out.0[i] = mod_mul(a.0[i], b.0[i]);
    }
    out
}

/// Constant-time infinity norm of a canonical polynomial (maximum `|center_mod_q(c)|`).
fn poly_inf_norm(a: &Poly) -> i32 {
    let mut max_val = 0i32;
    for &c in &a.0 {
        let abs_c = ct_abs_i32(center_mod_q(c));
        let gt_mask = max_val.wrapping_sub(abs_c) >> 31;
        max_val = (abs_c & gt_mask) | (max_val & !gt_mask);
    }
    max_val
}

/// Constant-time FIPS 204 Algorithm 35 `Power2Round(r)` (`d = 13`).
#[inline]
fn power2round(r: u32) -> (u32, i32) {
    let r0_u = r & ((1u32 << D_BITS) - 1);
    let half = 1u32 << (D_BITS - 1);
    let gt = half.wrapping_sub(r0_u) >> 31;
    let gt_mask = 0i32.wrapping_sub(gt as i32);
    let r0 = (r0_u as i32) - ((1i32 << D_BITS) & gt_mask);
    let r1 = ((r as i32 - r0) >> D_BITS) as u32;
    (r1, r0)
}

/// Constant-time FIPS 204 Algorithm 36 `Decompose(r)` for `gamma2 = (q - 1) / 32 = 261888`.
#[inline(always)]
fn decompose_exact(r: u32) -> (u32, i32) {
    debug_assert!(r < Q);
    // Exact constant-time division by TWO_GAMMA2 = 523_776 for all r in [0, Q):
    // ceil(2^44 / 523_776) = 33_587_233 yields exact floor(r / 523_776) with zero error.
    const RECIP_TWO_GAMMA2: u64 = 33_587_233;
    const TWO_GAMMA2_U32: u32 = TWO_GAMMA2 as u32;
    const GAMMA2_U32: u32 = GAMMA2 as u32;

    let q = ((u64::from(r) * RECIP_TWO_GAMMA2) >> 44) as u32;
    let rem = r - q * TWO_GAMMA2_U32;

    let gt = GAMMA2_U32.wrapping_sub(rem) >> 31;
    let gt_mask = 0i32.wrapping_sub(gt as i32);
    let r0_pre = (rem as i32) - (TWO_GAMMA2 & gt_mask);
    let r1_pre = q + gt;

    // Edge case: r1_pre == 16 iff (r - r0_pre) == Q - 1; bit 4 is 1 iff r1_pre == 16.
    let is_top = r1_pre >> 4;
    let keep_mask = 0u32.wrapping_sub(1 - is_top);
    let r1 = r1_pre & keep_mask;
    let r0 = r0_pre - (is_top as i32);
    (r1, r0)
}

/// FIPS 204 Algorithm 37 `HighBits(r)`.
#[inline]
fn high_bits(r: u32) -> u32 {
    decompose_exact(r).0
}

/// FIPS 204 Algorithm 38 `LowBits(r)`.
#[inline]
fn low_bits(r: u32) -> i32 {
    decompose_exact(r).1
}

/// FIPS 204 Algorithm 39 `MakeHint(z, r)`.
#[inline]
fn make_hint(z: u32, r: u32) -> u8 {
    let r1 = high_bits(r);
    let v1 = high_bits(mod_add(r, z));
    u8::from(r1 != v1)
}

/// FIPS 204 Algorithm 40 `UseHint(h, r)`.
#[inline]
fn use_hint(h: u8, r: u32) -> u32 {
    const M: u32 = 16; // (q - 1) / (2 * gamma2)
    let (r1, r0) = decompose_exact(r);
    if h == 1 {
        if r0 > 0 {
            (r1 + 1) & (M - 1)
        } else {
            (r1 + M - 1) & (M - 1)
        }
    } else {
        r1
    }
}

/// FIPS 204 Algorithm 30 `RejNTTPoly(rho || s || r)` using SHAKE128.
fn sample_ntt_poly(rho: &[u8; 32], col_s: u8, row_r: u8) -> Poly {
    let mut shake = Shake128::new();
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = col_s;
    seed[33] = row_r;
    shake.update(&seed);
    let mut xof = shake.finalize_xof();

    let mut poly = Poly::ZERO;
    let mut idx = 0usize;
    let mut buf = [0u8; 168];
    while idx < N {
        xof.squeeze(&mut buf);
        for chunk in buf.chunks_exact(3) {
            let val = u32::from(chunk[0])
                | (u32::from(chunk[1]) << 8)
                | (u32::from(chunk[2] & 0x7f) << 16);
            if val < Q {
                poly.0[idx] = val;
                idx += 1;
                if idx == N {
                    break;
                }
            }
        }
    }
    poly
}

/// FIPS 204 Algorithm 31 `RejBoundedPoly(rho_prime || u16_le(nonce))` for `eta = 2`.
fn sample_bounded_poly(rho_prime: &[u8; 64], nonce: u16) -> Poly {
    let mut shake = Shake256::new();
    let mut seed = [0u8; 66];
    seed[..64].copy_from_slice(rho_prime);
    seed[64..66].copy_from_slice(&nonce.to_le_bytes());
    shake.update(&seed);
    volatile_zero(&mut seed);
    let mut xof = shake.finalize_xof();

    let mut poly = Poly::ZERO;
    let mut idx = 0usize;
    let mut buf = [0u8; 136];
    while idx < N {
        xof.squeeze(&mut buf);
        for &byte in &buf {
            let z0 = byte & 0x0f;
            let z1 = byte >> 4;
            if z0 < 15 {
                let c = ETA - mod5_lt15(z0);
                poly.0[idx] = signed_to_mod_q(c);
                idx += 1;
                if idx == N {
                    break;
                }
            }
            if z1 < 15 {
                let c = ETA - mod5_lt15(z1);
                poly.0[idx] = signed_to_mod_q(c);
                idx += 1;
                if idx == N {
                    break;
                }
            }
        }
    }
    volatile_zero(&mut buf);
    poly
}

/// FIPS 204 Algorithm 34 `ExpandMask(rho_pp, mu)` for `gamma1 = 2^19`.
fn expand_mask(rho_pp: &[u8; 64], mu: u16) -> Vec<Poly> {
    let mut y = vec![Poly::ZERO; L];
    let mut seed = [0u8; 66];
    seed[..64].copy_from_slice(rho_pp);
    let mut buf = [0u8; 640];

    for (r, slot) in y.iter_mut().enumerate() {
        let nonce = mu.wrapping_add(r as u16);
        seed[64..66].copy_from_slice(&nonce.to_le_bytes());
        let mut shake = Shake256::new();
        shake.update(&seed);
        let mut xof = shake.finalize_xof();
        xof.squeeze(&mut buf);
        *slot = bit_unpack_gamma1(&buf);
    }

    volatile_zero(&mut seed);
    volatile_zero(&mut buf);
    y
}

/// FIPS 204 Algorithm 29 `SampleInBall(c_tilde)` for `tau = 60`.
fn sample_in_ball(c_tilde: &[u8; C_TILDE_SIZE]) -> Poly {
    let mut shake = Shake256::new();
    shake.update(c_tilde);
    let mut xof = shake.finalize_xof();

    let mut sign_bytes = [0u8; 8];
    xof.squeeze(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);

    let mut c = Poly::ZERO;
    let mut byte_buf = [0u8; 1];
    for i in (N - TAU)..N {
        let j = loop {
            xof.squeeze(&mut byte_buf);
            if usize::from(byte_buf[0]) <= i {
                break usize::from(byte_buf[0]);
            }
        };
        c.0[i] = c.0[j];
        c.0[j] = if (signs & 1) == 1 { Q - 1 } else { 1 };
        signs >>= 1;
    }
    c
}

/// Pack 256 unsigned `bits`-bit values little-endian into `32 * bits` bytes.
fn simple_bit_pack(coeffs: &[u32; N], bits: usize, out: &mut [u8]) {
    debug_assert_eq!(out.len(), 32 * bits);
    out.fill(0);
    let mut bit_pos = 0usize;
    let mask = (1u32 << bits) - 1;
    for &c in coeffs {
        let val = c & mask;
        for b in 0..bits {
            let bit = ((val >> b) & 1) as u8;
            out[bit_pos >> 3] |= bit << (bit_pos & 7);
            bit_pos += 1;
        }
    }
}

/// Unpack `32 * bits` bytes little-endian into 256 unsigned `bits`-bit values.
fn simple_bit_unpack(bytes: &[u8], bits: usize) -> [u32; N] {
    debug_assert_eq!(bytes.len(), 32 * bits);
    let mut out = [0u32; N];
    let mut bit_pos = 0usize;
    for slot in &mut out {
        let mut val = 0u32;
        for b in 0..bits {
            let bit = u32::from((bytes[bit_pos >> 3] >> (bit_pos & 7)) & 1);
            val |= bit << b;
            bit_pos += 1;
        }
        *slot = val;
    }
    out
}

/// Pack `s1`/`s2` polynomial with coefficients in `[-2, 2]` (3 bits per coeff -> 96 bytes).
fn bit_pack_eta2(poly: &Poly, out: &mut [u8]) {
    let mut shifted = [0u32; N];
    for i in 0..N {
        shifted[i] = (ETA - center_mod_q(poly.0[i])) as u32;
    }
    simple_bit_pack(&shifted, 3, out);
    volatile_zero_u32(&mut shifted);
}

/// Unpack `s1`/`s2` polynomial (3 bits per coeff -> canonical mod `q`), rejecting values `> 2*eta`.
fn bit_unpack_eta2(bytes: &[u8]) -> Result<Poly, CircuitError> {
    let mut raw = simple_bit_unpack(bytes, 3);
    let mut poly = Poly::ZERO;
    for i in 0..N {
        if raw[i] > (2 * ETA) as u32 {
            volatile_zero_u32(&mut raw);
            poly.zeroize();
            return Err(CircuitError::InvalidSecretKey);
        }
        poly.0[i] = signed_to_mod_q(ETA - (raw[i] as i32));
    }
    volatile_zero_u32(&mut raw);
    Ok(poly)
}

/// Pack `t0` polynomial with coefficients in `[-(2^12 - 1), 2^12]` (13 bits per coeff -> 416 bytes).
fn bit_pack_t0(t0: &[i32; N], out: &mut [u8]) {
    let mut shifted = [0u32; N];
    let bound = 1i32 << (D_BITS - 1);
    for i in 0..N {
        shifted[i] = (bound - t0[i]) as u32;
    }
    simple_bit_pack(&shifted, D_BITS, out);
    volatile_zero_u32(&mut shifted);
}

/// Unpack `t0` polynomial into canonical mod `q` residues.
fn bit_unpack_t0(bytes: &[u8]) -> Poly {
    let mut raw = simple_bit_unpack(bytes, D_BITS);
    let mut poly = Poly::ZERO;
    let bound = 1i32 << (D_BITS - 1);
    for i in 0..N {
        poly.0[i] = signed_to_mod_q(bound - (raw[i] as i32));
    }
    volatile_zero_u32(&mut raw);
    poly
}

/// Pack `z` polynomial with coefficients in `[-(gamma1 - 1), gamma1]` (20 bits -> 640 bytes).
fn bit_pack_gamma1(poly: &Poly, out: &mut [u8]) {
    let mut shifted = [0u32; N];
    for i in 0..N {
        shifted[i] = (GAMMA1 - center_mod_q(poly.0[i])) as u32;
    }
    simple_bit_pack(&shifted, 20, out);
    volatile_zero_u32(&mut shifted);
}

/// Unpack `z` or `y` polynomial (20 bits -> canonical mod `q`).
fn bit_unpack_gamma1(bytes: &[u8]) -> Poly {
    let mut raw = simple_bit_unpack(bytes, 20);
    let mut poly = Poly::ZERO;
    for i in 0..N {
        poly.0[i] = signed_to_mod_q(GAMMA1 - (raw[i] as i32));
    }
    volatile_zero_u32(&mut raw);
    poly
}

/// Encode `w1` (8 polys of 4-bit values -> 1024 bytes).
fn encode_w1(w1: &[[u32; N]]) -> [u8; K * 128] {
    debug_assert_eq!(w1.len(), K);
    let mut out = [0u8; K * 128];
    for (i, poly) in w1.iter().enumerate() {
        simple_bit_pack(poly, 4, &mut out[i * 128..(i + 1) * 128]);
    }
    out
}

/// FIPS 204 Algorithm 20 `HintBitPack(h)`.
fn hint_bit_pack(h: &[[u8; N]], out: &mut [u8; OMEGA + K]) {
    debug_assert_eq!(h.len(), K);
    out.fill(0);
    let mut index = 0usize;
    for (i, poly) in h.iter().enumerate() {
        for (j, &bit) in poly.iter().enumerate() {
            if bit != 0 {
                out[index] = j as u8;
                index += 1;
            }
        }
        out[OMEGA + i] = index as u8;
    }
}

/// FIPS 204 Algorithm 21 `HintBitUnpack(y)` with strict canonical checks.
fn hint_bit_unpack(bytes: &[u8]) -> Option<[[u8; N]; K]> {
    if bytes.len() != OMEGA + K {
        return None;
    }
    let mut h = [[0u8; N]; K];
    let mut index = 0usize;
    for (i, poly) in h.iter_mut().enumerate() {
        let limit = usize::from(bytes[OMEGA + i]);
        if limit < index || limit > OMEGA {
            return None;
        }
        let first = index;
        while index < limit {
            if index > first && bytes[index] <= bytes[index - 1] {
                return None;
            }
            poly[usize::from(bytes[index])] = 1;
            index += 1;
        }
    }
    // Verify all unused padding positions in [index..OMEGA] are strictly zero.
    for &pad in &bytes[index..OMEGA] {
        if pad != 0 {
            return None;
        }
    }
    Some(h)
}

/// Compute `mu = SHAKE256(tr || 0x00 || 0x00 || message, 64)` (FIPS 204 pure ML-DSA empty context).
fn compute_mu(tr: &[u8; 64], message: &[u8]) -> [u8; 64] {
    let mut shake = Shake256::new();
    shake.update(tr);
    shake.update(&[0x00, 0x00]);
    shake.update(message);
    let mut xof = shake.finalize_xof();
    let mut mu = [0u8; 64];
    xof.squeeze(&mut mu);
    mu
}

/// FIPS 204 Algorithm 6 `ML-DSA.KeyGen_internal(xi)` for `ML-DSA-87`.
pub fn keygen_internal(xi: &[u8; 32]) -> ([u8; PK_SIZE], [u8; SK_SIZE]) {
    // Domain separation per FIPS 204 Alg 6 line 1: H(xi || k || l, 128).
    let mut seed_in = [0u8; 34];
    seed_in[..32].copy_from_slice(xi);
    seed_in[32] = K as u8;
    seed_in[33] = L as u8;
    let mut expanded = [0u8; 128];
    let mut shake = Shake256::new();
    shake.update(&seed_in);
    shake.finalize_xof().squeeze(&mut expanded);
    volatile_zero(&mut seed_in);

    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut key_k = [0u8; 32];
    rho.copy_from_slice(&expanded[..32]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    key_k.copy_from_slice(&expanded[96..128]);
    volatile_zero(&mut expanded);

    let mut s1 = [Poly::ZERO; L];
    for (r, slot) in s1.iter_mut().enumerate() {
        *slot = sample_bounded_poly(&rho_prime, r as u16);
    }
    let mut s2 = [Poly::ZERO; K];
    for (r, slot) in s2.iter_mut().enumerate() {
        *slot = sample_bounded_poly(&rho_prime, (L + r) as u16);
    }
    volatile_zero(&mut rho_prime);

    let mut s1_hat = s1;
    for p in &mut s1_hat {
        ntt(p);
    }

    // Compute t = InvNTT(A_hat * s1_hat) + s2 and split via Power2Round.
    let mut pk = [0u8; PK_SIZE];
    pk[..32].copy_from_slice(&rho);
    let mut t0_packed = [0u8; K * 416];

    for i in 0..K {
        let mut acc = Poly::ZERO;
        for (j, s1_poly) in s1_hat.iter().enumerate() {
            let a_ij = sample_ntt_poly(&rho, j as u8, i as u8);
            let prod = poly_pointwise_mul(&a_ij, s1_poly);
            acc = poly_add(&acc, &prod);
        }
        inv_ntt(&mut acc);
        let t_i = poly_add(&acc, &s2[i]);

        let mut t1_i = [0u32; N];
        let mut t0_i = [0i32; N];
        for idx in 0..N {
            let (r1, r0) = power2round(t_i.0[idx]);
            t1_i[idx] = r1;
            t0_i[idx] = r0;
        }
        simple_bit_pack(&t1_i, 10, &mut pk[32 + i * 320..32 + (i + 1) * 320]);
        bit_pack_t0(&t0_i, &mut t0_packed[i * 416..(i + 1) * 416]);
    }

    // tr = SHAKE256(pk, 64)
    let mut tr = [0u8; 64];
    let mut tr_shake = Shake256::new();
    tr_shake.update(&pk);
    tr_shake.finalize_xof().squeeze(&mut tr);

    let mut sk = [0u8; SK_SIZE];
    let mut off = 0usize;
    sk[off..off + 32].copy_from_slice(&rho);
    off += 32;
    sk[off..off + 32].copy_from_slice(&key_k);
    off += 32;
    sk[off..off + 64].copy_from_slice(&tr);
    off += 64;
    for poly in &s1 {
        bit_pack_eta2(poly, &mut sk[off..off + 96]);
        off += 96;
    }
    for poly in &s2 {
        bit_pack_eta2(poly, &mut sk[off..off + 96]);
        off += 96;
    }
    sk[off..off + K * 416].copy_from_slice(&t0_packed);

    volatile_zero(&mut key_k);
    volatile_zero(&mut t0_packed);
    for p in &mut s1 {
        p.zeroize();
    }
    for p in &mut s1_hat {
        p.zeroize();
    }
    for p in &mut s2 {
        p.zeroize();
    }
    (pk, sk)
}

/// FIPS 204 Algorithm 7 `ML-DSA.Sign_internal` with pure ML-DSA empty-context framing (`M' = 0x00 || 0x00 || M`).
pub fn sign_internal(
    sk: &[u8; SK_SIZE],
    message: &[u8],
    rnd: &[u8; 32],
) -> Result<[u8; SIG_SIZE], CircuitError> {
    let mut off = 0usize;
    let mut rho = [0u8; 32];
    let mut key_k = [0u8; 32];
    let mut tr = [0u8; 64];
    rho.copy_from_slice(&sk[off..off + 32]);
    off += 32;
    key_k.copy_from_slice(&sk[off..off + 32]);
    off += 32;
    tr.copy_from_slice(&sk[off..off + 64]);
    off += 64;

    let mut s1_hat = vec![Poly::ZERO; L];
    for slot in &mut s1_hat {
        match bit_unpack_eta2(&sk[off..off + 96]) {
            Ok(poly) => {
                *slot = poly;
                ntt(slot);
                off += 96;
            }
            Err(err) => {
                volatile_zero(&mut key_k);
                zeroize_polys(&mut s1_hat);
                return Err(err);
            }
        }
    }
    let mut s2_hat = vec![Poly::ZERO; K];
    for slot in &mut s2_hat {
        match bit_unpack_eta2(&sk[off..off + 96]) {
            Ok(poly) => {
                *slot = poly;
                ntt(slot);
                off += 96;
            }
            Err(err) => {
                volatile_zero(&mut key_k);
                zeroize_polys(&mut s1_hat);
                zeroize_polys(&mut s2_hat);
                return Err(err);
            }
        }
    }
    let mut t0_hat = vec![Poly::ZERO; K];
    for slot in &mut t0_hat {
        *slot = bit_unpack_t0(&sk[off..off + 416]);
        ntt(slot);
        off += 416;
    }

    // Materialize A_hat on the heap once to avoid re-expanding SHAKE128 across rejection loops.
    let mut a_hat: Vec<Vec<Poly>> = Vec::with_capacity(K);
    for i in 0..K {
        let mut row = vec![Poly::ZERO; L];
        for (j, cell) in row.iter_mut().enumerate() {
            *cell = sample_ntt_poly(&rho, j as u8, i as u8);
        }
        a_hat.push(row);
    }

    let mu = compute_mu(&tr, message);
    let mut rho_pp = [0u8; 64];
    let mut rpp_shake = Shake256::new();
    rpp_shake.update(&key_k);
    rpp_shake.update(rnd);
    rpp_shake.update(&mu);
    rpp_shake.finalize_xof().squeeze(&mut rho_pp);
    volatile_zero(&mut key_k);

    let mut kappa: u16 = 0;
    let max_kappa: u16 = u16::MAX - (L as u16);
    let mut result: Option<[u8; SIG_SIZE]> = None;

    while kappa <= max_kappa {
        let mut y = expand_mask(&rho_pp, kappa);
        kappa = kappa.wrapping_add(L as u16);

        let mut y_hat = y.clone();
        for p in &mut y_hat {
            ntt(p);
        }

        let mut w = vec![Poly::ZERO; K];
        let mut w1 = vec![[0u32; N]; K];
        for i in 0..K {
            let mut acc = Poly::ZERO;
            for j in 0..L {
                let prod = poly_pointwise_mul(&a_hat[i][j], &y_hat[j]);
                acc = poly_add(&acc, &prod);
            }
            inv_ntt(&mut acc);
            w[i] = acc;
            for idx in 0..N {
                w1[i][idx] = high_bits(w[i].0[idx]);
            }
        }
        zeroize_polys(&mut y_hat);

        let w1_encoded = encode_w1(&w1);
        let mut c_tilde = [0u8; C_TILDE_SIZE];
        let mut c_shake = Shake256::new();
        c_shake.update(&mu);
        c_shake.update(&w1_encoded);
        c_shake.finalize_xof().squeeze(&mut c_tilde);

        let mut c_hat = sample_in_ball(&c_tilde);
        ntt(&mut c_hat);

        // Compute z = y + InvNTT(c_hat * s1_hat) and check ||z||_inf < gamma1 - beta.
        let mut z = vec![Poly::ZERO; L];
        let mut rejected = false;
        for j in 0..L {
            let mut cs1 = poly_pointwise_mul(&c_hat, &s1_hat[j]);
            inv_ntt(&mut cs1);
            z[j] = poly_add(&y[j], &cs1);
            cs1.zeroize();
            if poly_inf_norm(&z[j]) >= GAMMA1 - BETA {
                rejected = true;
                break;
            }
        }
        zeroize_polys(&mut y);
        if rejected {
            zeroize_polys(&mut z);
            zeroize_polys(&mut w);
            continue;
        }

        // Compute r0 = LowBits(w - cs2) and check ||r0||_inf < gamma2 - beta.
        let mut w_minus_cs2 = vec![Poly::ZERO; K];
        for i in 0..K {
            let mut cs2 = poly_pointwise_mul(&c_hat, &s2_hat[i]);
            inv_ntt(&mut cs2);
            w_minus_cs2[i] = poly_sub(&w[i], &cs2);
            cs2.zeroize();
            for &coeff in &w_minus_cs2[i].0 {
                if ct_abs_i32(low_bits(coeff)) >= GAMMA2 - BETA {
                    rejected = true;
                    break;
                }
            }
            if rejected {
                break;
            }
        }
        zeroize_polys(&mut w);
        if rejected {
            zeroize_polys(&mut z);
            zeroize_polys(&mut w_minus_cs2);
            continue;
        }

        // Compute ct0, check ||ct0||_inf < gamma2, and build hint h with weight <= omega.
        let mut h = vec![[0u8; N]; K];
        let mut hint_weight = 0usize;
        for i in 0..K {
            let mut ct0 = poly_pointwise_mul(&c_hat, &t0_hat[i]);
            inv_ntt(&mut ct0);
            if poly_inf_norm(&ct0) >= GAMMA2 {
                ct0.zeroize();
                rejected = true;
                break;
            }
            let neg_ct0 = poly_neg(&ct0);
            let w_plus = poly_add(&w_minus_cs2[i], &ct0);
            for idx in 0..N {
                let bit = make_hint(neg_ct0.0[idx], w_plus.0[idx]);
                h[i][idx] = bit;
                hint_weight += usize::from(bit);
            }
            ct0.zeroize();
            if hint_weight > OMEGA {
                rejected = true;
                break;
            }
        }
        zeroize_polys(&mut w_minus_cs2);
        if rejected {
            zeroize_polys(&mut z);
            continue;
        }

        let mut sig = [0u8; SIG_SIZE];
        sig[..C_TILDE_SIZE].copy_from_slice(&c_tilde);
        let mut s_off = C_TILDE_SIZE;
        for poly in &z {
            bit_pack_gamma1(poly, &mut sig[s_off..s_off + 640]);
            s_off += 640;
        }
        let mut hint_bytes = [0u8; OMEGA + K];
        hint_bit_pack(&h, &mut hint_bytes);
        sig[s_off..SIG_SIZE].copy_from_slice(&hint_bytes);

        zeroize_polys(&mut z);
        result = Some(sig);
        break;
    }

    volatile_zero(&mut rho_pp);
    zeroize_polys(&mut s1_hat);
    zeroize_polys(&mut s2_hat);
    zeroize_polys(&mut t0_hat);

    result.ok_or(CircuitError::SigningRejected)
}

/// FIPS 204 Algorithm 8 `ML-DSA.Verify_internal` with pure ML-DSA empty-context framing (`M' = 0x00 || 0x00 || M`).
pub fn verify_internal(pk: &[u8; PK_SIZE], message: &[u8], sig: &[u8; SIG_SIZE]) -> bool {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[..32]);

    let mut c_tilde = [0u8; C_TILDE_SIZE];
    c_tilde.copy_from_slice(&sig[..C_TILDE_SIZE]);

    let mut z = [Poly::ZERO; L];
    for (j, slot) in z.iter_mut().enumerate() {
        let start = C_TILDE_SIZE + j * 640;
        *slot = bit_unpack_gamma1(&sig[start..start + 640]);
        if poly_inf_norm(slot) >= GAMMA1 - BETA {
            return false;
        }
    }

    let Some(h) = hint_bit_unpack(&sig[C_TILDE_SIZE + L * 640..SIG_SIZE]) else {
        return false;
    };

    let mut tr = [0u8; 64];
    let mut tr_shake = Shake256::new();
    tr_shake.update(pk);
    tr_shake.finalize_xof().squeeze(&mut tr);

    let mu = compute_mu(&tr, message);

    let mut c_hat = sample_in_ball(&c_tilde);
    ntt(&mut c_hat);

    for p in &mut z {
        ntt(p);
    }

    let mut w1_prime = [[0u32; N]; K];
    for i in 0..K {
        let mut acc = Poly::ZERO;
        for (j, z_poly) in z.iter().enumerate() {
            let a_ij = sample_ntt_poly(&rho, j as u8, i as u8);
            let prod = poly_pointwise_mul(&a_ij, z_poly);
            acc = poly_add(&acc, &prod);
        }

        let t1_raw = simple_bit_unpack(&pk[32 + i * 320..32 + (i + 1) * 320], 10);
        let mut t1_shifted = Poly::ZERO;
        for idx in 0..N {
            t1_shifted.0[idx] = t1_raw[idx] << D_BITS;
        }
        ntt(&mut t1_shifted);
        let c_t1 = poly_pointwise_mul(&c_hat, &t1_shifted);
        let mut w_approx = poly_sub(&acc, &c_t1);
        inv_ntt(&mut w_approx);

        for idx in 0..N {
            w1_prime[i][idx] = use_hint(h[i][idx], w_approx.0[idx]);
        }
    }

    let w1_encoded = encode_w1(&w1_prime);
    let mut c_tilde_prime = [0u8; C_TILDE_SIZE];
    let mut c_shake = Shake256::new();
    c_shake.update(&mu);
    c_shake.update(&w1_encoded);
    c_shake.finalize_xof().squeeze(&mut c_tilde_prime);

    let mut diff = 0u8;
    for i in 0..C_TILDE_SIZE {
        diff |= c_tilde[i] ^ c_tilde_prime[i];
    }
    core::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::{
        barrett_reduce_q, center_mod_q, decompose_exact, hint_bit_unpack, inv_ntt, mod5_lt15, ntt,
        poly_inf_norm, power2round, signed_to_mod_q, Poly, K, OMEGA, Q,
    };
    #[cfg(not(miri))]
    use super::{
        bit_pack_gamma1, keygen_internal, sign_internal, verify_internal, C_TILDE_SIZE, GAMMA1,
        GAMMA2, L, PK_SIZE, Q_I32, SIG_SIZE, SK_SIZE, TWO_GAMMA2,
    };

    #[test]
    fn ntt_barrett_and_rounding_invariants_hold() {
        // Verify constant-time mod5_lt15 across all z in 0..15.
        for z in 0u8..15 {
            assert_eq!(mod5_lt15(z), i32::from(z % 5));
        }

        // Verify constant-time signed_to_mod_q and center_mod_q across boundary residues.
        for &s in &[
            -(Q as i32 - 1),
            -524_287,
            -2,
            -1,
            0,
            1,
            2,
            524_288,
            Q as i32 - 1,
        ] {
            let u = signed_to_mod_q(s);
            assert_eq!(u, s.rem_euclid(Q as i32) as u32);
        }
        for &r in &[0u32, 1, (Q - 1) / 2, (Q - 1) / 2 + 1, Q - 2, Q - 1] {
            let c = center_mod_q(r);
            let expected = if r > (Q - 1) / 2 {
                (r as i32) - (Q as i32)
            } else {
                r as i32
            };
            assert_eq!(c, expected);
        }
        let mut norm_poly = Poly::ZERO;
        norm_poly.0[0] = Q - 123;
        norm_poly.0[1] = 456;
        norm_poly.0[2] = Q - 789;
        assert_eq!(poly_inf_norm(&norm_poly), 789);

        for &x in &[
            0u32,
            1,
            1753,
            261_888,
            261_889,
            523_775,
            523_776,
            8_118_528,
            8_118_529,
            Q - 2,
            Q - 1,
        ] {
            let (r1, r0) = power2round(x);
            let recomposed = ((r1 as i64) * 8192 + i64::from(r0)).rem_euclid(i64::from(Q)) as u32;
            assert_eq!(recomposed, x);
            assert!((-4095..=4096).contains(&r0));

            let (d1, d0) = decompose_exact(x);
            let d_recomposed =
                ((d1 as i64) * 523_776 + i64::from(d0)).rem_euclid(i64::from(Q)) as u32;
            assert_eq!(d_recomposed, x);
            assert!(d1 < 16);
        }

        // Exhaustively verify constant-time Barrett decompose_exact against exact integer division
        // for every residue r in 0..Q outside Miri.
        #[cfg(not(miri))]
        for r in 0..Q {
            let r0_u = (r % (TWO_GAMMA2 as u32)) as i32;
            let r0 = if r0_u > GAMMA2 {
                r0_u - TWO_GAMMA2
            } else {
                r0_u
            };
            let expected = if (r as i32) - r0 == Q_I32 - 1 {
                (0u32, r0 - 1)
            } else {
                ((((r as i32) - r0) / TWO_GAMMA2) as u32, r0)
            };
            assert_eq!(decompose_exact(r), expected, "decompose mismatch at r={r}");
        }

        for &a in &[0u32, 1, 1753, 4_190_208, Q - 1] {
            for &b in &[0u32, 1, 1753, 4_190_209, Q - 1] {
                let p = u64::from(a) * u64::from(b);
                assert_eq!(barrett_reduce_q(p), (p % u64::from(Q)) as u32);
            }
        }

        let mut poly = Poly::ZERO;
        for (i, slot) in poly.0.iter_mut().enumerate() {
            *slot = ((i as u32) * 31_337 + 12345) % Q;
        }
        let orig = poly;
        ntt(&mut poly);
        inv_ntt(&mut poly);
        assert_eq!(poly.0, orig.0);
    }

    #[test]
    fn hint_unpack_rejects_oversized_and_malformed_encodings() {
        // Count > OMEGA (76 > 75) must be rejected.
        let mut oversized = [0u8; OMEGA + K];
        oversized[OMEGA] = (OMEGA as u8) + 1;
        assert!(hint_bit_unpack(&oversized).is_none());

        // Non-zero trailing padding byte must be rejected.
        let mut dirty_pad = [0u8; OMEGA + K];
        dirty_pad[0] = 5;
        assert!(hint_bit_unpack(&dirty_pad).is_none());

        // Non-increasing indices within a polynomial must be rejected.
        let mut non_mono = [0u8; OMEGA + K];
        non_mono[0] = 10;
        non_mono[1] = 10;
        for slot in &mut non_mono[OMEGA..OMEGA + K] {
            *slot = 2;
        }
        assert!(hint_bit_unpack(&non_mono).is_none());
    }

    #[test]
    #[cfg(not(miri))]
    fn ml_dsa87_keygen_sign_verify_and_adversarial_rejections() {
        let mut xi = [0u8; 32];
        let mut rnd = [0u8; 32];
        for i in 0..32 {
            xi[i] = (i as u8).wrapping_mul(3).wrapping_add(7);
            rnd[i] = (i as u8).wrapping_mul(5).wrapping_add(11);
        }
        let message = b"TAUHAULITY FIPS 204 ML-DSA-87 verification payload";

        let (pk, sk) = keygen_internal(&xi);
        assert_eq!(pk.len(), PK_SIZE);
        assert_eq!(sk.len(), SK_SIZE);

        let sig = sign_internal(&sk, message, &rnd).expect("ML-DSA-87 sign succeeds");
        assert_eq!(sig.len(), SIG_SIZE);
        assert!(verify_internal(&pk, message, &sig));

        // Deterministic signing check.
        let sig_repeat = sign_internal(&sk, message, &rnd).expect("deterministic sign");
        assert_eq!(sig, sig_repeat);

        // Single-bit flip in message rejected.
        let mut bad_msg = message.to_vec();
        bad_msg[0] ^= 0x01;
        assert!(!verify_internal(&pk, &bad_msg, &sig));

        // Single-bit flip in pk rejected.
        let mut bad_pk = pk;
        bad_pk[40] ^= 0x01;
        assert!(!verify_internal(&bad_pk, message, &sig));

        // Single-bit flip in sig rejected.
        let mut bad_sig = sig;
        bad_sig[10] ^= 0x80;
        assert!(!verify_internal(&pk, message, &bad_sig));

        // Oversized ||z||_inf >= gamma1 - beta must be rejected immediately.
        let mut huge_z_sig = sig;
        let mut bad_poly = Poly::ZERO;
        bad_poly.0[0] = (GAMMA1 - 1) as u32;
        bit_pack_gamma1(&bad_poly, &mut huge_z_sig[C_TILDE_SIZE..C_TILDE_SIZE + 640]);
        assert!(!verify_internal(&pk, message, &huge_z_sig));

        // Oversized hint count (> omega) must be rejected immediately.
        let mut bad_hint_sig = sig;
        bad_hint_sig[C_TILDE_SIZE + L * 640 + OMEGA] = (OMEGA as u8) + 1;
        assert!(!verify_internal(&pk, message, &bad_hint_sig));
    }
}
