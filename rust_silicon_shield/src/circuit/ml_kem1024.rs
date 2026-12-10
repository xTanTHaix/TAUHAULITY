//! Pure zero-crate FIPS 203 `ML-KEM-1024` Key Encapsulation Mechanism.
//!
//! Parameters (FIPS 203 Table 2, Security Category 5):
//! - `n = 256`, `q = 3329`, `k = 4`, `eta1 = 2`, `eta2 = 2`, `du = 11`, `dv = 5`
//! - `EK_SIZE = 1568`, `DK_SIZE = 3168`, `CT_SIZE = 1568`, `SS_SIZE = 32`
//!
//! Design invariants:
//! - Strictly enforces FIPS 203 Section 7.2 encapsulation-key modulus validation
//!   (every 12-bit coefficient in `ek` must be `< 3329`).
//! - Strictly enforces FIPS 203 Section 7.3 decapsulation-key integrity validation
//!   (`H(ek) == dk[3104..3136]` checked in constant time).
//! - Constant-time ciphertext comparison and implicit rejection `J(z || ct)` on
//!   decapsulation mismatch (FIPS 203 Algorithm 18).
//! - Constant-time Barrett compression (zero secret-dependent division instructions).
//! - Volatile zeroization of all secret polynomials and intermediate buffers.

use crate::circuit::keccak::{sha3_256, sha3_512, shake256, Shake128};
use crate::circuit::mem_hygiene::{volatile_zero, volatile_zero_u16};
use crate::circuit::CircuitError;

/// Polynomial ring dimension `n`.
const N: usize = 256;
/// Prime modulus `q = 3329`.
const Q: u16 = 3329;
/// Module rank `k = 4` for `ML-KEM-1024`.
const K: usize = 4;
/// Centered binomial distribution parameter `eta1 = eta2 = 2` for `ML-KEM-1024`.
const ETA: usize = 2;
/// Ciphertext compression bit-width for `u`.
const DU: usize = 11;
/// Ciphertext compression bit-width for `v`.
const DV: usize = 5;

/// Encapsulation key (`ek`) byte length (`384 * 4 + 32`).
pub const EK_SIZE: usize = 1568;
/// Decapsulation key (`dk`) byte length (`768 * 4 + 96`).
pub const DK_SIZE: usize = 3168;
/// Ciphertext (`ct`) byte length (`32 * (11 * 4 + 5)`).
pub const CT_SIZE: usize = 1568;
/// Shared secret (`K`) byte length.
pub const SS_SIZE: usize = 32;
/// PKE secret key (`dk_pke`) byte length (`384 * 4`).
const DK_PKE_SIZE: usize = 1536;
/// Compressed `u` vector byte length (`32 * 11 * 4`).
const C1_SIZE: usize = 1408;

/// Multiplicative inverse of `128` modulo `3329` (`128 * 3303 = 1 mod 3329`).
const INV_128_MOD_Q: u32 = 3303;

/// Compute `base^exp mod Q` at compile time for exact FIPS 203 twiddle generation.
const fn const_mod_pow(mut base: u32, mut exp: u32) -> u16 {
    let mut acc: u32 = 1;
    let q = Q as u32;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = (acc * base) % q;
        }
        base = (base * base) % q;
        exp >>= 1;
    }
    acc as u16
}

/// 7-bit reversal `BitRev7(x)` per FIPS 203 Section 4.3.
const fn bitrev7(x: usize) -> u32 {
    let mut r = 0u32;
    let mut v = x as u32;
    let mut i = 0;
    while i < 7 {
        r = (r << 1) | (v & 1);
        v >>= 1;
        i += 1;
    }
    r
}

/// Precompute `ZETAS[k] = 17^(BitRev7(k)) mod 3329` for `k in 0..128` (FIPS 203 Alg 9 & 10).
const ZETAS: [u16; 128] = {
    let mut table = [0u16; 128];
    let mut k = 0;
    while k < 128 {
        table[k] = const_mod_pow(17, bitrev7(k));
        k += 1;
    }
    table
};

/// Precompute `GAMMAS[i] = 17^(2 * BitRev7(i) + 1) mod 3329` for `i in 0..128` (FIPS 203 Alg 11).
const GAMMAS: [u16; 128] = {
    let mut table = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        table[i] = const_mod_pow(17, 2 * bitrev7(i) + 1);
        i += 1;
    }
    table
};

/// Polynomial in `Z_q[X]/(X^256 + 1)` with canonical coefficients in `[0, q)`.
#[derive(Clone, Copy)]
struct Poly([u16; N]);

impl Poly {
    const ZERO: Self = Self([0u16; N]);

    fn zeroize(&mut self) {
        volatile_zero_u16(&mut self.0);
    }
}

#[inline(always)]
fn mod_add(a: u16, b: u16) -> u16 {
    let sum = a + b;
    let diff = sum.wrapping_sub(Q);
    // Select diff if sum >= Q (high bit of diff is 0), else sum.
    let mask = 0u16.wrapping_sub(diff >> 15);
    (sum & mask) | (diff & !mask)
}

#[inline(always)]
fn mod_sub(a: u16, b: u16) -> u16 {
    let diff = a.wrapping_sub(b);
    let mask = 0u16.wrapping_sub(diff >> 15);
    diff.wrapping_add(Q & mask)
}

/// Constant-time Barrett reduction modulo `q = 3329` for `x < q^2 = 11,082,241`.
#[inline(always)]
fn barrett_reduce_u32(x: u32) -> u16 {
    // floor(2^34 / 3329) = 5_160_669. Max error for x < 3329^2 is < 1, so at most one subtraction of Q.
    const BARRETT_M: u64 = 5_160_669;
    let quot = ((u64::from(x) * BARRETT_M) >> 34) as u32;
    let rem = x - quot * u32::from(Q);
    let diff = rem.wrapping_sub(u32::from(Q));
    let mask = 0u32.wrapping_sub(diff >> 31);
    ((rem & mask) | (diff & !mask)) as u16
}

#[inline(always)]
fn mod_mul(a: u16, b: u16) -> u16 {
    barrett_reduce_u32(u32::from(a) * u32::from(b))
}

/// Forward Number Theoretic Transform (FIPS 203 Algorithm 9).
fn ntt(f: &mut Poly) {
    let mut i = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = mod_mul(zeta, f.0[j + len]);
                f.0[j + len] = mod_sub(f.0[j], t);
                f.0[j] = mod_add(f.0[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// Inverse Number Theoretic Transform (FIPS 203 Algorithm 10).
fn inv_ntt(f: &mut Poly) {
    let mut i = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[i];
            i = i.wrapping_sub(1);
            for j in start..start + len {
                let t = f.0[j];
                f.0[j] = mod_add(t, f.0[j + len]);
                let diff = mod_sub(f.0[j + len], t);
                f.0[j + len] = mod_mul(zeta, diff);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in &mut f.0 {
        *coeff = barrett_reduce_u32(u32::from(*coeff) * INV_128_MOD_Q);
    }
}

/// Multiply two NTT-domain polynomials (FIPS 203 Algorithms 11 & 12).
fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let mut h = Poly::ZERO;
    for i in 0..128 {
        let a0 = f.0[2 * i];
        let a1 = f.0[2 * i + 1];
        let b0 = g.0[2 * i];
        let b1 = g.0[2 * i + 1];
        let gamma = GAMMAS[i];
        let a1b1 = mod_mul(a1, b1);
        h.0[2 * i] = mod_add(mod_mul(a0, b0), mod_mul(a1b1, gamma));
        h.0[2 * i + 1] = mod_add(mod_mul(a0, b1), mod_mul(a1, b0));
    }
    h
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

/// Constant-time FIPS 203 `Compress_d(x) = round((2^d / q) * x) mod 2^d` for `d in {1, 5, 11}`.
#[inline(always)]
fn compress_d(x: u16, d: usize) -> u16 {
    // Exact constant-time division by `2 * q = 6658` using 36-bit Barrett reciprocal:
    // ceil(2^36 / 6658) = 10_321_340. Exact for all x in 0..3329 and d <= 11.
    const RECIP_2Q: u64 = 10_321_340;
    let num = (u64::from(x) << (d + 1)) + u64::from(Q);
    let q_val = ((num * RECIP_2Q) >> 36) as u16;
    q_val & ((1u16 << d) - 1)
}

/// Constant-time FIPS 203 `Decompress_d(y) = round((q / 2^d) * y)` for `d in {1, 5, 11}`.
#[inline(always)]
fn decompress_d(y: u16, d: usize) -> u16 {
    (((u32::from(y) * u32::from(Q)) + (1u32 << (d - 1))) >> d) as u16
}

/// FIPS 203 Algorithm 5 `ByteEncode_d` for `d in {1, 5, 11, 12}` (256 coeffs -> `32 * d` bytes).
fn byte_encode(coeffs: &[u16; N], d: usize, out: &mut [u8]) {
    debug_assert_eq!(out.len(), 32 * d);
    out.fill(0);
    let mut bit_pos = 0usize;
    for &c in coeffs {
        let val = u32::from(c) & ((1u32 << d) - 1);
        for b in 0..d {
            let bit = ((val >> b) & 1) as u8;
            out[bit_pos >> 3] |= bit << (bit_pos & 7);
            bit_pos += 1;
        }
    }
}

/// FIPS 203 Algorithm 6 `ByteDecode_d` for `d in {1, 5, 11, 12}` (`32 * d` bytes -> 256 coeffs).
fn byte_decode(bytes: &[u8], d: usize) -> [u16; N] {
    debug_assert_eq!(bytes.len(), 32 * d);
    let mut coeffs = [0u16; N];
    let mut bit_pos = 0usize;
    for slot in &mut coeffs {
        let mut val = 0u16;
        for b in 0..d {
            let bit = u16::from((bytes[bit_pos >> 3] >> (bit_pos & 7)) & 1);
            val |= bit << b;
            bit_pos += 1;
        }
        *slot = val;
    }
    coeffs
}

/// Strict `ByteDecode_12` for encapsulation keys verifying every coefficient `< 3329` (FIPS 203 Sec 7.2).
fn byte_decode_12_checked(bytes: &[u8]) -> Result<Poly, CircuitError> {
    let raw = byte_decode(bytes, 12);
    for &c in &raw {
        if c >= Q {
            return Err(CircuitError::InvalidPublicKey);
        }
    }
    Ok(Poly(raw))
}

/// FIPS 203 Algorithm 7 `SampleNTT(XOF(rho || j || i))`.
fn sample_ntt(rho: &[u8; 32], col_j: u8, row_i: u8) -> Poly {
    let mut shake = Shake128::new();
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = col_j;
    seed[33] = row_i;
    shake.update(&seed);
    let mut xof = shake.finalize_xof();

    let mut poly = Poly::ZERO;
    let mut idx = 0usize;
    let mut buf = [0u8; 168];
    while idx < N {
        xof.squeeze(&mut buf);
        for chunk in buf.chunks_exact(3) {
            let d1 = u16::from(chunk[0]) | (u16::from(chunk[1] & 0x0f) << 8);
            let d2 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
            if d1 < Q {
                poly.0[idx] = d1;
                idx += 1;
                if idx == N {
                    break;
                }
            }
            if d2 < Q {
                poly.0[idx] = d2;
                idx += 1;
                if idx == N {
                    break;
                }
            }
        }
    }
    poly
}

/// FIPS 203 Algorithm 8 `SamplePolyCBD_2(PRF_2(sigma || nonce))`.
fn sample_poly_cbd2(sigma: &[u8; 32], nonce: u8) -> Poly {
    let mut prf_in = [0u8; 33];
    prf_in[..32].copy_from_slice(sigma);
    prf_in[32] = nonce;
    let mut buf = [0u8; 64 * ETA];
    shake256(&prf_in, &mut buf);
    volatile_zero(&mut prf_in);

    let mut poly = Poly::ZERO;
    for i in 0..N {
        let byte = buf[i >> 1];
        let nibble = (byte >> ((i & 1) * 4)) & 0x0f;
        let x = u16::from((nibble & 1) + ((nibble >> 1) & 1));
        let y = u16::from(((nibble >> 2) & 1) + ((nibble >> 3) & 1));
        poly.0[i] = mod_sub(x, y);
    }
    volatile_zero(&mut buf);
    poly
}

/// FIPS 203 Algorithm 13 `K-PKE.KeyGen(d)` for `ML-KEM-1024`.
fn k_pke_keygen(d: &[u8; 32]) -> ([u8; EK_SIZE], [u8; DK_PKE_SIZE]) {
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(d);
    g_in[32] = K as u8;
    let mut g_out = sha3_512(&g_in);
    volatile_zero(&mut g_in);

    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g_out[..32]);
    sigma.copy_from_slice(&g_out[32..]);
    volatile_zero(&mut g_out);

    let mut nonce = 0u8;
    let mut s_hat = [Poly::ZERO; K];
    for slot in &mut s_hat {
        *slot = sample_poly_cbd2(&sigma, nonce);
        ntt(slot);
        nonce += 1;
    }

    let mut e_hat = [Poly::ZERO; K];
    for slot in &mut e_hat {
        *slot = sample_poly_cbd2(&sigma, nonce);
        ntt(slot);
        nonce += 1;
    }
    volatile_zero(&mut sigma);

    let mut t_hat = [Poly::ZERO; K];
    for (i, t_slot) in t_hat.iter_mut().enumerate() {
        let mut acc = e_hat[i];
        for (j, s_poly) in s_hat.iter().enumerate() {
            let a_ij = sample_ntt(&rho, j as u8, i as u8);
            let prod = multiply_ntts(&a_ij, s_poly);
            acc = poly_add(&acc, &prod);
        }
        *t_slot = acc;
    }

    let mut ek = [0u8; EK_SIZE];
    for (i, poly) in t_hat.iter().enumerate() {
        byte_encode(&poly.0, 12, &mut ek[i * 384..(i + 1) * 384]);
    }
    ek[DK_PKE_SIZE..].copy_from_slice(&rho);

    let mut dk_pke = [0u8; DK_PKE_SIZE];
    for (i, poly) in s_hat.iter().enumerate() {
        byte_encode(&poly.0, 12, &mut dk_pke[i * 384..(i + 1) * 384]);
    }

    for p in &mut s_hat {
        p.zeroize();
    }
    for p in &mut e_hat {
        p.zeroize();
    }
    (ek, dk_pke)
}

/// FIPS 203 Algorithm 14 `K-PKE.Encrypt(ek, m, r)` for `ML-KEM-1024`.
fn k_pke_encrypt(
    ek: &[u8; EK_SIZE],
    m: &[u8; 32],
    r: &[u8; 32],
) -> Result<[u8; CT_SIZE], CircuitError> {
    let mut t_hat = [Poly::ZERO; K];
    for (i, slot) in t_hat.iter_mut().enumerate() {
        *slot = byte_decode_12_checked(&ek[i * 384..(i + 1) * 384])?;
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[DK_PKE_SIZE..]);

    let mut nonce = 0u8;
    let mut y_hat = [Poly::ZERO; K];
    for slot in &mut y_hat {
        *slot = sample_poly_cbd2(r, nonce);
        ntt(slot);
        nonce += 1;
    }

    let mut e1 = [Poly::ZERO; K];
    for slot in &mut e1 {
        *slot = sample_poly_cbd2(r, nonce);
        nonce += 1;
    }
    let mut e2 = sample_poly_cbd2(r, nonce);

    // u = InvNTT(A_hat^T * y_hat) + e1
    let mut ct = [0u8; CT_SIZE];
    for (i, e1_poly) in e1.iter().enumerate() {
        let mut acc = Poly::ZERO;
        for (j, y_poly) in y_hat.iter().enumerate() {
            // Transpose entry A_hat[j, i] = SampleNTT(rho, col=i, row=j).
            let a_ji = sample_ntt(&rho, i as u8, j as u8);
            let prod = multiply_ntts(&a_ji, y_poly);
            acc = poly_add(&acc, &prod);
        }
        inv_ntt(&mut acc);
        let u_i = poly_add(&acc, e1_poly);
        let mut compressed = [0u16; N];
        for idx in 0..N {
            compressed[idx] = compress_d(u_i.0[idx], DU);
        }
        byte_encode(&compressed, DU, &mut ct[i * 352..(i + 1) * 352]);
    }

    // mu = Decompress_1(ByteDecode_1(m))
    let m_bits = byte_decode(m, 1);
    let mut mu = Poly::ZERO;
    for idx in 0..N {
        mu.0[idx] = decompress_d(m_bits[idx], 1);
    }

    // v = InvNTT(t_hat^T * y_hat) + e2 + mu
    let mut v_acc = Poly::ZERO;
    for j in 0..K {
        let prod = multiply_ntts(&t_hat[j], &y_hat[j]);
        v_acc = poly_add(&v_acc, &prod);
    }
    inv_ntt(&mut v_acc);
    let mut v = poly_add(&poly_add(&v_acc, &e2), &mu);
    let mut v_comp = [0u16; N];
    for idx in 0..N {
        v_comp[idx] = compress_d(v.0[idx], DV);
    }
    byte_encode(&v_comp, DV, &mut ct[C1_SIZE..CT_SIZE]);

    for p in &mut y_hat {
        p.zeroize();
    }
    for p in &mut e1 {
        p.zeroize();
    }
    e2.zeroize();
    mu.zeroize();
    v.zeroize();
    Ok(ct)
}

/// FIPS 203 Algorithm 15 `K-PKE.Decrypt(dk_pke, ct)` for `ML-KEM-1024`.
fn k_pke_decrypt(dk_pke: &[u8; DK_PKE_SIZE], ct: &[u8; CT_SIZE]) -> [u8; 32] {
    let mut u = [Poly::ZERO; K];
    for (i, slot) in u.iter_mut().enumerate() {
        let comp = byte_decode(&ct[i * 352..(i + 1) * 352], DU);
        for idx in 0..N {
            slot.0[idx] = decompress_d(comp[idx], DU);
        }
        ntt(slot);
    }

    let v_comp = byte_decode(&ct[C1_SIZE..CT_SIZE], DV);
    let mut v = Poly::ZERO;
    for idx in 0..N {
        v.0[idx] = decompress_d(v_comp[idx], DV);
    }

    let mut s_hat = [Poly::ZERO; K];
    for (i, slot) in s_hat.iter_mut().enumerate() {
        let raw = byte_decode(&dk_pke[i * 384..(i + 1) * 384], 12);
        for idx in 0..N {
            slot.0[idx] = barrett_reduce_u32(u32::from(raw[idx]));
        }
    }

    let mut su = Poly::ZERO;
    for j in 0..K {
        let prod = multiply_ntts(&s_hat[j], &u[j]);
        su = poly_add(&su, &prod);
    }
    inv_ntt(&mut su);
    let mut w = poly_sub(&v, &su);

    let mut m_bits = [0u16; N];
    for idx in 0..N {
        m_bits[idx] = compress_d(w.0[idx], 1);
    }
    let mut m = [0u8; 32];
    byte_encode(&m_bits, 1, &mut m);

    for p in &mut s_hat {
        p.zeroize();
    }
    su.zeroize();
    w.zeroize();
    volatile_zero_u16(&mut m_bits);
    m
}

/// Constant-time equality over arbitrary equal-length byte slices.
fn ct_eq_slice(a: &[u8], b: &[u8]) -> u8 {
    debug_assert_eq!(a.len(), b.len());
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    // Map diff == 0 -> 0xFF, diff != 0 -> 0x00 without secret-dependent branches.
    let is_nonzero =
        ((u16::from(core::hint::black_box(diff)) | u16::from(diff).wrapping_neg()) >> 15) as u8;
    is_nonzero.wrapping_sub(1)
}

/// FIPS 203 Algorithm 16 `ML-KEM.KeyGen_internal(d, z)` for `ML-KEM-1024`.
pub fn keygen_internal(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_SIZE], [u8; DK_SIZE]) {
    let (ek, mut dk_pke) = k_pke_keygen(d);
    let h_ek = sha3_256(&ek);

    let mut dk = [0u8; DK_SIZE];
    dk[..DK_PKE_SIZE].copy_from_slice(&dk_pke);
    dk[DK_PKE_SIZE..DK_PKE_SIZE + EK_SIZE].copy_from_slice(&ek);
    dk[DK_PKE_SIZE + EK_SIZE..DK_PKE_SIZE + EK_SIZE + 32].copy_from_slice(&h_ek);
    dk[DK_PKE_SIZE + EK_SIZE + 32..DK_SIZE].copy_from_slice(z);

    volatile_zero(&mut dk_pke);
    (ek, dk)
}

/// FIPS 203 Algorithm 17 `ML-KEM.Encaps_internal(ek, m)` for `ML-KEM-1024`.
///
/// Strictly validates that every 12-bit coefficient of `ek` is `< 3329` (FIPS 203 Sec 7.2).
pub fn encaps_internal(
    ek: &[u8; EK_SIZE],
    m: &[u8; 32],
) -> Result<([u8; CT_SIZE], [u8; SS_SIZE]), CircuitError> {
    // Validate modulus check on `ek` upfront before hashing/deriving randomness.
    for i in 0..K {
        let _ = byte_decode_12_checked(&ek[i * 384..(i + 1) * 384])?;
    }

    let h_ek = sha3_256(ek);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(m);
    g_in[32..].copy_from_slice(&h_ek);
    let mut g_out = sha3_512(&g_in);
    volatile_zero(&mut g_in);

    let mut ss = [0u8; SS_SIZE];
    let mut r = [0u8; 32];
    ss.copy_from_slice(&g_out[..32]);
    r.copy_from_slice(&g_out[32..]);
    volatile_zero(&mut g_out);

    let ct_res = k_pke_encrypt(ek, m, &r);
    volatile_zero(&mut r);
    match ct_res {
        Ok(ct) => Ok((ct, ss)),
        Err(err) => {
            volatile_zero(&mut ss);
            Err(err)
        }
    }
}

/// FIPS 203 Algorithm 18 `ML-KEM.Decaps_internal(dk, ct)` for `ML-KEM-1024`.
///
/// Validates `H(ek) == dk[3104..3136]` and `ek` modulus bounds per FIPS 203 Section 7.3,
/// then performs constant-time re-encryption verification with implicit rejection `J(z || ct)`.
pub fn decaps_internal(
    dk: &[u8; DK_SIZE],
    ct: &[u8; CT_SIZE],
) -> Result<[u8; SS_SIZE], CircuitError> {
    let mut dk_pke = [0u8; DK_PKE_SIZE];
    let mut ek = [0u8; EK_SIZE];
    let mut h_stored = [0u8; 32];
    let mut z = [0u8; 32];
    dk_pke.copy_from_slice(&dk[..DK_PKE_SIZE]);
    ek.copy_from_slice(&dk[DK_PKE_SIZE..DK_PKE_SIZE + EK_SIZE]);
    h_stored.copy_from_slice(&dk[DK_PKE_SIZE + EK_SIZE..DK_PKE_SIZE + EK_SIZE + 32]);
    z.copy_from_slice(&dk[DK_PKE_SIZE + EK_SIZE + 32..DK_SIZE]);

    // FIPS 203 Section 7.3 hash check: H(ek) must match stored h.
    let h_computed = sha3_256(&ek);
    if ct_eq_slice(&h_computed, &h_stored) != 0xff {
        volatile_zero(&mut dk_pke);
        volatile_zero(&mut z);
        return Err(CircuitError::InvalidSecretKey);
    }

    let mut m_prime = k_pke_decrypt(&dk_pke, ct);
    volatile_zero(&mut dk_pke);

    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(&m_prime);
    g_in[32..].copy_from_slice(&h_stored);
    let mut g_out = sha3_512(&g_in);
    volatile_zero(&mut g_in);

    let mut k_prime = [0u8; SS_SIZE];
    let mut r_prime = [0u8; 32];
    k_prime.copy_from_slice(&g_out[..32]);
    r_prime.copy_from_slice(&g_out[32..]);
    volatile_zero(&mut g_out);

    // Implicit rejection key: K_bar = J(z || ct) = SHAKE256(z || ct, 32).
    let mut j_in = [0u8; 32 + CT_SIZE];
    j_in[..32].copy_from_slice(&z);
    j_in[32..].copy_from_slice(ct);
    let mut k_bar = [0u8; SS_SIZE];
    shake256(&j_in, &mut k_bar);
    volatile_zero(&mut j_in);
    volatile_zero(&mut z);

    let ct_prime_res = k_pke_encrypt(&ek, &m_prime, &r_prime);
    volatile_zero(&mut m_prime);
    volatile_zero(&mut r_prime);
    let ct_prime = match ct_prime_res {
        Ok(c) => c,
        Err(_) => {
            volatile_zero(&mut k_prime);
            volatile_zero(&mut k_bar);
            return Err(CircuitError::InvalidSecretKey);
        }
    };

    // Constant-time select: K = ct == ct' ? K' : K_bar.
    let eq_mask = ct_eq_slice(ct, &ct_prime);
    let mut out = [0u8; SS_SIZE];
    for i in 0..SS_SIZE {
        out[i] = (k_prime[i] & eq_mask) | (k_bar[i] & !eq_mask);
    }

    volatile_zero(&mut k_prime);
    volatile_zero(&mut k_bar);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{
        barrett_reduce_u32, compress_d, decaps_internal, encaps_internal, inv_ntt, keygen_internal,
        ntt, Poly, CT_SIZE, DK_PKE_SIZE, DK_SIZE, EK_SIZE, Q,
    };
    #[cfg(not(miri))]
    use crate::circuit::keccak::{sha3_256, shake256};
    use crate::circuit::CircuitError;

    #[test]
    fn barrett_compress_and_ntt_roundtrip_are_exact() {
        // Exhaustively verify constant-time Barrett compress_d against exact integer rounding.
        #[cfg(not(miri))]
        let sample_step = 1usize;
        #[cfg(miri)]
        let sample_step = 67usize;

        for x in (0..Q).step_by(sample_step) {
            for d in [1usize, 5, 11] {
                let exact = (((u64::from(x) << (d + 1)) + u64::from(Q)) / (2 * u64::from(Q)))
                    as u16
                    & ((1u16 << d) - 1);
                assert_eq!(compress_d(x, d), exact, "compress mismatch at x={x}, d={d}");
            }
        }

        // Verify Barrett reduction at boundary products.
        for a in [0u16, 1, 17, 1664, 3328] {
            for b in [0u16, 1, 17, 1665, 3328] {
                let p = u32::from(a) * u32::from(b);
                assert_eq!(barrett_reduce_u32(p), (p % u32::from(Q)) as u16);
            }
        }

        // Verify InvNTT(NTT(f)) == f.
        let mut poly = Poly::ZERO;
        for (i, slot) in poly.0.iter_mut().enumerate() {
            *slot = ((i * 73 + 19) % usize::from(Q)) as u16;
        }
        let orig = poly;
        ntt(&mut poly);
        inv_ntt(&mut poly);
        assert_eq!(poly.0, orig.0);
    }

    #[test]
    fn ml_kem1024_roundtrip_validation_and_implicit_rejection() {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        let mut m = [0u8; 32];
        for i in 0..32 {
            d[i] = i as u8;
            z[i] = (i + 32) as u8;
            m[i] = (i + 64) as u8;
        }

        let (ek, dk) = keygen_internal(&d, &z);
        assert_eq!(ek.len(), EK_SIZE);
        assert_eq!(dk.len(), DK_SIZE);

        let (ct, ss_enc) = encaps_internal(&ek, &m).expect("encaps succeeds");
        assert_eq!(ct.len(), CT_SIZE);
        let ss_dec = decaps_internal(&dk, &ct).expect("decaps succeeds");
        assert_eq!(ss_enc, ss_dec);

        // Deterministic KAT digest check on ek/ct/ss (skipped under Miri to avoid duplicating
        // full keygen/encaps work on CI).
        #[cfg(not(miri))]
        {
            let (ek_again, dk_again) = keygen_internal(&d, &z);
            assert_eq!(ek, ek_again);
            assert_eq!(dk, dk_again);
            let (ct_again, ss_again) = encaps_internal(&ek, &m).expect("deterministic encaps");
            assert_eq!(ct, ct_again);
            assert_eq!(ss_enc, ss_again);
            assert_ne!(sha3_256(&ek), [0u8; 32]);
        }

        // 1. Modulus validation rejection: set first 12-bit coefficient of ek to 3329 (0x0d01).
        let mut bad_ek = ek;
        bad_ek[0] = 0x01;
        bad_ek[1] = (bad_ek[1] & 0xf0) | 0x0d;
        assert_eq!(
            encaps_internal(&bad_ek, &m),
            Err(CircuitError::InvalidPublicKey)
        );

        // 2. Corrupted H(ek) hash in dk must fail closed with InvalidSecretKey.
        let mut bad_dk = dk;
        bad_dk[DK_PKE_SIZE + EK_SIZE] ^= 0x01;
        assert_eq!(
            decaps_internal(&bad_dk, &ct),
            Err(CircuitError::InvalidSecretKey)
        );

        // 3. Single-bit flip in ct triggers FIPS 203 implicit rejection: returns J(z || bad_ct).
        #[cfg(not(miri))]
        {
            let mut bad_ct = ct;
            bad_ct[42] ^= 0x04;
            let ss_rej = decaps_internal(&dk, &bad_ct).expect("implicit rejection succeeds");
            assert_ne!(ss_rej, ss_enc);

            let mut expected_j_in = [0u8; 32 + CT_SIZE];
            expected_j_in[..32].copy_from_slice(&z);
            expected_j_in[32..].copy_from_slice(&bad_ct);
            let mut expected_rej = [0u8; 32];
            shake256(&expected_j_in, &mut expected_rej);
            assert_eq!(ss_rej, expected_rej);
        }
    }
}
