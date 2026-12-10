//! Pure zero-crate constant-time Curve25519 (`GF(2^255 - 19)`), X25519 (RFC 7748),
//! and Ed25519 (RFC 8032) digital signatures.
//!
//! Design invariants:
//! - Field elements use 5x51-bit radix limbs with `u128` intermediates and branchless
//!   canonical reduction modulo `p = 2^255 - 19`.
//! - X25519 executes the Montgomery ladder with constant-time conditional swaps and
//!   rejects all-zero low-order shared secrets in constant time.
//! - Ed25519 uses complete extended twisted Edwards coordinates `(X, Y, Z, T)`,
//!   enforces canonical `y < p` decoding and strict `S < L` malleability rejection,
//!   and scrubs secret scalars and intermediate states via volatile zeroization.

use crate::circuit::mem_hygiene::{volatile_zero, volatile_zero_u64};
use crate::circuit::sha512::{sha512, Sha512};
use crate::circuit::CircuitError;

/// X25519 private key, public key, and shared secret byte length.
pub const X25519_KEY_SIZE: usize = 32;
/// Ed25519 seed and public key byte length.
pub const ED25519_KEY_SIZE: usize = 32;
/// Ed25519 signature byte length (`R || S`).
pub const ED25519_SIG_SIZE: usize = 64;

/// 51-bit limb mask (`2^51 - 1`).
const MASK51: u64 = (1u64 << 51) - 1;

/// Montgomery curve constant `a24 = (486662 - 2) / 4 = 121665` (RFC 7748 Section 5).
const A24: u64 = 121_665;

/// `GF(2^255 - 19)` element represented in 5x51-bit little-endian limbs.
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// Edwards curve parameter `d = -121665 / 121666 mod p`.
    const EDWARDS_D: Self = Self([
        0x0003_4dca_1359_78a3,
        0x0001_a828_3b15_6ebd,
        0x0005_e7a2_6001_c029,
        0x0007_39c6_63a0_3cbb,
        0x0005_2036_cee2_b6ff,
    ]);

    /// `2 * d mod p` used by unified extended Edwards addition.
    const EDWARDS_D2: Self = Self([
        0x0006_9b94_26b2_f159,
        0x0003_5050_762a_dd7a,
        0x0003_cf44_c003_8052,
        0x0006_738c_c740_7977,
        0x0002_406d_9dc5_6dff,
    ]);

    /// `sqrt(-1) = 2^((p - 1) / 4) mod p`.
    const SQRT_M1: Self = Self([
        0x0006_1b27_4a0e_a0b0,
        0x0000_d5a5_fc8f_189d,
        0x0007_ef5e_9cbd_0c60,
        0x0007_8595_a680_4c9e,
        0x0002_b832_4804_fc1d,
    ]);

    /// Ed25519 basepoint `X` coordinate (RFC 8032 Section 5.1).
    const BASE_X: Self = Self([
        0x0006_2d60_8f25_d51a,
        0x0004_12a4_b4f6_592a,
        0x0007_5b71_71a4_b31d,
        0x0001_ff60_5271_18fe,
        0x0002_1693_6d3c_d6e5,
    ]);

    /// Ed25519 basepoint `Y = 4/5 mod p` coordinate (RFC 8032 Section 5.1).
    const BASE_Y: Self = Self([
        0x0006_6666_6666_6658,
        0x0004_cccc_cccc_cccc,
        0x0001_9999_9999_9999,
        0x0003_3333_3333_3333,
        0x0006_6666_6666_6666,
    ]);

    /// Decode 32 little-endian bytes, masking bit 255 to zero per RFC 7748 Section 5.
    fn from_bytes_masked(bytes: &[u8; 32]) -> Self {
        let mut copy = *bytes;
        copy[31] &= 0x7f;
        let load64 = |off: usize| -> u64 {
            u64::from_le_bytes([
                copy[off],
                copy[off + 1],
                copy[off + 2],
                copy[off + 3],
                copy[off + 4],
                copy[off + 5],
                copy[off + 6],
                copy[off + 7],
            ])
        };
        let l0 = load64(0) & MASK51;
        let l1 = (load64(6) >> 3) & MASK51;
        let l2 = (load64(12) >> 6) & MASK51;
        let l3 = (load64(19) >> 1) & MASK51;
        let l4 = (load64(24) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    /// Decode a canonical `GF(2^255 - 19)` coordinate (strictly `< 2^255 - 19`) with sign bit stripped.
    fn from_bytes_canonical_y(bytes: &[u8; 32]) -> Option<(Self, u8)> {
        let sign = bytes[31] >> 7;
        let mut masked = *bytes;
        masked[31] &= 0x7f;

        // Check strictly less than p = 2^255 - 19:
        // p in little-endian bytes is [0xed, 0xff, ..., 0xff, 0x7f].
        let mut is_lt_p = false;
        for idx in (0..32).rev() {
            let p_byte = match idx {
                0 => 0xed,
                31 => 0x7f,
                _ => 0xff,
            };
            if masked[idx] < p_byte {
                is_lt_p = true;
                break;
            }
            if masked[idx] > p_byte {
                return None;
            }
        }
        if !is_lt_p {
            return None;
        }
        Some((Self::from_bytes_masked(&masked), sign))
    }

    /// Carry-propagate so every limb is bounded by `2^51`.
    #[inline]
    fn reduce(mut self) -> Self {
        let c0 = self.0[0] >> 51;
        self.0[0] &= MASK51;
        self.0[1] += c0;

        let c1 = self.0[1] >> 51;
        self.0[1] &= MASK51;
        self.0[2] += c1;

        let c2 = self.0[2] >> 51;
        self.0[2] &= MASK51;
        self.0[3] += c2;

        let c3 = self.0[3] >> 51;
        self.0[3] &= MASK51;
        self.0[4] += c3;

        let c4 = self.0[4] >> 51;
        self.0[4] &= MASK51;
        self.0[0] += c4 * 19;

        let c0b = self.0[0] >> 51;
        self.0[0] &= MASK51;
        self.0[1] += c0b;
        self
    }

    /// Encode canonically into 32 little-endian bytes in `[0, 2^255 - 19)`.
    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.reduce().0;
        // One more carry pass guarantees h < 2^255.
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c * 19;

        // Constant-time conditional subtraction of p = 2^255 - 19:
        // Compute q = floor((h + 19) / 2^255) in {0, 1}.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        // Add 19 * q and propagate carries modulo 2^255.
        h[0] += 19 * q;
        c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        h[4] &= MASK51;

        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce()
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Add 4*p bias before subtracting so every limb remains strictly non-negative.
        const P4_0: u64 = 4 * ((1u64 << 51) - 19);
        const P4_N: u64 = 4 * ((1u64 << 51) - 1);
        Self([
            (self.0[0] + P4_0) - rhs.0[0],
            (self.0[1] + P4_N) - rhs.0[1],
            (self.0[2] + P4_N) - rhs.0[2],
            (self.0[3] + P4_N) - rhs.0[3],
            (self.0[4] + P4_N) - rhs.0[4],
        ])
        .reduce()
    }

    #[inline]
    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;

        let a0 = u128::from(a[0]);
        let a1 = u128::from(a[1]);
        let a2 = u128::from(a[2]);
        let a3 = u128::from(a[3]);
        let a4 = u128::from(a[4]);

        let b0 = u128::from(b[0]);
        let b1 = u128::from(b[1]);
        let b2 = u128::from(b[2]);
        let b3 = u128::from(b[3]);
        let b4 = u128::from(b[4]);

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mask = u128::from(MASK51);
        t1 += t0 >> 51;
        let mut r0 = (t0 & mask) as u64;
        t2 += t1 >> 51;
        let mut r1 = (t1 & mask) as u64;
        t3 += t2 >> 51;
        let r2 = (t2 & mask) as u64;
        t4 += t3 >> 51;
        let r3 = (t3 & mask) as u64;
        let carry = (t4 >> 51) as u64;
        let r4 = (t4 & mask) as u64;

        r0 += carry * 19;
        r1 += r0 >> 51;
        r0 &= MASK51;

        Self([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn sq(self) -> Self {
        self.mul(self)
    }

    #[inline]
    fn mul_small(self, c: u64) -> Self {
        let c128 = u128::from(c);
        let mask = u128::from(MASK51);
        let t0 = u128::from(self.0[0]) * c128;
        let t1 = u128::from(self.0[1]) * c128 + (t0 >> 51);
        let t2 = u128::from(self.0[2]) * c128 + (t1 >> 51);
        let t3 = u128::from(self.0[3]) * c128 + (t2 >> 51);
        let t4 = u128::from(self.0[4]) * c128 + (t3 >> 51);

        let mut r0 = (t0 & mask) as u64 + ((t4 >> 51) as u64) * 19;
        let r1 = (t1 & mask) as u64 + (r0 >> 51);
        r0 &= MASK51;
        Self([
            r0,
            r1,
            (t2 & mask) as u64,
            (t3 & mask) as u64,
            (t4 & mask) as u64,
        ])
    }

    /// Raise `self` to `2^n` via `n` repeated squarings.
    fn pow2k(mut self, n: usize) -> Self {
        for _ in 0..n {
            self = self.sq();
        }
        self
    }

    /// Compute `self^(2^252 - 3)` shared by both Fermat inversion and Ed25519 square roots.
    fn pow22523(self) -> Self {
        let t0 = self.sq();
        let t1 = t0.pow2k(2);
        let t1 = self.mul(t1);
        let t0 = t0.mul(t1);
        let t0 = t0.sq();
        let t0 = t1.mul(t0);
        let t1 = t0.pow2k(5);
        let t0 = t1.mul(t0);
        let t1 = t0.pow2k(10);
        let t1 = t1.mul(t0);
        let t2 = t1.pow2k(20);
        let t1 = t2.mul(t1);
        let t1 = t1.pow2k(10);
        let t0 = t1.mul(t0);
        let t1 = t0.pow2k(50);
        let t1 = t1.mul(t0);
        let t2 = t1.pow2k(100);
        let t1 = t2.mul(t1);
        let t1 = t1.pow2k(50);
        let t0 = t1.mul(t0);
        let t0 = t0.pow2k(2);
        t0.mul(self)
    }

    /// Constant-time Fermat inversion `self^(p - 2) mod (2^255 - 19)`.
    fn invert(self) -> Self {
        let t0 = self.sq(); // x^2
        let t1 = t0.pow2k(2); // x^8
        let t1 = self.mul(t1); // x^9
        let t0 = t0.mul(t1); // x^11
        let t2 = t0.sq(); // x^22
        let t1 = t1.mul(t2); // x^31 = 2^5 - 1
        let t2 = t1.pow2k(5);
        let t1 = t2.mul(t1); // 2^10 - 1
        let t2 = t1.pow2k(10);
        let t2 = t2.mul(t1); // 2^20 - 1
        let t3 = t2.pow2k(20);
        let t2 = t3.mul(t2); // 2^40 - 1
        let t2 = t2.pow2k(10);
        let t1 = t2.mul(t1); // 2^50 - 1
        let t2 = t1.pow2k(50);
        let t2 = t2.mul(t1); // 2^100 - 1
        let t3 = t2.pow2k(100);
        let t2 = t3.mul(t2); // 2^200 - 1
        let t2 = t2.pow2k(50);
        let t1 = t2.mul(t1); // 2^250 - 1
        let t1 = t1.pow2k(5); // 2^255 - 32
        t1.mul(t0) // 2^255 - 21 = p - 2
    }

    /// Constant-time conditional swap of two field elements (`swap` must be `0` or `1`).
    #[inline]
    fn cswap(a: &mut Self, b: &mut Self, swap: u64) {
        let mask = 0u64.wrapping_sub(swap & 1);
        for i in 0..5 {
            let diff = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= diff;
            b.0[i] ^= diff;
        }
    }

    /// Constant-time equality check on canonical encodings.
    fn ct_eq(self, rhs: Self) -> bool {
        let ab = self.to_bytes();
        let bb = rhs.to_bytes();
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= ab[i] ^ bb[i];
        }
        core::hint::black_box(diff) == 0
    }
}

/// Clamp a 32-byte X25519 scalar per RFC 7748 Section 5.
#[inline]
fn clamp_scalar(scalar: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

/// Constant-time RFC 7748 X25519 Montgomery ladder scalar multiplication.
pub fn x25519(scalar: &[u8; X25519_KEY_SIZE], u_coord: &[u8; X25519_KEY_SIZE]) -> [u8; 32] {
    let mut k = clamp_scalar(scalar);
    let x_1 = Fe::from_bytes_masked(u_coord);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap: u64 = 0;

    for t in (0..255).rev() {
        let k_t = u64::from((k[t >> 3] >> (t & 7)) & 1);
        swap ^= k_t;
        Fe::cswap(&mut x_2, &mut x_3, swap);
        Fe::cswap(&mut z_2, &mut z_3, swap);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.sq();
        let b = x_2.sub(z_2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);

        x_3 = da.add(cb).sq();
        z_3 = x_1.mul(da.sub(cb).sq());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_small(A24)));
    }

    Fe::cswap(&mut x_2, &mut x_3, swap);
    Fe::cswap(&mut z_2, &mut z_3, swap);

    let out = x_2.mul(z_2.invert()).to_bytes();

    volatile_zero(&mut k);
    volatile_zero_u64(&mut x_2.0);
    volatile_zero_u64(&mut z_2.0);
    volatile_zero_u64(&mut x_3.0);
    volatile_zero_u64(&mut z_3.0);
    out
}

/// Derive the 32-byte X25519 public key for `secret` using basepoint `u = 9`.
pub fn x25519_public_key(secret: &[u8; X25519_KEY_SIZE]) -> [u8; X25519_KEY_SIZE] {
    let mut basepoint = [0u8; 32];
    basepoint[0] = 9;
    x25519(secret, &basepoint)
}

/// Compute the 32-byte X25519 shared secret, rejecting all-zero low-order outputs in constant time.
pub fn x25519_shared_secret(
    secret: &[u8; X25519_KEY_SIZE],
    peer_public: &[u8; X25519_KEY_SIZE],
) -> Result<[u8; X25519_KEY_SIZE], CircuitError> {
    let mut ss = x25519(secret, peer_public);
    let mut acc = 0u8;
    for &byte in &ss {
        acc |= byte;
    }
    if core::hint::black_box(acc) == 0 {
        volatile_zero(&mut ss);
        return Err(CircuitError::LowOrderPoint);
    }
    Ok(ss)
}

// ============================================================================
// Ed25519 (RFC 8032)
// ============================================================================

/// Ed25519 subgroup order `L = 2^252 + 27742317777372353535851937790883648493` in little-endian bytes.
const ED25519_L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Subgroup order `L` as four little-endian 64-bit limbs.
const ED25519_L_U64: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

/// Extended twisted Edwards point `(X, Y, Z, T)` with `x = X/Z, y = Y/Z, xy = T/Z`.
#[derive(Clone, Copy)]
struct EdwardsPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl EdwardsPoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn basepoint() -> Self {
        let x = Fe::BASE_X;
        let y = Fe::BASE_Y;
        Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        }
    }

    /// Complete unified addition on twisted Edwards curve with `a = -1`.
    fn add(self, other: Self) -> Self {
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self.t.mul(Fe::EDWARDS_D2).mul(other.t);
        let z1z2 = self.z.mul(other.z);
        let d = z1z2.add(z1z2);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Point doubling in extended twisted Edwards coordinates (`a = -1`).
    fn double(self) -> Self {
        let a = self.x.sq();
        let b = self.y.sq();
        let zz = self.z.sq();
        let c = zz.add(zz);
        let h = a.add(b);
        let e = h.sub(self.x.add(self.y).sq());
        let g = a.sub(b);
        let f = c.add(g);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Constant-time conditional swap of two extended Edwards points.
    fn cswap(a: &mut Self, b: &mut Self, swap: u64) {
        Fe::cswap(&mut a.x, &mut b.x, swap);
        Fe::cswap(&mut a.y, &mut b.y, swap);
        Fe::cswap(&mut a.z, &mut b.z, swap);
        Fe::cswap(&mut a.t, &mut b.t, swap);
    }

    /// Constant-time scalar multiplication `[scalar] * self` (256-bit Montgomery-style ladder).
    fn scalar_mul(self, scalar: &[u8; 32]) -> Self {
        let mut r0 = Self::IDENTITY;
        let mut r1 = self;

        for bit_idx in (0..256).rev() {
            let bit = u64::from((scalar[bit_idx >> 3] >> (bit_idx & 7)) & 1);
            Self::cswap(&mut r0, &mut r1, bit);
            r1 = r0.add(r1);
            r0 = r0.double();
            Self::cswap(&mut r0, &mut r1, bit);
        }
        r0
    }

    /// Encode point in RFC 8032 compressed 32-byte format (`y || (lsb(x) << 7)`).
    fn to_bytes(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv).to_bytes();
        let mut y = self.y.mul(z_inv).to_bytes();
        y[31] ^= (x[0] & 1) << 7;
        y
    }

    /// Strictly decode an RFC 8032 compressed point (canonical `y < p` and non-negative zero check).
    fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let (y, sign_bit) = Fe::from_bytes_canonical_y(bytes)?;
        let y2 = y.sq();
        let u = y2.sub(Fe::ONE);
        let v = Fe::EDWARDS_D.mul(y2).add(Fe::ONE);

        let v3 = v.sq().mul(v);
        let v7 = v3.sq().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow22523());

        let vx2 = v.mul(x.sq());
        if !vx2.ct_eq(u) {
            if vx2.ct_eq(u.neg()) {
                x = x.mul(Fe::SQRT_M1);
            } else {
                return None;
            }
        }

        let x_bytes = x.to_bytes();
        let x_is_zero = x_bytes.iter().fold(0u8, |acc, &b| acc | b) == 0;
        if x_is_zero && sign_bit == 1 {
            return None;
        }
        if (x_bytes[0] & 1) != sign_bit {
            x = x.neg();
        }
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }

    /// Check projective equality `P == Q` in constant time (`X1*Z2 == X2*Z1 && Y1*Z2 == Y2*Z1`).
    fn ct_eq(self, other: Self) -> bool {
        let x_eq = self.x.mul(other.z).ct_eq(other.x.mul(self.z));
        let y_eq = self.y.mul(other.z).ct_eq(other.y.mul(self.z));
        x_eq & y_eq
    }
}

/// Check strictly whether a 32-byte little-endian scalar `s` satisfies `s < L`.
fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    for idx in (0..32).rev() {
        if s[idx] < ED25519_L_BYTES[idx] {
            return true;
        }
        if s[idx] > ED25519_L_BYTES[idx] {
            return false;
        }
    }
    false
}

/// Constant-time conditional subtraction of `L` from a 5-limb value `[u64; 5]` (returns `x mod L` if `x < 2*L`).
fn scalar_sub_l_if_ge(x: &mut [u64; 5]) {
    let mut diff = [0u64; 5];
    let mut borrow: u128 = 0;
    for i in 0..4 {
        let lhs = u128::from(x[i]);
        let rhs = u128::from(ED25519_L_U64[i]) + borrow;
        let delta = lhs.wrapping_sub(rhs);
        diff[i] = delta as u64;
        borrow = (delta >> 127) & 1;
    }
    let lhs4 = u128::from(x[4]);
    let delta4 = lhs4.wrapping_sub(borrow);
    diff[4] = delta4 as u64;
    let underflow = ((delta4 >> 127) & 1) as u64;

    // Select `diff` when `underflow == 0` (x >= L), else keep `x`.
    let take_diff = 0u64.wrapping_sub(1 - underflow);
    let keep_x = !take_diff;
    for i in 0..5 {
        x[i] = (diff[i] & take_diff) | (x[i] & keep_x);
    }
}

/// Constant-time reduction of a 64-byte little-endian integer modulo `L`.
///
/// Uses bit-by-bit shift-and-conditional-subtract over all 512 bits (zero secret branches).
fn scalar_reduce_mod_l(wide: &[u8; 64]) -> [u8; 32] {
    let mut rem = [0u64; 5];
    for bit_idx in (0..512).rev() {
        let bit = u64::from((wide[bit_idx >> 3] >> (bit_idx & 7)) & 1);
        // rem = (rem << 1) | bit
        let mut carry = bit;
        for limb in &mut rem {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        scalar_sub_l_if_ge(&mut rem);
    }

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&rem[i].to_le_bytes());
    }
    volatile_zero_u64(&mut rem);
    out
}

/// Compute `(r + k * a) mod L` in constant time where `r, k, a` are 32-byte little-endian scalars.
fn scalar_muladd_mod_l(r: &[u8; 32], k: &[u8; 32], a: &[u8; 32]) -> [u8; 32] {
    let mut k_limbs = [0u64; 4];
    let mut a_limbs = [0u64; 4];
    let mut r_limbs = [0u64; 4];
    for i in 0..4 {
        k_limbs[i] = u64::from_le_bytes(k[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
        a_limbs[i] = u64::from_le_bytes(a[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
        r_limbs[i] = u64::from_le_bytes(r[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
    }

    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry: u128 = 0;
        for j in 0..4 {
            let sum =
                u128::from(prod[i + j]) + u128::from(k_limbs[i]) * u128::from(a_limbs[j]) + carry;
            prod[i + j] = sum as u64;
            carry = sum >> 64;
        }
        prod[i + 4] = prod[i + 4].wrapping_add(carry as u64);
    }

    // Add r into prod[0..8].
    let mut add_carry: u128 = 0;
    for i in 0..4 {
        let sum = u128::from(prod[i]) + u128::from(r_limbs[i]) + add_carry;
        prod[i] = sum as u64;
        add_carry = sum >> 64;
    }
    for slot in &mut prod[4..8] {
        let sum = u128::from(*slot) + add_carry;
        *slot = sum as u64;
        add_carry = sum >> 64;
    }

    let mut wide = [0u8; 64];
    for i in 0..8 {
        wide[i * 8..i * 8 + 8].copy_from_slice(&prod[i].to_le_bytes());
    }
    let out = scalar_reduce_mod_l(&wide);
    volatile_zero(&mut wide);
    volatile_zero_u64(&mut prod);
    volatile_zero_u64(&mut k_limbs);
    volatile_zero_u64(&mut a_limbs);
    volatile_zero_u64(&mut r_limbs);
    out
}

/// Expand a 32-byte Ed25519 seed into `(clamped_scalar_a, nonce_prefix)` per RFC 8032 Section 5.1.5.
fn expand_ed25519_seed(seed: &[u8; ED25519_KEY_SIZE]) -> ([u8; 32], [u8; 32]) {
    let mut h = sha512(seed);
    let mut a = [0u8; 32];
    let mut prefix = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    prefix.copy_from_slice(&h[32..]);
    volatile_zero(&mut h);

    a[0] &= 248;
    a[31] &= 63;
    a[31] |= 64;
    (a, prefix)
}

/// Derive the 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed.
pub fn ed25519_public_key(seed: &[u8; ED25519_KEY_SIZE]) -> [u8; ED25519_KEY_SIZE] {
    let (mut a, mut prefix) = expand_ed25519_seed(seed);
    let pk = EdwardsPoint::basepoint().scalar_mul(&a).to_bytes();
    volatile_zero(&mut a);
    volatile_zero(&mut prefix);
    pk
}

/// Produce a deterministic 64-byte RFC 8032 Ed25519 signature over `message`.
pub fn ed25519_sign(seed: &[u8; ED25519_KEY_SIZE], message: &[u8]) -> [u8; ED25519_SIG_SIZE] {
    let (mut a, mut prefix) = expand_ed25519_seed(seed);
    let pk = EdwardsPoint::basepoint().scalar_mul(&a).to_bytes();

    // r = SHA-512(prefix || message) mod L
    let mut r_hasher = Sha512::new();
    r_hasher.update(&prefix);
    r_hasher.update(message);
    let mut r_digest = r_hasher.finalize();
    let mut r_scalar = scalar_reduce_mod_l(&r_digest);
    volatile_zero(&mut r_digest);

    // R = [r]B
    let r_point_bytes = EdwardsPoint::basepoint().scalar_mul(&r_scalar).to_bytes();

    // k = SHA-512(R || A || message) mod L
    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_point_bytes);
    k_hasher.update(&pk);
    k_hasher.update(message);
    let mut k_digest = k_hasher.finalize();
    let mut k_scalar = scalar_reduce_mod_l(&k_digest);
    volatile_zero(&mut k_digest);

    // S = (r + k * a) mod L
    let s_scalar = scalar_muladd_mod_l(&r_scalar, &k_scalar, &a);

    let mut sig = [0u8; ED25519_SIG_SIZE];
    sig[..32].copy_from_slice(&r_point_bytes);
    sig[32..].copy_from_slice(&s_scalar);

    volatile_zero(&mut a);
    volatile_zero(&mut prefix);
    volatile_zero(&mut r_scalar);
    volatile_zero(&mut k_scalar);
    sig
}

/// Verify an RFC 8032 Ed25519 signature strictly (rejects non-canonical `y >= p` and `S >= L`).
pub fn ed25519_verify(
    public_key: &[u8; ED25519_KEY_SIZE],
    message: &[u8],
    signature: &[u8; ED25519_SIG_SIZE],
) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..]);

    if !scalar_is_canonical(&s_bytes) {
        return false;
    }
    let Some(a_point) = EdwardsPoint::from_bytes(public_key) else {
        return false;
    };
    let Some(r_point) = EdwardsPoint::from_bytes(&r_bytes) else {
        return false;
    };

    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_bytes);
    k_hasher.update(public_key);
    k_hasher.update(message);
    let k_digest = k_hasher.finalize();
    let k_scalar = scalar_reduce_mod_l(&k_digest);

    let lhs = EdwardsPoint::basepoint().scalar_mul(&s_bytes);
    let rhs = r_point.add(a_point.scalar_mul(&k_scalar));
    lhs.ct_eq(rhs)
}

#[cfg(test)]
mod tests {
    use super::{
        ed25519_public_key, ed25519_sign, ed25519_verify, x25519, EdwardsPoint, ED25519_L_BYTES,
    };
    #[cfg(not(miri))]
    use super::{x25519_public_key, x25519_shared_secret};
    #[cfg(not(miri))]
    use crate::circuit::CircuitError;

    fn from_hex(hex: &str) -> Vec<u8> {
        let clean: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        let mut out = Vec::with_capacity(clean.len() / 2);
        for pair in clean.chunks_exact(2) {
            let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    fn to_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }

    #[test]
    fn x25519_matches_rfc7748_section_5_2_and_6_1_vectors() {
        // RFC 7748 Section 5.2 Test Vector 1 (runs under all builds including Miri).
        let s1: [u8; 32] =
            from_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
                .try_into()
                .expect("32 bytes");
        let u1: [u8; 32] =
            from_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
                .try_into()
                .expect("32 bytes");
        assert_eq!(
            to_hex(&x25519(&s1, &u1)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );

        #[cfg(not(miri))]
        {
            // RFC 7748 Section 5.2 Test Vector 2
            let s2: [u8; 32] =
                from_hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")
                    .try_into()
                    .expect("32 bytes");
            let u2: [u8; 32] =
                from_hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
                    .try_into()
                    .expect("32 bytes");
            assert_eq!(
                to_hex(&x25519(&s2, &u2)),
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
            );

            // RFC 7748 Section 6.1 Diffie-Hellman test vector
            let alice_priv: [u8; 32] =
                from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                    .try_into()
                    .expect("32 bytes");
            let bob_priv: [u8; 32] =
                from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                    .try_into()
                    .expect("32 bytes");
            let alice_pub = x25519_public_key(&alice_priv);
            let bob_pub = x25519_public_key(&bob_priv);
            assert_eq!(
                to_hex(&alice_pub),
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
            );
            assert_eq!(
                to_hex(&bob_pub),
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
            );
            let ss_ab = x25519_shared_secret(&alice_priv, &bob_pub).expect("alice dh");
            let ss_ba = x25519_shared_secret(&bob_priv, &alice_pub).expect("bob dh");
            assert_eq!(ss_ab, ss_ba);
            assert_eq!(
                to_hex(&ss_ab),
                "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
            );

            // Low-order all-zero public point must fail closed with LowOrderPoint.
            assert_eq!(
                x25519_shared_secret(&alice_priv, &[0u8; 32]),
                Err(CircuitError::LowOrderPoint)
            );
        }
    }

    #[test]
    fn ed25519_group_laws_and_rfc8032_section_7_1_vectors() {
        // Verify basepoint doubling matches unified addition (fast under Miri).
        let bp = EdwardsPoint::basepoint();
        assert!(bp.double().ct_eq(bp.add(bp)));
        #[cfg(not(miri))]
        assert!(bp
            .scalar_mul(&ED25519_L_BYTES)
            .ct_eq(EdwardsPoint::IDENTITY));

        // RFC 8032 Section 7.1 TEST 1 (empty message; runs under all builds including Miri).
        let seed1: [u8; 32] =
            from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .expect("32 bytes");
        let pk1 = ed25519_public_key(&seed1);
        assert_eq!(
            to_hex(&pk1),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig1 = ed25519_sign(&seed1, b"");
        assert_eq!(
            to_hex(&sig1),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(ed25519_verify(&pk1, b"", &sig1));

        // Malleability check: adding L to S (making S >= L) must be rejected immediately.
        let mut malleable_sig = sig1;
        let mut carry: u16 = 0;
        for i in 0..32 {
            let sum = u16::from(malleable_sig[32 + i]) + u16::from(ED25519_L_BYTES[i]) + carry;
            malleable_sig[32 + i] = sum as u8;
            carry = sum >> 8;
        }
        assert!(!ed25519_verify(&pk1, b"", &malleable_sig));

        #[cfg(not(miri))]
        {
            // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
            let seed2: [u8; 32] =
                from_hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
                    .try_into()
                    .expect("32 bytes");
            let pk2 = ed25519_public_key(&seed2);
            assert_eq!(
                to_hex(&pk2),
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
            );
            let sig2 = ed25519_sign(&seed2, &[0x72]);
            assert_eq!(
                to_hex(&sig2),
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            );
            assert!(ed25519_verify(&pk2, &[0x72], &sig2));

            // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
            let seed3: [u8; 32] =
                from_hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
                    .try_into()
                    .expect("32 bytes");
            let pk3 = ed25519_public_key(&seed3);
            assert_eq!(
                to_hex(&pk3),
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
            );
            let sig3 = ed25519_sign(&seed3, &[0xaf, 0x82]);
            assert_eq!(
                to_hex(&sig3),
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                 18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
            );
            assert!(ed25519_verify(&pk3, &[0xaf, 0x82], &sig3));

            // Bit-flip rejections on message, public key, and signature.
            assert!(!ed25519_verify(&pk3, &[0xaf, 0x83], &sig3));
            let mut bad_pk = pk3;
            bad_pk[0] ^= 0x01;
            assert!(!ed25519_verify(&bad_pk, &[0xaf, 0x82], &sig3));
            let mut bad_sig = sig3;
            bad_sig[0] ^= 0x01;
            assert!(!ed25519_verify(&pk3, &[0xaf, 0x82], &bad_sig));
        }
    }
}
