//! Pure-Rust constant-time RFC 8439 ChaCha20, Poly1305 (5x26-bit limbs),
//! HChaCha20, and XChaCha20-Poly1305 AEAD (`draft-irtf-cfrg-xchacha`).
//!
//! Design invariants:
//! - Zero secret-dependent branches or table lookups.
//! - Poly1305 uses 5x26-bit limb arithmetic with `u64` products and branchless
//!   final reduction modulo `2^130 - 5`.
//! - Decryption strictly verifies the Poly1305 tag via [`ct_eq_16`] BEFORE
//!   writing any decrypted plaintext to `out`; on tag mismatch `out` is wiped.
//! - All subkeys, Poly1305 one-time keys, and ChaCha20 state arrays are
//!   volatile-zeroed prior to return.

use crate::circuit::mem_hygiene::{volatile_zero, volatile_zero_u32};
use crate::circuit::CircuitError;

/// Key length in bytes (256-bit).
pub const KEY_SIZE: usize = 32;
/// XChaCha20 extended nonce length in bytes (192-bit).
pub const XNONCE_SIZE: usize = 24;
/// RFC 8439 IETF ChaCha20 nonce length in bytes (96-bit).
pub const IETF_NONCE_SIZE: usize = 12;
/// Poly1305 authentication tag length in bytes (128-bit).
pub const TAG_SIZE: usize = 16;

/// ChaCha20 ASCII sigma constants `"expand 32-byte k"` in little-endian `u32`.
const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

#[inline(always)]
fn chacha20_rounds(state: &mut [u32; 16]) {
    for _ in 0..10 {
        // Column rounds
        quarter_round(state, 0, 4, 8, 12);
        quarter_round(state, 1, 5, 9, 13);
        quarter_round(state, 2, 6, 10, 14);
        quarter_round(state, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(state, 0, 5, 10, 15);
        quarter_round(state, 1, 6, 11, 12);
        quarter_round(state, 2, 7, 8, 13);
        quarter_round(state, 3, 4, 9, 14);
    }
}

#[inline(always)]
fn load_le_u32(slice: &[u8]) -> u32 {
    u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
}

/// Compute one 64-byte RFC 8439 ChaCha20 keystream block.
pub fn chacha20_block(
    key: &[u8; KEY_SIZE],
    counter: u32,
    nonce: &[u8; IETF_NONCE_SIZE],
) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[0] = SIGMA[0];
    initial[1] = SIGMA[1];
    initial[2] = SIGMA[2];
    initial[3] = SIGMA[3];
    for idx in 0..8 {
        initial[4 + idx] = load_le_u32(&key[idx * 4..idx * 4 + 4]);
    }
    initial[12] = counter;
    initial[13] = load_le_u32(&nonce[0..4]);
    initial[14] = load_le_u32(&nonce[4..8]);
    initial[15] = load_le_u32(&nonce[8..12]);

    let mut working = initial;
    chacha20_rounds(&mut working);

    let mut out = [0u8; 64];
    for idx in 0..16 {
        let word = working[idx].wrapping_add(initial[idx]);
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }

    volatile_zero_u32(&mut working);
    volatile_zero_u32(&mut initial);
    out
}

/// XOR `input` with the RFC 8439 ChaCha20 keystream starting at `initial_counter` into `out`.
pub fn chacha20_xor(
    key: &[u8; KEY_SIZE],
    initial_counter: u32,
    nonce: &[u8; IETF_NONCE_SIZE],
    input: &[u8],
    out: &mut [u8],
) -> Result<(), CircuitError> {
    if out.len() < input.len() {
        return Err(CircuitError::OutputBufferTooSmall);
    }
    let blocks_needed = input.len().div_ceil(64) as u64;
    if u64::from(initial_counter) + blocks_needed > (u64::from(u32::MAX) + 1) {
        return Err(CircuitError::OutputTooLarge);
    }

    let mut counter = initial_counter;
    let mut offset = 0usize;
    while offset < input.len() {
        let mut ks = chacha20_block(key, counter, nonce);
        let take = core::cmp::min(64, input.len() - offset);
        for idx in 0..take {
            out[offset + idx] = input[offset + idx] ^ ks[idx];
        }
        volatile_zero(&mut ks);
        offset += take;
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// Derive a 32-byte HChaCha20 subkey per `draft-irtf-cfrg-xchacha` Section 2.2.
pub fn hchacha20(key: &[u8; KEY_SIZE], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut state = [0u32; 16];
    state[0] = SIGMA[0];
    state[1] = SIGMA[1];
    state[2] = SIGMA[2];
    state[3] = SIGMA[3];
    for idx in 0..8 {
        state[4 + idx] = load_le_u32(&key[idx * 4..idx * 4 + 4]);
    }
    state[12] = load_le_u32(&nonce16[0..4]);
    state[13] = load_le_u32(&nonce16[4..8]);
    state[14] = load_le_u32(&nonce16[8..12]);
    state[15] = load_le_u32(&nonce16[12..16]);

    chacha20_rounds(&mut state);

    let mut subkey = [0u8; 32];
    for idx in 0..4 {
        subkey[idx * 4..idx * 4 + 4].copy_from_slice(&state[idx].to_le_bytes());
    }
    for idx in 0..4 {
        subkey[16 + idx * 4..16 + idx * 4 + 4].copy_from_slice(&state[12 + idx].to_le_bytes());
    }

    volatile_zero_u32(&mut state);
    subkey
}

/// Constant-time Poly1305 authenticator using 5x26-bit limbs (RFC 8439 Section 2.5).
pub struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
    pad: [u32; 4],
    buffer: [u8; 16],
    buffer_len: usize,
}

impl Poly1305 {
    /// Initialize Poly1305 from a 32-byte one-time key `r || s`.
    pub fn new(one_time_key: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&one_time_key[..16]);
        // RFC 8439 Section 2.5 clamping
        r_bytes[3] &= 15;
        r_bytes[7] &= 15;
        r_bytes[11] &= 15;
        r_bytes[15] &= 15;
        r_bytes[4] &= 252;
        r_bytes[8] &= 252;
        r_bytes[12] &= 252;

        let t0 = load_le_u32(&r_bytes[0..4]);
        let t1 = load_le_u32(&r_bytes[4..8]);
        let t2 = load_le_u32(&r_bytes[8..12]);
        let t3 = load_le_u32(&r_bytes[12..16]);
        volatile_zero(&mut r_bytes);

        let r0 = t0 & 0x03ff_ffff;
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff;
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff;
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff;
        let r4 = (t3 >> 8) & 0x03ff_ffff;

        let pad = [
            load_le_u32(&one_time_key[16..20]),
            load_le_u32(&one_time_key[20..24]),
            load_le_u32(&one_time_key[24..28]),
            load_le_u32(&one_time_key[28..32]),
        ];

        Self {
            r: [r0, r1, r2, r3, r4],
            s: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            h: [0u32; 5],
            pad,
            buffer: [0u8; 16],
            buffer_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 16], hibit: u32) {
        let t0 = load_le_u32(&block[0..4]);
        let t1 = load_le_u32(&block[4..8]);
        let t2 = load_le_u32(&block[8..12]);
        let t3 = load_le_u32(&block[12..16]);

        let h0 = u64::from(self.h[0] + (t0 & 0x03ff_ffff));
        let h1 = u64::from(self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff));
        let h2 = u64::from(self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff));
        let h3 = u64::from(self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff));
        let h4 = u64::from(self.h[4] + ((t3 >> 8) | hibit));

        let r0 = u64::from(self.r[0]);
        let r1 = u64::from(self.r[1]);
        let r2 = u64::from(self.r[2]);
        let r3 = u64::from(self.r[3]);
        let r4 = u64::from(self.r[4]);

        let s1 = u64::from(self.s[0]);
        let s2 = u64::from(self.s[1]);
        let s3 = u64::from(self.s[2]);
        let s4 = u64::from(self.s[3]);

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        let mut new_h0 = (d0 as u32) & 0x03ff_ffff;
        d1 += c;

        c = d1 >> 26;
        let mut new_h1 = (d1 as u32) & 0x03ff_ffff;
        d2 += c;

        c = d2 >> 26;
        let new_h2 = (d2 as u32) & 0x03ff_ffff;
        d3 += c;

        c = d3 >> 26;
        let new_h3 = (d3 as u32) & 0x03ff_ffff;
        d4 += c;

        c = d4 >> 26;
        let new_h4 = (d4 as u32) & 0x03ff_ffff;
        new_h0 += (c as u32) * 5;

        let c0 = new_h0 >> 26;
        new_h0 &= 0x03ff_ffff;
        new_h1 += c0;

        self.h = [new_h0, new_h1, new_h2, new_h3, new_h4];
    }

    /// Feed arbitrary bytes into the Poly1305 accumulator.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.buffer_len > 0 {
            let needed = 16 - self.buffer_len;
            if data.len() < needed {
                self.buffer[self.buffer_len..self.buffer_len + data.len()].copy_from_slice(data);
                self.buffer_len += data.len();
                return;
            }
            self.buffer[self.buffer_len..16].copy_from_slice(&data[..needed]);
            let mut block = self.buffer;
            self.process_block(&block, 1u32 << 24);
            volatile_zero(&mut block);
            self.buffer_len = 0;
            data = &data[needed..];
        }

        let mut chunks = data.chunks_exact(16);
        for chunk in &mut chunks {
            let block: &[u8; 16] = chunk
                .try_into()
                .expect("chunks_exact yields 16-byte blocks");
            self.process_block(block, 1u32 << 24);
        }

        let remainder = chunks.remainder();
        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffer_len = remainder.len();
        }
    }

    /// Pad with zeroes to a 16-byte boundary as required by RFC 8439 AEAD construction.
    pub fn pad16(&mut self, data_len: usize) {
        let rem = data_len % 16;
        if rem != 0 {
            let zeros = [0u8; 16];
            self.update(&zeros[..16 - rem]);
        }
    }

    /// Finalize the 16-byte Poly1305 tag in constant time and scrub internal state.
    pub fn finalize(mut self) -> [u8; TAG_SIZE] {
        if self.buffer_len > 0 {
            let mut block = [0u8; 16];
            block[..self.buffer_len].copy_from_slice(&self.buffer[..self.buffer_len]);
            block[self.buffer_len] = 1;
            self.process_block(&block, 0);
            volatile_zero(&mut block);
        }

        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;

        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;

        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;

        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;

        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Compute g = h + 5 - 2^130 for constant-time modular reduction.
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;

        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;

        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;

        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;

        let mut g4 = h4.wrapping_add(c).wrapping_sub(1u32 << 26);

        // Select g if h >= 2^130 - 5 (g4 sign bit is 0), else keep h.
        let mut mask = (g4 >> 31).wrapping_sub(1);
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        g4 &= mask;
        mask = !mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;

        // Pack 26-bit limbs into four 32-bit words (mod 2^128).
        let w0 = h0 | (h1 << 26);
        let w1 = (h1 >> 6) | (h2 << 20);
        let w2 = (h2 >> 12) | (h3 << 14);
        let w3 = (h3 >> 18) | (h4 << 8);

        // Add s = pad mod 2^128.
        let mut f = u64::from(w0) + u64::from(self.pad[0]);
        let f0 = f as u32;
        f = u64::from(w1) + u64::from(self.pad[1]) + (f >> 32);
        let f1 = f as u32;
        f = u64::from(w2) + u64::from(self.pad[2]) + (f >> 32);
        let f2 = f as u32;
        f = u64::from(w3) + u64::from(self.pad[3]) + (f >> 32);
        let f3 = f as u32;

        let mut tag = [0u8; TAG_SIZE];
        tag[0..4].copy_from_slice(&f0.to_le_bytes());
        tag[4..8].copy_from_slice(&f1.to_le_bytes());
        tag[8..12].copy_from_slice(&f2.to_le_bytes());
        tag[12..16].copy_from_slice(&f3.to_le_bytes());
        tag
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        volatile_zero_u32(&mut self.r);
        volatile_zero_u32(&mut self.s);
        volatile_zero_u32(&mut self.h);
        volatile_zero_u32(&mut self.pad);
        volatile_zero(&mut self.buffer);
        self.buffer_len = 0;
    }
}

/// One-shot RFC 8439 Poly1305 MAC.
pub fn poly1305_mac(one_time_key: &[u8; 32], message: &[u8]) -> [u8; TAG_SIZE] {
    let mut mac = Poly1305::new(one_time_key);
    mac.update(message);
    mac.finalize()
}

/// Constant-time equality comparison for 16-byte authentication tags.
pub fn ct_eq_16(a: &[u8; TAG_SIZE], b: &[u8; TAG_SIZE]) -> bool {
    let mut diff: u8 = 0;
    for idx in 0..TAG_SIZE {
        diff |= a[idx] ^ b[idx];
    }
    core::hint::black_box(diff) == 0
}

fn compute_aead_tag(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; TAG_SIZE] {
    let mut mac = Poly1305::new(otk);
    mac.update(aad);
    mac.pad16(aad.len());
    mac.update(ciphertext);
    mac.pad16(ciphertext.len());
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.finalize()
}

/// Seal `plaintext` and `aad` under RFC 8439 ChaCha20-Poly1305 (12-byte nonce).
///
/// Writes `ciphertext || tag` into `out` and returns `plaintext.len() + 16`.
pub fn chacha20_poly1305_seal(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; IETF_NONCE_SIZE],
    plaintext: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<usize, CircuitError> {
    let total_len = plaintext
        .len()
        .checked_add(TAG_SIZE)
        .ok_or(CircuitError::OutputTooLarge)?;
    if out.len() < total_len {
        return Err(CircuitError::OutputBufferTooSmall);
    }

    let mut otk_block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    volatile_zero(&mut otk_block);

    let res = chacha20_xor(key, 1, nonce, plaintext, &mut out[..plaintext.len()]);
    if let Err(err) = res {
        volatile_zero(&mut otk);
        volatile_zero(&mut out[..total_len]);
        return Err(err);
    }

    let tag = compute_aead_tag(&otk, aad, &out[..plaintext.len()]);
    volatile_zero(&mut otk);
    out[plaintext.len()..total_len].copy_from_slice(&tag);
    Ok(total_len)
}

/// Authenticate and decrypt `ciphertext_and_tag` under RFC 8439 ChaCha20-Poly1305.
///
/// Verifies the Poly1305 tag strictly BEFORE decrypting into `out`. On tag
/// mismatch, scrubs `out` and returns [`CircuitError::AuthFailed`].
pub fn chacha20_poly1305_open(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; IETF_NONCE_SIZE],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<usize, CircuitError> {
    if ciphertext_and_tag.len() < TAG_SIZE {
        volatile_zero(out);
        return Err(CircuitError::AuthFailed);
    }
    let ct_len = ciphertext_and_tag.len() - TAG_SIZE;
    if out.len() < ct_len {
        return Err(CircuitError::OutputBufferTooSmall);
    }

    let ciphertext = &ciphertext_and_tag[..ct_len];
    let mut provided_tag = [0u8; TAG_SIZE];
    provided_tag.copy_from_slice(&ciphertext_and_tag[ct_len..]);

    let mut otk_block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    volatile_zero(&mut otk_block);

    let mut expected_tag = compute_aead_tag(&otk, aad, ciphertext);
    volatile_zero(&mut otk);

    let valid = ct_eq_16(&expected_tag, &provided_tag);
    volatile_zero(&mut expected_tag);
    volatile_zero(&mut provided_tag);

    if !valid {
        volatile_zero(&mut out[..ct_len]);
        return Err(CircuitError::AuthFailed);
    }

    let dec_res = chacha20_xor(key, 1, nonce, ciphertext, &mut out[..ct_len]);
    if let Err(err) = dec_res {
        volatile_zero(&mut out[..ct_len]);
        return Err(err);
    }
    Ok(ct_len)
}

/// Seal `plaintext` and `aad` under XChaCha20-Poly1305 (`draft-irtf-cfrg-xchacha`).
///
/// Writes `ciphertext || tag` into `out` (which must have length `>= plaintext.len() + 16`)
/// and returns the number of bytes written.
pub fn xchacha20_poly1305_seal(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; XNONCE_SIZE],
    plaintext: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<usize, CircuitError> {
    let mut h_nonce = [0u8; 16];
    h_nonce.copy_from_slice(&nonce[..16]);
    let mut subkey = hchacha20(key, &h_nonce);
    volatile_zero(&mut h_nonce);

    let mut ietf_nonce = [0u8; IETF_NONCE_SIZE];
    ietf_nonce[4..12].copy_from_slice(&nonce[16..24]);

    let result = chacha20_poly1305_seal(&subkey, &ietf_nonce, plaintext, aad, out);
    volatile_zero(&mut subkey);
    volatile_zero(&mut ietf_nonce);
    result
}

/// Authenticate and decrypt `ciphertext_and_tag` under XChaCha20-Poly1305.
///
/// Verifies the Poly1305 tag strictly BEFORE decrypting into `out`; on tag
/// mismatch wipes `out` and returns [`CircuitError::AuthFailed`].
pub fn xchacha20_poly1305_open(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; XNONCE_SIZE],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<usize, CircuitError> {
    let mut h_nonce = [0u8; 16];
    h_nonce.copy_from_slice(&nonce[..16]);
    let mut subkey = hchacha20(key, &h_nonce);
    volatile_zero(&mut h_nonce);

    let mut ietf_nonce = [0u8; IETF_NONCE_SIZE];
    ietf_nonce[4..12].copy_from_slice(&nonce[16..24]);

    let result = chacha20_poly1305_open(&subkey, &ietf_nonce, ciphertext_and_tag, aad, out);
    volatile_zero(&mut subkey);
    volatile_zero(&mut ietf_nonce);
    result
}

#[cfg(test)]
mod tests {
    use super::{
        chacha20_block, chacha20_poly1305_open, chacha20_poly1305_seal, ct_eq_16, hchacha20,
        poly1305_mac, xchacha20_poly1305_open, xchacha20_poly1305_seal,
    };
    use crate::circuit::CircuitError;

    fn from_hex(hex: &str) -> Vec<u8> {
        let cleaned: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(cleaned.len() % 2, 0);
        (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    #[test]
    fn rfc8439_section_2_3_2_chacha20_block_vector() {
        let key: [u8; 32] =
            from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .try_into()
                .expect("32-byte key");
        let nonce: [u8; 12] = from_hex("000000090000004a00000000")
            .try_into()
            .expect("12-byte nonce");
        let expected = from_hex(
            "10f1e7e4d13b5915500fdd1fa32071c4\
             c7d1f4c733c068030422aa9ac3d46c4e\
             d2826446079faa0914c2d705d98b02a2\
             b5129cd1de164eb9cbd083e8a2503c4e",
        );
        let block = chacha20_block(&key, 1, &nonce);
        assert_eq!(block.as_slice(), expected.as_slice());
    }

    #[test]
    fn rfc8439_section_2_5_2_poly1305_vector() {
        let key: [u8; 32] =
            from_hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
                .try_into()
                .expect("32-byte otk");
        let msg = b"Cryptographic Forum Research Group";
        let expected = from_hex("a8061dc1305136c6c22b8baf0c0127a9");
        let tag = poly1305_mac(&key, msg);
        assert_eq!(tag.as_slice(), expected.as_slice());
    }

    #[test]
    fn rfc8439_section_2_8_2_chacha20_poly1305_aead_vector() {
        let key: [u8; 32] =
            from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .expect("32-byte key");
        let nonce: [u8; 12] = from_hex("070000004041424344454647")
            .try_into()
            .expect("12-byte nonce");
        let aad = from_hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = from_hex(
            "d31a8d34648e60db7b86afbc53ef7ec2\
             a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b\
             1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58\
             fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b\
             6116",
        );
        let expected_tag = from_hex("1ae10b594f09e26a7e902ecbd0600691");

        let mut sealed = vec![0u8; plaintext.len() + 16];
        let written = chacha20_poly1305_seal(&key, &nonce, plaintext, &aad, &mut sealed)
            .expect("seal succeeds");
        assert_eq!(written, plaintext.len() + 16);
        assert_eq!(&sealed[..plaintext.len()], expected_ct.as_slice());
        assert_eq!(&sealed[plaintext.len()..], expected_tag.as_slice());

        let mut opened = vec![0u8; plaintext.len()];
        let pt_len = chacha20_poly1305_open(&key, &nonce, &sealed, &aad, &mut opened)
            .expect("open succeeds");
        assert_eq!(pt_len, plaintext.len());
        assert_eq!(opened.as_slice(), plaintext);
    }

    #[test]
    fn draft_xchacha_section_2_2_1_hchacha20_vector() {
        let key: [u8; 32] =
            from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .try_into()
                .expect("32-byte key");
        let nonce16: [u8; 16] = from_hex("000000090000004a0000000031415927")
            .try_into()
            .expect("16-byte nonce");
        let expected = from_hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
        let subkey = hchacha20(&key, &nonce16);
        assert_eq!(subkey.as_slice(), expected.as_slice());
    }

    #[test]
    fn draft_xchacha_section_a_3_1_xchacha20_poly1305_vector() {
        let key: [u8; 32] =
            from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .expect("32-byte key");
        let nonce: [u8; 24] = from_hex("404142434445464748494a4b4c4d4e4f5051525354555657")
            .try_into()
            .expect("24-byte nonce");
        let aad = from_hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = from_hex(
            "bd6d179d3e83d43b9576579493c0e939\
             572a1700252bfaccbed2902c21396cbb\
             731c7f1b0b4aa6440bf3a82f4eda7e39\
             ae64c6708c54c216cb96b72e1213b452\
             2f8c9ba40db5d945b11b69b982c1bb9e\
             3f3fac2bc369488f76b2383565d3fff9\
             21f9664c97637da9768812f615c68b13\
             b52e",
        );
        let expected_tag = from_hex("c0875924c1c7987947deafd8780acf49");

        let mut sealed = vec![0u8; plaintext.len() + 16];
        let written = xchacha20_poly1305_seal(&key, &nonce, plaintext, &aad, &mut sealed)
            .expect("xchacha seal succeeds");
        assert_eq!(written, plaintext.len() + 16);
        assert_eq!(&sealed[..plaintext.len()], expected_ct.as_slice());
        assert_eq!(&sealed[plaintext.len()..], expected_tag.as_slice());

        let mut opened = vec![0u8; plaintext.len()];
        let pt_len = xchacha20_poly1305_open(&key, &nonce, &sealed, &aad, &mut opened)
            .expect("xchacha open succeeds");
        assert_eq!(pt_len, plaintext.len());
        assert_eq!(opened.as_slice(), plaintext);

        // Tampered tag must fail and wipe output buffer.
        let mut tampered = sealed.clone();
        tampered[plaintext.len()] ^= 0x01;
        let mut dirty = vec![0xFFu8; plaintext.len()];
        let err = xchacha20_poly1305_open(&key, &nonce, &tampered, &aad, &mut dirty);
        assert_eq!(err, Err(CircuitError::AuthFailed));
        assert!(dirty.iter().all(|&b| b == 0));

        // Tampered AAD must also fail.
        let mut bad_aad = aad.clone();
        bad_aad[0] ^= 0x80;
        let err2 = xchacha20_poly1305_open(&key, &nonce, &sealed, &bad_aad, &mut dirty);
        assert_eq!(err2, Err(CircuitError::AuthFailed));
    }

    #[test]
    fn ct_eq_16_detects_single_bit_difference() {
        let a = [0x42u8; 16];
        assert!(ct_eq_16(&a, &a));
        for byte_idx in 0..16 {
            for bit in 0..8 {
                let mut b = a;
                b[byte_idx] ^= 1u8 << bit;
                assert!(!ct_eq_16(&a, &b));
            }
        }
    }

    #[test]
    fn poly1305_modular_reduction_at_2_130_minus_5_boundary() {
        // Case 1: h == 2^130 - 5 exactly (r = 1, s = 0, two blocks summing with hibits to 2^130 - 5).
        // Final reduction must select g = 0 across all 5 limbs (including h4), yielding tag = 0^16.
        let mut key_r1 = [0u8; 32];
        key_r1[0] = 1;
        let mut msg_eq = [0xffu8; 32];
        msg_eq[16] = 0xfc;
        assert_eq!(poly1305_mac(&key_r1, &msg_eq), [0u8; 16]);

        // Case 2: h == 2^130 - 4 (r = 2, s = 0, msg = 0xfe || 0xff*15).
        // ((2^128 - 2) + 2^128) * 2 = 2^130 - 4 == 1 mod (2^130 - 5), yielding tag = 01 || 00*15.
        let mut key_r2 = [0u8; 32];
        key_r2[0] = 2;
        let mut msg_gt = [0xffu8; 16];
        msg_gt[0] = 0xfe;
        let mut expected_one = [0u8; 16];
        expected_one[0] = 0x01;
        assert_eq!(poly1305_mac(&key_r2, &msg_gt), expected_one);

        // Case 3: h == 2^130 - 6 (just below modulus, must keep h without subtracting 2^130 - 5).
        // (2^130 - 6) mod 2^128 = 2^128 - 6 = 0xfa || 0xff*15.
        let mut msg_lt = [0xffu8; 32];
        msg_lt[16] = 0xfb;
        let mut expected_lt = [0xffu8; 16];
        expected_lt[0] = 0xfa;
        assert_eq!(poly1305_mac(&key_r1, &msg_lt), expected_lt);
    }

    #[test]
    fn xchacha20_poly1305_vector_hitting_h_ge_2_130_minus_5() {
        // Deterministic XChaCha20-Poly1305 vector crafted for key=0x11*32, nonce=0x22*24
        // so that the Poly1305 accumulator reaches h >= 2^130 - 5 prior to final reduction.
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 24];
        let aad = from_hex("000000000000000000000000000000004dddddaf2ee7448702c6e50286ff7a0c");
        let expected_tag = from_hex("2740f7ffdf600c5d03b172cb1cefe82a");

        let mut sealed = [0u8; 16];
        let written = xchacha20_poly1305_seal(&key, &nonce, b"", &aad, &mut sealed)
            .expect("xchacha seal succeeds");
        assert_eq!(written, 16);
        assert_eq!(sealed.as_slice(), expected_tag.as_slice());

        let mut opened = [];
        let pt_len = xchacha20_poly1305_open(&key, &nonce, &sealed, &aad, &mut opened)
            .expect("xchacha open succeeds");
        assert_eq!(pt_len, 0);
    }
}
