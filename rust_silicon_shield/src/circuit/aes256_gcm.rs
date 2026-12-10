//! Pure zero-crate constant-time FIPS 197 AES-256 and NIST SP 800-38D AES-256-GCM AEAD.
//!
//! Design invariants:
//! - Zero secret-dependent memory lookups or branches: the AES SubBytes S-box is
//!   computed purely algebraically in `GF(2^8) = GF(2)[x]/(x^8 + x^4 + x^3 + x + 1)`
//!   via branchless Fermat inversion (`x^254`) and affine mixing.
//! - GHASH delegates to the crate's constant-loop [`crate::gf128::ghash`].
//! - Decryption verifies the 16-byte authentication tag via constant-time [`ct_eq_16`]
//!   BEFORE decrypting any ciphertext bytes; on mismatch `out` is volatile-zeroed.
//! - All round keys, hash subkeys, counter blocks, and tags are volatile-zeroed.

use crate::circuit::mem_hygiene::volatile_zero;
use crate::circuit::xchacha20_poly1305::ct_eq_16;
use crate::circuit::CircuitError;
use crate::gf128::ghash;

/// AES-256 key length in bytes.
pub const KEY_SIZE: usize = 32;
/// NIST SP 800-38D recommended GCM nonce length in bytes (96 bits).
pub const NONCE_SIZE: usize = 12;
/// GCM authentication tag length in bytes (128 bits).
pub const TAG_SIZE: usize = 16;
/// AES block size in bytes.
const BLOCK_SIZE: usize = 16;
/// Number of AES-256 rounds.
const AES256_ROUNDS: usize = 14;
/// Maximum plaintext length permitted by NIST SP 800-38D (`(2^32 - 2) * 16` bytes).
pub const MAX_GCM_PLAINTEXT_LEN: u64 = ((1u64 << 32) - 2) * (BLOCK_SIZE as u64);
/// Maximum AAD length permitted by NIST SP 800-38D (`(2^64 - 1)` bits = `2^61 - 1` bytes).
pub const MAX_GCM_AAD_LEN: u64 = crate::gf128::MAX_GCM_AAD_LEN;

/// Branchless multiplication in `GF(2^8)` modulo `x^8 + x^4 + x^3 + x + 1` (`0x11b`).
#[inline(always)]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc: u8 = 0;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        acc ^= a & mask;
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1bu8 & hi);
        b >>= 1;
    }
    acc
}

/// Branchless squaring in `GF(2^8)` modulo `0x11b`.
#[inline(always)]
fn gf_sq(a: u8) -> u8 {
    gf_mul(a, a)
}

/// Branchless `GF(2^8)` multiplicative inverse (`a^254`; maps `0 -> 0`).
#[inline(always)]
fn gf_inv(a: u8) -> u8 {
    let a2 = gf_sq(a);
    let a3 = gf_mul(a2, a);
    let a6 = gf_sq(a3);
    let a12 = gf_sq(a6);
    let a15 = gf_mul(a12, a3);
    let a30 = gf_sq(a15);
    let a60 = gf_sq(a30);
    let a120 = gf_sq(a60);
    let a240 = gf_sq(a120);
    let a252 = gf_mul(a240, a12);
    gf_mul(a252, a2)
}

/// Constant-time FIPS 197 AES S-box with zero lookup tables.
#[inline(always)]
fn sbox_ct(x: u8) -> u8 {
    let inv = gf_inv(x);
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

/// Multiply a byte by `x` (`2`) in `GF(2^8)` modulo `0x11b` without branches.
#[inline(always)]
fn xtime(a: u8) -> u8 {
    let hi = 0u8.wrapping_sub(a >> 7);
    (a << 1) ^ (0x1bu8 & hi)
}

/// Expanded AES-256 round key schedule (15 x 16-byte round keys), scrubbed on drop.
struct Aes256KeySchedule {
    round_keys: [[u8; BLOCK_SIZE]; AES256_ROUNDS + 1],
}

impl Aes256KeySchedule {
    /// Expand a 32-byte key into 15 round keys per FIPS 197 Section 5.2 (`Nk = 8, Nr = 14`).
    fn expand(key: &[u8; KEY_SIZE]) -> Self {
        const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

        let mut words = [[0u8; 4]; 60];
        for i in 0..8 {
            words[i].copy_from_slice(&key[i * 4..i * 4 + 4]);
        }

        for i in 8..60 {
            let mut temp = words[i - 1];
            if i % 8 == 0 {
                // RotWord + SubWord + Rcon
                temp = [
                    sbox_ct(temp[1]) ^ RCON[(i / 8) - 1],
                    sbox_ct(temp[2]),
                    sbox_ct(temp[3]),
                    sbox_ct(temp[0]),
                ];
            } else if i % 8 == 4 {
                // SubWord only
                temp = [
                    sbox_ct(temp[0]),
                    sbox_ct(temp[1]),
                    sbox_ct(temp[2]),
                    sbox_ct(temp[3]),
                ];
            }
            for b in 0..4 {
                words[i][b] = words[i - 8][b] ^ temp[b];
            }
            volatile_zero(&mut temp);
        }

        let mut round_keys = [[0u8; BLOCK_SIZE]; AES256_ROUNDS + 1];
        for (r, rk) in round_keys.iter_mut().enumerate() {
            for col in 0..4 {
                rk[col * 4..col * 4 + 4].copy_from_slice(&words[r * 4 + col]);
            }
        }
        for w in &mut words {
            volatile_zero(w);
        }
        Self { round_keys }
    }

    /// Encrypt a single 16-byte block in place using FIPS 197 AES-256.
    fn encrypt_block(&self, block: &[u8; BLOCK_SIZE]) -> [u8; BLOCK_SIZE] {
        let mut s = *block;
        add_round_key(&mut s, &self.round_keys[0]);

        for rk in &self.round_keys[1..AES256_ROUNDS] {
            sub_bytes(&mut s);
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, rk);
        }

        sub_bytes(&mut s);
        shift_rows(&mut s);
        add_round_key(&mut s, &self.round_keys[AES256_ROUNDS]);
        s
    }
}

impl Drop for Aes256KeySchedule {
    fn drop(&mut self) {
        for rk in &mut self.round_keys {
            volatile_zero(rk);
        }
    }
}

#[inline(always)]
fn add_round_key(state: &mut [u8; BLOCK_SIZE], rk: &[u8; BLOCK_SIZE]) {
    for i in 0..BLOCK_SIZE {
        state[i] ^= rk[i];
    }
}

#[inline(always)]
fn sub_bytes(state: &mut [u8; BLOCK_SIZE]) {
    for byte in state.iter_mut() {
        *byte = sbox_ct(*byte);
    }
}

#[inline(always)]
fn shift_rows(s: &mut [u8; BLOCK_SIZE]) {
    // Row 1: shift left by 1
    let t1 = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t1;

    // Row 2: shift left by 2
    s.swap(2, 10);
    s.swap(6, 14);

    // Row 3: shift left by 3 (right by 1)
    let t3 = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t3;
}

#[inline(always)]
fn mix_columns(s: &mut [u8; BLOCK_SIZE]) {
    for col in 0..4 {
        let i = col * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        let t = a0 ^ a1 ^ a2 ^ a3;
        s[i] = a0 ^ t ^ xtime(a0 ^ a1);
        s[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
        s[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
        s[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
    }
}

/// Increment the trailing 32-bit big-endian counter word of a 16-byte GCM counter block.
#[inline(always)]
fn inc32(counter: &mut [u8; BLOCK_SIZE]) {
    let val = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    let next = val.wrapping_add(1);
    counter[12..16].copy_from_slice(&next.to_be_bytes());
}

/// Execute NIST SP 800-38D GCTR starting from `initial_counter`.
fn gctr_xor(
    sched: &Aes256KeySchedule,
    initial_counter: &[u8; BLOCK_SIZE],
    input: &[u8],
    output: &mut [u8],
) {
    let mut cb = *initial_counter;
    let mut offset = 0usize;
    while offset < input.len() {
        let mut ks = sched.encrypt_block(&cb);
        let take = core::cmp::min(BLOCK_SIZE, input.len() - offset);
        for i in 0..take {
            output[offset + i] = input[offset + i] ^ ks[i];
        }
        volatile_zero(&mut ks);
        inc32(&mut cb);
        offset += take;
    }
    volatile_zero(&mut cb);
}

/// Seal `plaintext` and `aad` using constant-time AES-256-GCM (96-bit nonce).
///
/// Writes `ciphertext || tag(16)` into `out` and returns `plaintext.len() + 16`.
pub fn aes256_gcm_seal(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    plaintext: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<usize, CircuitError> {
    if (plaintext.len() as u64) > MAX_GCM_PLAINTEXT_LEN || (aad.len() as u64) > MAX_GCM_AAD_LEN {
        return Err(CircuitError::OutputTooLarge);
    }
    let total_len = plaintext
        .len()
        .checked_add(TAG_SIZE)
        .ok_or(CircuitError::OutputTooLarge)?;
    if out.len() < total_len {
        return Err(CircuitError::OutputBufferTooSmall);
    }

    let sched = Aes256KeySchedule::expand(key);
    let mut h = sched.encrypt_block(&[0u8; BLOCK_SIZE]);

    let mut j0 = [0u8; BLOCK_SIZE];
    j0[..NONCE_SIZE].copy_from_slice(nonce);
    j0[15] = 1;

    let mut ctr = j0;
    inc32(&mut ctr);
    gctr_xor(&sched, &ctr, plaintext, &mut out[..plaintext.len()]);
    volatile_zero(&mut ctr);

    let mut ghash_s = ghash(&h, aad, &out[..plaintext.len()]);
    let mut j0_mask = sched.encrypt_block(&j0);
    for i in 0..TAG_SIZE {
        out[plaintext.len() + i] = ghash_s[i] ^ j0_mask[i];
    }

    volatile_zero(&mut h);
    volatile_zero(&mut j0);
    volatile_zero(&mut ghash_s);
    volatile_zero(&mut j0_mask);
    Ok(total_len)
}

/// Authenticate and decrypt `ciphertext_and_tag` with `aad` using constant-time AES-256-GCM.
///
/// Verifies the 16-byte authentication tag in constant time BEFORE decrypting any
/// plaintext. On authentication failure, `out` is volatile-zeroed and
/// [`CircuitError::AuthFailed`] is returned.
pub fn aes256_gcm_open(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<usize, CircuitError> {
    if (aad.len() as u64) > MAX_GCM_AAD_LEN {
        volatile_zero(out);
        return Err(CircuitError::OutputTooLarge);
    }
    if ciphertext_and_tag.len() < TAG_SIZE {
        volatile_zero(out);
        return Err(CircuitError::AuthFailed);
    }
    let ct_len = ciphertext_and_tag.len() - TAG_SIZE;
    if (ct_len as u64) > MAX_GCM_PLAINTEXT_LEN {
        volatile_zero(out);
        return Err(CircuitError::OutputTooLarge);
    }
    if out.len() < ct_len {
        return Err(CircuitError::OutputBufferTooSmall);
    }

    let ct = &ciphertext_and_tag[..ct_len];
    let mut provided_tag = [0u8; TAG_SIZE];
    provided_tag.copy_from_slice(&ciphertext_and_tag[ct_len..]);

    let sched = Aes256KeySchedule::expand(key);
    let mut h = sched.encrypt_block(&[0u8; BLOCK_SIZE]);

    let mut j0 = [0u8; BLOCK_SIZE];
    j0[..NONCE_SIZE].copy_from_slice(nonce);
    j0[15] = 1;

    let mut ghash_s = ghash(&h, aad, ct);
    let mut j0_mask = sched.encrypt_block(&j0);
    let mut expected_tag = [0u8; TAG_SIZE];
    for i in 0..TAG_SIZE {
        expected_tag[i] = ghash_s[i] ^ j0_mask[i];
    }

    let tag_ok = ct_eq_16(&expected_tag, &provided_tag);
    volatile_zero(&mut h);
    volatile_zero(&mut ghash_s);
    volatile_zero(&mut j0_mask);
    volatile_zero(&mut expected_tag);
    volatile_zero(&mut provided_tag);

    if !tag_ok {
        volatile_zero(&mut j0);
        volatile_zero(&mut out[..ct_len]);
        return Err(CircuitError::AuthFailed);
    }

    let mut ctr = j0;
    inc32(&mut ctr);
    gctr_xor(&sched, &ctr, ct, &mut out[..ct_len]);
    volatile_zero(&mut ctr);
    volatile_zero(&mut j0);
    Ok(ct_len)
}

#[cfg(test)]
mod tests {
    use super::{aes256_gcm_open, aes256_gcm_seal, sbox_ct, Aes256KeySchedule, TAG_SIZE};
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

    #[test]
    fn algebraic_sbox_and_fips197_aes256_block_vector() {
        // Spot-check FIPS 197 S-box boundary entries.
        assert_eq!(sbox_ct(0x00), 0x63);
        assert_eq!(sbox_ct(0x01), 0x7c);
        assert_eq!(sbox_ct(0x53), 0xed);
        assert_eq!(sbox_ct(0xff), 0x16);

        // FIPS 197 Appendix C.3 AES-256 test vector.
        let key: [u8; 32] =
            from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .try_into()
                .expect("32 bytes");
        let pt: [u8; 16] = from_hex("00112233445566778899aabbccddeeff")
            .try_into()
            .expect("16 bytes");
        let expected_ct: [u8; 16] = from_hex("8ea2b7ca516745bfeafc49904b496089")
            .try_into()
            .expect("16 bytes");

        let sched = Aes256KeySchedule::expand(&key);
        assert_eq!(sched.encrypt_block(&pt), expected_ct);
    }

    #[test]
    fn nist_sp800_38d_aes256_gcm_test_cases_13_to_16() {
        // Test Case 13: K = 0^256, IV = 0^96, P = empty, AAD = empty
        let k13 = [0u8; 32];
        let iv13 = [0u8; 12];
        let expected_t13 = from_hex("530f8afbc74536b9a963b4f1c4cb738b");
        let mut out13 = [0u8; TAG_SIZE];
        let n13 = aes256_gcm_seal(&k13, &iv13, &[], &[], &mut out13).expect("TC13 seal");
        assert_eq!(n13, TAG_SIZE);
        assert_eq!(out13.as_slice(), expected_t13.as_slice());
        let mut pt13 = [];
        assert_eq!(aes256_gcm_open(&k13, &iv13, &out13, &[], &mut pt13), Ok(0));

        // Test Case 14: K = 0^256, IV = 0^96, P = 0^128, AAD = empty
        let p14 = [0u8; 16];
        let expected_c14 = from_hex("cea7403d4d606b6e074ec5d3baf39d18");
        let expected_t14 = from_hex("d0d1c8a799996bf0265b98b5d48ab919");
        let mut out14 = [0u8; 32];
        let n14 = aes256_gcm_seal(&k13, &iv13, &p14, &[], &mut out14).expect("TC14 seal");
        assert_eq!(n14, 32);
        assert_eq!(&out14[..16], expected_c14.as_slice());
        assert_eq!(&out14[16..], expected_t14.as_slice());
        let mut opened14 = [0xAAu8; 16];
        assert_eq!(
            aes256_gcm_open(&k13, &iv13, &out14, &[], &mut opened14),
            Ok(16)
        );
        assert_eq!(opened14, p14);

        // Test Case 15: 64-byte plaintext, empty AAD
        let k15: [u8; 32] =
            from_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
                .try_into()
                .expect("32 bytes");
        let iv15: [u8; 12] = from_hex("cafebabefacedbaddecaf888")
            .try_into()
            .expect("12 bytes");
        let p15 = from_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let expected_c15 = from_hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
        );
        let expected_t15 = from_hex("b094dac5d93471bdec1a502270e3cc6c");
        let mut out15 = vec![0u8; p15.len() + TAG_SIZE];
        let n15 = aes256_gcm_seal(&k15, &iv15, &p15, &[], &mut out15).expect("TC15 seal");
        assert_eq!(n15, p15.len() + TAG_SIZE);
        assert_eq!(&out15[..p15.len()], expected_c15.as_slice());
        assert_eq!(&out15[p15.len()..], expected_t15.as_slice());
        let mut opened15 = vec![0u8; p15.len()];
        assert_eq!(
            aes256_gcm_open(&k15, &iv15, &out15, &[], &mut opened15),
            Ok(p15.len())
        );
        assert_eq!(opened15, p15);

        // Test Case 16: 60-byte plaintext (non-block-aligned) + 20-byte AAD
        let p16 = from_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad16 = from_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let expected_c16 = from_hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        );
        let expected_t16 = from_hex("76fc6ece0f4e1768cddf8853bb2d551b");
        let mut out16 = vec![0u8; p16.len() + TAG_SIZE];
        let n16 = aes256_gcm_seal(&k15, &iv15, &p16, &aad16, &mut out16).expect("TC16 seal");
        assert_eq!(n16, p16.len() + TAG_SIZE);
        assert_eq!(&out16[..p16.len()], expected_c16.as_slice());
        assert_eq!(&out16[p16.len()..], expected_t16.as_slice());

        let mut opened16 = vec![0u8; p16.len()];
        assert_eq!(
            aes256_gcm_open(&k15, &iv15, &out16, &aad16, &mut opened16),
            Ok(p16.len())
        );
        assert_eq!(opened16, p16);

        // Tamper rejection must fail closed and scrub output buffer.
        let mut tampered_ct = out16.clone();
        tampered_ct[0] ^= 0x01;
        opened16.fill(0xCC);
        assert_eq!(
            aes256_gcm_open(&k15, &iv15, &tampered_ct, &aad16, &mut opened16),
            Err(CircuitError::AuthFailed)
        );
        assert!(opened16.iter().all(|&b| b == 0));

        let mut tampered_aad = aad16.clone();
        tampered_aad[0] ^= 0x80;
        opened16.fill(0xDD);
        assert_eq!(
            aes256_gcm_open(&k15, &iv15, &out16, &tampered_aad, &mut opened16),
            Err(CircuitError::AuthFailed)
        );
        assert!(opened16.iter().all(|&b| b == 0));
    }
}
