//! Zero-crate RFC 6234 / FIPS 180-4 SHA-512, RFC 2104 HMAC-SHA-512,
//! RFC 5869 HKDF-SHA-512, and LIB Circuit Dual-PRF KEM combiner.
//!
//! All sensitive intermediates (message schedules, hash state, HMAC pads, PRK,
//! and OKM staging buffers) are scrubbed via volatile stores before exit/drop.

use crate::circuit::mem_hygiene::{volatile_zero, volatile_zero_u64};
use crate::circuit::CircuitError;

/// SHA-512 digest length in bytes.
pub const SHA512_DIGEST_SIZE: usize = 64;
/// SHA-512 internal compression block size in bytes.
pub const SHA512_BLOCK_SIZE: usize = 128;
/// Maximum RFC 5869 HKDF-Expand output length for SHA-512 (`255 * 64`).
pub const MAX_HKDF_EXPAND_LEN: usize = 255 * SHA512_DIGEST_SIZE;

/// Fixed input sizes matching `tauhaulity/circuit/combiner.py`.
pub const SALT_SIZE: usize = 32;
pub const CLASSICAL_SS_SIZE: usize = 32;
pub const PQC_SS_SIZE: usize = 32;
pub const CLASSICAL_CT_SIZE: usize = 32;
pub const PQC_CT_SIZE: usize = 1568;
pub const FEK_SIZE: usize = 32;
pub const BASE_NONCE_SIZE: usize = 32;
pub const DEFAULT_COMBINER_LABEL: &[u8] = b"LIB-CIRCUIT-V1";

/// FIPS 180-4 Section 5.3.5 initial hash values for SHA-512.
const INITIAL_STATE: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// FIPS 180-4 Section 4.2.3 SHA-512 round constants (first 64 bits of the
/// fractional parts of the cube roots of the first 80 primes).
const ROUND_CONSTANTS: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

/// Streaming RFC 6234 / FIPS 180-4 SHA-512 hasher with volatile zeroization on finalize/drop.
pub struct Sha512 {
    state: [u64; 8],
    buffer: [u8; SHA512_BLOCK_SIZE],
    buffer_len: usize,
    total_len: u128,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    /// Construct a fresh SHA-512 hasher initialized to the FIPS 180-4 IV.
    pub fn new() -> Self {
        Self {
            state: INITIAL_STATE,
            buffer: [0u8; SHA512_BLOCK_SIZE],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Absorb `data` into the SHA-512 state.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self.total_len.wrapping_add(data.len() as u128);

        if self.buffer_len > 0 {
            let needed = SHA512_BLOCK_SIZE - self.buffer_len;
            if data.len() < needed {
                self.buffer[self.buffer_len..self.buffer_len + data.len()].copy_from_slice(data);
                self.buffer_len += data.len();
                return;
            }
            self.buffer[self.buffer_len..SHA512_BLOCK_SIZE].copy_from_slice(&data[..needed]);
            let mut block = self.buffer;
            compress(&mut self.state, &block);
            volatile_zero(&mut block);
            self.buffer_len = 0;
            data = &data[needed..];
        }

        let mut chunks = data.chunks_exact(SHA512_BLOCK_SIZE);
        for chunk in &mut chunks {
            let block: &[u8; SHA512_BLOCK_SIZE] = chunk
                .try_into()
                .expect("chunks_exact yields 128-byte blocks");
            compress(&mut self.state, block);
        }

        let remainder = chunks.remainder();
        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffer_len = remainder.len();
        }
    }

    /// Finalize the SHA-512 digest, scrubbing all internal state before returning.
    pub fn finalize(mut self) -> [u8; SHA512_DIGEST_SIZE] {
        let total_bits = self.total_len.wrapping_mul(8);
        let mut pad_block = [0u8; SHA512_BLOCK_SIZE];
        pad_block[..self.buffer_len].copy_from_slice(&self.buffer[..self.buffer_len]);
        pad_block[self.buffer_len] = 0x80;

        if self.buffer_len >= 112 {
            compress(&mut self.state, &pad_block);
            pad_block.fill(0);
        }

        pad_block[112..128].copy_from_slice(&total_bits.to_be_bytes());
        compress(&mut self.state, &pad_block);
        volatile_zero(&mut pad_block);

        let mut out = [0u8; SHA512_DIGEST_SIZE];
        for (idx, word) in self.state.iter().enumerate() {
            out[idx * 8..idx * 8 + 8].copy_from_slice(&word.to_be_bytes());
        }
        // `Drop` runs here and volatile-zeros `self.state` and `self.buffer`.
        out
    }
}

impl Drop for Sha512 {
    fn drop(&mut self) {
        volatile_zero_u64(&mut self.state);
        volatile_zero(&mut self.buffer);
        self.buffer_len = 0;
        self.total_len = 0;
    }
}

/// SHA-512 compression function over a single 128-byte block.
fn compress(state: &mut [u64; 8], block: &[u8; SHA512_BLOCK_SIZE]) {
    let mut schedule = [0u64; 80];
    for (idx, word) in schedule.iter_mut().take(16).enumerate() {
        let off = idx * 8;
        *word = u64::from_be_bytes([
            block[off],
            block[off + 1],
            block[off + 2],
            block[off + 3],
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]);
    }
    for idx in 16..80 {
        let s0 = schedule[idx - 15].rotate_right(1)
            ^ schedule[idx - 15].rotate_right(8)
            ^ (schedule[idx - 15] >> 7);
        let s1 = schedule[idx - 2].rotate_right(19)
            ^ schedule[idx - 2].rotate_right(61)
            ^ (schedule[idx - 2] >> 6);
        schedule[idx] = schedule[idx - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[idx - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for idx in 0..80 {
        let sigma1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let choose = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(sigma1)
            .wrapping_add(choose)
            .wrapping_add(ROUND_CONSTANTS[idx])
            .wrapping_add(schedule[idx]);
        let sigma0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = sigma0.wrapping_add(majority);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);

    volatile_zero_u64(&mut schedule);
}

/// Compute the one-shot 64-byte SHA-512 digest of `data`.
pub fn sha512(data: &[u8]) -> [u8; SHA512_DIGEST_SIZE] {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher.finalize()
}

/// Compute RFC 2104 HMAC-SHA-512 over `data` using `key`, scrubbing pads before return.
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; SHA512_DIGEST_SIZE] {
    let mut key_block = [0u8; SHA512_BLOCK_SIZE];
    if key.len() > SHA512_BLOCK_SIZE {
        let mut hashed = sha512(key);
        key_block[..SHA512_DIGEST_SIZE].copy_from_slice(&hashed);
        volatile_zero(&mut hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; SHA512_BLOCK_SIZE];
    let mut opad = [0x5cu8; SHA512_BLOCK_SIZE];
    for idx in 0..SHA512_BLOCK_SIZE {
        ipad[idx] ^= key_block[idx];
        opad[idx] ^= key_block[idx];
    }

    let mut inner_hasher = Sha512::new();
    inner_hasher.update(&ipad);
    inner_hasher.update(data);
    let mut inner_digest = inner_hasher.finalize();

    let mut outer_hasher = Sha512::new();
    outer_hasher.update(&opad);
    outer_hasher.update(&inner_digest);
    let tag = outer_hasher.finalize();

    volatile_zero(&mut key_block);
    volatile_zero(&mut ipad);
    volatile_zero(&mut opad);
    volatile_zero(&mut inner_digest);
    tag
}

/// Execute RFC 5869 Section 2.2 HKDF-Extract using HMAC-SHA-512.
///
/// An empty `salt` expands to 64 zero bytes per RFC 5869.
pub fn hkdf_sha512_extract(salt: &[u8], ikm: &[u8]) -> [u8; SHA512_DIGEST_SIZE] {
    if salt.is_empty() {
        let zeros = [0u8; SHA512_DIGEST_SIZE];
        hmac_sha512(&zeros, ikm)
    } else {
        hmac_sha512(salt, ikm)
    }
}

/// Execute RFC 5869 Section 2.3 HKDF-Expand using HMAC-SHA-512.
///
/// Rejects `prk.len() < 64` with [`CircuitError::InvalidPrkLength`] and
/// `out.len() > 255 * 64` with [`CircuitError::OutputTooLarge`].
pub fn hkdf_sha512_expand(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), CircuitError> {
    if prk.len() < SHA512_DIGEST_SIZE {
        return Err(CircuitError::InvalidPrkLength);
    }
    if out.len() > MAX_HKDF_EXPAND_LEN {
        return Err(CircuitError::OutputTooLarge);
    }
    if out.is_empty() {
        return Ok(());
    }

    let mut prev_block = [0u8; SHA512_DIGEST_SIZE];
    let mut has_prev = false;
    let mut counter: u8 = 1;
    let mut offset = 0usize;

    while offset < out.len() {
        let mut msg =
            Vec::with_capacity((if has_prev { SHA512_DIGEST_SIZE } else { 0 }) + info.len() + 1);
        if has_prev {
            msg.extend_from_slice(&prev_block);
        }
        msg.extend_from_slice(info);
        msg.push(counter);

        prev_block = hmac_sha512(prk, &msg);
        volatile_zero(&mut msg);
        has_prev = true;

        let take = core::cmp::min(SHA512_DIGEST_SIZE, out.len() - offset);
        out[offset..offset + take].copy_from_slice(&prev_block[..take]);
        offset += take;
        counter = counter.wrapping_add(1);
    }

    volatile_zero(&mut prev_block);
    Ok(())
}

/// Session keys produced by [`combine_hybrid_secrets`], scrubbed automatically on Drop.
#[derive(PartialEq, Eq)]
pub struct DerivedKeys {
    /// 32-byte (256-bit) File Encryption Key.
    pub fek: [u8; FEK_SIZE],
    /// 32-byte (256-bit) base nonce seed for per-chunk nonce derivation.
    pub base_nonce: [u8; BASE_NONCE_SIZE],
}

impl core::fmt::Debug for DerivedKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DerivedKeys")
            .field("fek", &"<redacted 32 bytes>")
            .field("base_nonce", &"<redacted 32 bytes>")
            .finish()
    }
}

impl Drop for DerivedKeys {
    fn drop(&mut self) {
        volatile_zero(&mut self.fek);
        volatile_zero(&mut self.base_nonce);
    }
}

/// Dual-PRF hybrid KEM combiner matching `tauhaulity/circuit/combiner.py` byte-for-byte.
///
/// Computes:
/// - `IKM = ss_cl || ss_pqc || ct_cl || ct_pqc || uint16_be(suite_id) || label`
/// - `PRK = HKDF-SHA512-Extract(salt, IKM)`
/// - `OKM = HKDF-SHA512-Expand(PRK, label, 64)`
/// - `fek = OKM[0..32]`, `base_nonce = OKM[32..64]`
pub fn combine_hybrid_secrets(
    salt: &[u8],
    ss_cl: &[u8],
    ss_pqc: &[u8],
    ct_cl: &[u8],
    ct_pqc: &[u8],
    suite_id: u16,
    label: &[u8],
) -> Result<DerivedKeys, CircuitError> {
    if salt.len() != SALT_SIZE
        || ss_cl.len() != CLASSICAL_SS_SIZE
        || ss_pqc.len() != PQC_SS_SIZE
        || ct_cl.len() != CLASSICAL_CT_SIZE
        || ct_pqc.len() != PQC_CT_SIZE
        || label.is_empty()
    {
        return Err(CircuitError::InvalidInputLength);
    }
    if suite_id != 0x0001 && suite_id != 0x0002 {
        return Err(CircuitError::UnsupportedSuiteId);
    }

    let mut ikm = Vec::with_capacity(
        CLASSICAL_SS_SIZE + PQC_SS_SIZE + CLASSICAL_CT_SIZE + PQC_CT_SIZE + 2 + label.len(),
    );
    ikm.extend_from_slice(ss_cl);
    ikm.extend_from_slice(ss_pqc);
    ikm.extend_from_slice(ct_cl);
    ikm.extend_from_slice(ct_pqc);
    ikm.extend_from_slice(&suite_id.to_be_bytes());
    ikm.extend_from_slice(label);

    let mut prk = hkdf_sha512_extract(salt, &ikm);
    volatile_zero(&mut ikm);

    let mut okm = [0u8; FEK_SIZE + BASE_NONCE_SIZE];
    let expand_res = hkdf_sha512_expand(&prk, label, &mut okm);
    volatile_zero(&mut prk);
    expand_res?;

    let mut fek = [0u8; FEK_SIZE];
    let mut base_nonce = [0u8; BASE_NONCE_SIZE];
    fek.copy_from_slice(&okm[..FEK_SIZE]);
    base_nonce.copy_from_slice(&okm[FEK_SIZE..]);
    volatile_zero(&mut okm);

    Ok(DerivedKeys { fek, base_nonce })
}

#[cfg(test)]
mod tests {
    use super::{
        combine_hybrid_secrets, hkdf_sha512_expand, hkdf_sha512_extract, sha512, Sha512,
        DEFAULT_COMBINER_LABEL, MAX_HKDF_EXPAND_LEN,
    };
    use crate::circuit::CircuitError;

    fn to_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    #[test]
    fn sha512_matches_nist_fips_180_4_vectors() {
        // Empty string
        assert_eq!(
            to_hex(&sha512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );

        // Single-block "abc"
        assert_eq!(
            to_hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );

        // Two-block 112-byte NIST vector (boundary where length spills into block 2)
        let two_block = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
                          ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(two_block.len(), 112);
        assert_eq!(
            to_hex(&sha512(two_block)),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );

        // Streaming update in tiny slices must equal one-shot digest.
        let mut streaming = Sha512::new();
        for chunk in two_block.chunks(7) {
            streaming.update(chunk);
        }
        assert_eq!(streaming.finalize(), sha512(two_block));
    }

    #[test]
    fn sha512_padding_boundary_111_and_112_bytes() {
        for len in [110usize, 111, 112, 113, 127, 128, 129, 255, 256] {
            let payload = vec![0x3Cu8; len];
            let oneshot = sha512(&payload);
            let mut inc = Sha512::new();
            inc.update(&payload[..len / 2]);
            inc.update(&payload[len / 2..]);
            assert_eq!(oneshot, inc.finalize());
        }
    }

    #[test]
    fn hkdf_sha512_matches_rfc5869_vectors() {
        // Test Case 1
        let ikm1 = [0x0bu8; 22];
        let salt1: Vec<u8> = (0x00u8..0x0d).collect();
        let info1: Vec<u8> = (0xf0u8..0xfa).collect();
        let prk1 = hkdf_sha512_extract(&salt1, &ikm1);
        assert_eq!(
            to_hex(&prk1),
            "665799823737ded04a88e47e54a5890bb2c3d247c7a4254a8e61350723590a26\
             c36238127d8661b88cf80ef802d57e2f7cebcf1e00e083848be19929c61b4237"
        );
        let mut okm1 = [0u8; 42];
        hkdf_sha512_expand(&prk1, &info1, &mut okm1).expect("TC1 expand");
        assert_eq!(
            to_hex(&okm1),
            "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c14815793\
             38da362cb8d9f925d7cb"
        );

        // Test Case 2 (longer inputs)
        let ikm2: Vec<u8> = (0x00u8..0x50).collect();
        let salt2: Vec<u8> = (0x60u8..0xb0).collect();
        let info2: Vec<u8> = (0xb0u8..=0xff).collect();
        let prk2 = hkdf_sha512_extract(&salt2, &ikm2);
        assert_eq!(
            to_hex(&prk2),
            "35672542907d4e142c00e84499e74e1de08be86535f924e022804ad775dde27e\
             c86cd1e5b7d178c74489bdbeb30712beb82d4f97416c5a94ea81ebdf3e629e4a"
        );
        let mut okm2 = [0u8; 82];
        hkdf_sha512_expand(&prk2, &info2, &mut okm2).expect("TC2 expand");
        assert_eq!(
            to_hex(&okm2),
            "ce6c97192805b346e6161e821ed165673b84f400a2b514b2fe23d84cd189ddf1\
             b695b48cbd1c8388441137b3ce28f16aa64ba33ba466b24df6cfcb021ecff235\
             f6a2056ce3af1de44d572097a8505d9e7a93"
        );

        // Test Case 3 (empty salt & info)
        let prk3 = hkdf_sha512_extract(&[], &ikm1);
        assert_eq!(
            to_hex(&prk3),
            "fd200c4987ac491313bd4a2a13287121247239e11c9ef82802044b66ef357e5b\
             194498d0682611382348572a7b1611de54764094286320578a863f36562b0df6"
        );
        let mut okm3 = [0u8; 42];
        hkdf_sha512_expand(&prk3, &[], &mut okm3).expect("TC3 expand");
        assert_eq!(
            to_hex(&okm3),
            "f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90f\
             ff22d04836d0e2343bac"
        );
    }

    #[test]
    fn hkdf_sha512_expand_enforces_bounds() {
        let prk = [0xAAu8; 64];
        let mut out = [0u8; 32];
        assert_eq!(
            hkdf_sha512_expand(&prk[..63], b"ctx", &mut out),
            Err(CircuitError::InvalidPrkLength)
        );
        let mut empty = [];
        assert_eq!(hkdf_sha512_expand(&prk, b"ctx", &mut empty), Ok(()));

        let mut oversized = vec![0u8; MAX_HKDF_EXPAND_LEN + 1];
        assert_eq!(
            hkdf_sha512_expand(&prk, b"ctx", &mut oversized),
            Err(CircuitError::OutputTooLarge)
        );
    }

    #[test]
    fn combine_hybrid_secrets_rejects_bad_inputs_and_separates_domains() {
        let salt: Vec<u8> = (0u8..32).collect();
        let ss_cl: Vec<u8> = (0..32).map(|i| (i + 0x10) as u8).collect();
        let ss_pqc: Vec<u8> = (0..32).map(|i| (i + 0x30) as u8).collect();
        let ct_cl: Vec<u8> = (0..32).map(|i| (i + 0x50) as u8).collect();
        let ct_pqc: Vec<u8> = (0..1568).map(|i| ((i * 11 + 5) & 0xff) as u8).collect();

        let keys1 = combine_hybrid_secrets(
            &salt,
            &ss_cl,
            &ss_pqc,
            &ct_cl,
            &ct_pqc,
            0x0001,
            DEFAULT_COMBINER_LABEL,
        )
        .expect("valid suite 1");
        let keys2 = combine_hybrid_secrets(
            &salt,
            &ss_cl,
            &ss_pqc,
            &ct_cl,
            &ct_pqc,
            0x0002,
            DEFAULT_COMBINER_LABEL,
        )
        .expect("valid suite 2");
        assert_ne!(keys1.fek, keys2.fek);
        assert_ne!(keys1.base_nonce, keys2.base_nonce);

        assert_eq!(
            combine_hybrid_secrets(
                &salt,
                &ss_cl,
                &ss_pqc,
                &ct_cl,
                &ct_pqc,
                0x0099,
                DEFAULT_COMBINER_LABEL
            ),
            Err(CircuitError::UnsupportedSuiteId)
        );
        assert_eq!(
            combine_hybrid_secrets(
                &salt[..31],
                &ss_cl,
                &ss_pqc,
                &ct_cl,
                &ct_pqc,
                0x0001,
                DEFAULT_COMBINER_LABEL
            ),
            Err(CircuitError::InvalidInputLength)
        );
    }
}
