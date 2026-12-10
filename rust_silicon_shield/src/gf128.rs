//! Constant-loop GF(2^128) NIST SP 800-38D GHASH multiplication and tag core.

const R_POLY: u128 = 0xE1u128 << 120;

/// Maximum AAD byte length permitted by NIST SP 800-38D (`(2^64 - 1)` bits = `2^61 - 1` bytes).
pub const MAX_GCM_AAD_LEN: u64 = (1u64 << 61) - 1;

/// Multiply two 128-bit elements in GF(2^128) modulo x^128 + x^7 + x^2 + x + 1
/// using NIST big-endian bit ordering (MSB of byte 0 = x^0).
pub fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v: u128 = y;
    let mut i: u32 = 0;
    while i < 128 {
        let bit = (x >> (127 - i)) & 1;
        let mask = 0u128.wrapping_sub(bit);
        z ^= v & mask;
        let lsb = v & 1;
        let red_mask = 0u128.wrapping_sub(lsb);
        v = (v >> 1) ^ (R_POLY & red_mask);
        i += 1;
    }
    z
}

fn xor_padded_blocks(acc_init: u128, h: u128, data: &[u8]) -> u128 {
    let mut acc = acc_init;
    let mut idx = 0usize;
    while idx < data.len() {
        let mut block = [0u8; 16];
        let take = core::cmp::min(16, data.len() - idx);
        block[..take].copy_from_slice(&data[idx..idx + take]);
        let blk_int = u128::from_be_bytes(block);
        acc = gf128_mul(acc ^ blk_int, h);
        idx += 16;
    }
    acc
}

/// Compute 16-byte GHASH(H, aad, msg) digest matching NIST SP 800-38D.
pub fn ghash(h_bytes: &[u8; 16], aad: &[u8], msg: &[u8]) -> [u8; 16] {
    let h = u128::from_be_bytes(*h_bytes);
    let mut acc = xor_padded_blocks(0, h, aad);
    acc = xor_padded_blocks(acc, h, msg);
    let len_block: u128 = (((aad.len() as u128) * 8) << 64) | ((msg.len() as u128) * 8);
    acc = gf128_mul(acc ^ len_block, h);
    acc.to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::{gf128_mul, ghash};

    const IDENTITY: u128 = 1u128 << 127;

    #[test]
    fn field_identity_and_zero() {
        let a = 0x66e9_4bd4_ef8a_2c3b_884c_fa59_ca34_2b2eu128;
        assert_eq!(gf128_mul(a, IDENTITY), a);
        assert_eq!(gf128_mul(IDENTITY, a), a);
        assert_eq!(gf128_mul(a, 0), 0);
        assert_eq!(gf128_mul(0, a), 0);
    }

    #[test]
    fn field_commutativity_and_distributivity() {
        let a = 0x0388_dace_60b6_a392_f328_c2b9_71b2_fe78u128;
        let b = 0xb83b_5337_08bf_535d_0aa6_e529_80d5_3b78u128;
        let c = 0xfeed_face_dead_beef_0123_4567_89ab_cdefu128;
        assert_eq!(gf128_mul(a, b), gf128_mul(b, a));
        assert_eq!(gf128_mul(a, b ^ c), gf128_mul(a, b) ^ gf128_mul(a, c));
        assert_eq!(gf128_mul(gf128_mul(a, b), c), gf128_mul(a, gf128_mul(b, c)));
    }

    #[test]
    fn nist_sp800_38d_test_case_2_ghash_vector() {
        // NIST SP 800-38D Test Case 2: K=0^128, P=0^128 -> H = E_K(0), C = 0388...fe78.
        let h = [
            0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
            0x2b, 0x2e,
        ];
        let c = [
            0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
            0xfe, 0x78,
        ];
        let expected = [
            0xf3, 0x8c, 0xbb, 0x1a, 0xd6, 0x92, 0x23, 0xdc, 0xc3, 0x45, 0x7a, 0xe5, 0xb6, 0xb0,
            0xf8, 0x85,
        ];
        assert_eq!(ghash(&h, &[], &c), expected);
    }
}
