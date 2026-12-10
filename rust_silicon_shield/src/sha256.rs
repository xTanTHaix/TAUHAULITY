//! Pure standard library SHA-256 (FIPS 180-4).
//!
//! The shield hashes page images and key material on the hot path, so the
//! implementation is written from scratch instead of pulling a crate: the
//! project rule is that the native core links nothing but `std`, and a
//! dependency free digest keeps the shipped `cdylib` auditable and portable
//! to every Windows and Linux target that has a Rust toolchain.
//!
//! The algorithm is a direct transcription of the specification. Every word
//! operation uses `wrapping_*` arithmetic because SHA-256 is defined modulo
//! 2^32; using plain `+` would panic in debug builds on overflow instead of
//! producing the specified digest.

/// First 32 bits of the fractional parts of the square roots of the first 8 primes.
const INITIAL_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// First 32 bits of the fractional parts of the cube roots of the first 64 primes.
const ROUND_CONSTANTS: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// SHA-256 round function over one 64 byte block.
///
/// The message schedule is expanded into a 64 word local array. That costs 256
/// bytes of stack per block and removes the 16 word circular buffer bookkeeping
/// that an in-place schedule needs, which keeps the hot loop branch free.
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut schedule = [0u32; 64];
    for (index, word) in schedule.iter_mut().take(16).enumerate() {
        let offset = index * 4;
        *word = u32::from_be_bytes([
            block[offset],
            block[offset + 1],
            block[offset + 2],
            block[offset + 3],
        ]);
    }
    for index in 16..64 {
        let s0 = schedule[index - 15].rotate_right(7)
            ^ schedule[index - 15].rotate_right(18)
            ^ (schedule[index - 15] >> 3);
        let s1 = schedule[index - 2].rotate_right(17)
            ^ schedule[index - 2].rotate_right(19)
            ^ (schedule[index - 2] >> 10);
        schedule[index] = schedule[index - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[index - 7])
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

    for index in 0..64 {
        let sigma1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choose = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(sigma1)
            .wrapping_add(choose)
            .wrapping_add(ROUND_CONSTANTS[index])
            .wrapping_add(schedule[index]);
        let sigma0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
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
}

/// Return the 32 byte SHA-256 digest of an arbitrary byte slice.
///
/// Padding always reserves eight bytes for the big endian bit length. A
/// remainder of 56 bytes or more cannot fit inside the final block together
/// with the length trailer, so it spills into a second block; getting that
/// boundary wrong silently truncates the length and is the classic off-by-one
/// in hand written SHA-256 implementations.
pub fn digest(data: &[u8]) -> [u8; 32] {
    let mut state = INITIAL_STATE;
    let mut chained = data.chunks_exact(64);
    for block in &mut chained {
        let block: &[u8; 64] = block
            .try_into()
            .expect("chunks_exact yields 64 byte blocks");
        compress(&mut state, block);
    }
    let remainder = chained.remainder();

    let mut tail = [0u8; 128];
    tail[..remainder.len()].copy_from_slice(remainder);
    tail[remainder.len()] = 0x80;
    let total_bits = (data.len() as u64).wrapping_mul(8);
    let tail_len = if remainder.len() < 56 { 64 } else { 128 };
    tail[tail_len - 8..tail_len].copy_from_slice(&total_bits.to_be_bytes());
    for chunk in tail[..tail_len].chunks_exact(64) {
        let block: &[u8; 64] = chunk.try_into().expect("tail is a whole number of blocks");
        compress(&mut state, block);
    }

    let mut out = [0u8; 32];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Pre-compress a single 64-byte prefix block (e.g., FIPS 205 `PK.seed || 0^48`).
pub(crate) fn midstate_from_block(block: &[u8; 64]) -> [u32; 8] {
    let mut state = INITIAL_STATE;
    compress(&mut state, block);
    state
}

/// Compute SHA-256 continuing from a single-block `midstate` (64 bytes already absorbed).
pub(crate) fn digest_from_midstate(midstate: &[u32; 8], tail: &[u8]) -> [u8; 32] {
    let mut state = *midstate;
    let mut chained = tail.chunks_exact(64);
    for block in &mut chained {
        let block: &[u8; 64] = block
            .try_into()
            .expect("chunks_exact yields 64 byte blocks");
        compress(&mut state, block);
    }
    let remainder = chained.remainder();

    let mut pad = [0u8; 128];
    pad[..remainder.len()].copy_from_slice(remainder);
    pad[remainder.len()] = 0x80;
    let total_bits = ((64usize + tail.len()) as u64).wrapping_mul(8);
    let pad_len = if remainder.len() < 56 { 64 } else { 128 };
    pad[pad_len - 8..pad_len].copy_from_slice(&total_bits.to_be_bytes());
    for chunk in pad[..pad_len].chunks_exact(64) {
        let block: &[u8; 64] = chunk.try_into().expect("pad is a whole number of blocks");
        compress(&mut state, block);
    }

    let mut out = [0u8; 32];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Lowercase hexadecimal rendering used by the self test binary and unit tests.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut rendered = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        rendered.push(DIGITS[(byte >> 4) as usize] as char);
        rendered.push(DIGITS[(byte & 0x0F) as usize] as char);
    }
    rendered
}

#[cfg(test)]
mod tests {
    use super::{digest, to_hex};

    #[test]
    fn empty_input_matches_nist_vector() {
        assert_eq!(
            to_hex(&digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn single_block_vector_matches_nist() {
        assert_eq!(
            to_hex(&digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn two_block_vector_matches_nist() {
        assert_eq!(
            to_hex(&digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    #[cfg(not(miri))]
    fn million_a_vector_matches_nist() {
        let payload = vec![b'a'; 1_000_000];
        assert_eq!(
            to_hex(&digest(&payload)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn padding_boundary_lengths_stay_stable() {
        // 55 and 56 bytes straddle the point where the length trailer no longer
        // fits in the current block; both must hash without panicking or
        // truncating the tail.
        for length in [55usize, 56, 63, 64, 65, 119, 120, 127, 128] {
            let payload = vec![0x5Au8; length];
            let first = digest(&payload);
            let second = digest(&payload);
            assert_eq!(first, second);
            assert_ne!(first, [0u8; 32]);
        }
    }

    #[test]
    fn incremental_lengths_do_not_collide() {
        let mut seen = std::collections::BTreeSet::new();
        for length in 0..140usize {
            let payload = vec![0u8; length];
            assert!(
                seen.insert(digest(&payload)),
                "digest collision at length {length}"
            );
        }
    }
}
