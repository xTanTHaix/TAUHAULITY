//! Pure zero-crate FIPS 202 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, and SHAKE256.
//!
//! All sponge states and staging buffers are volatile-zeroed on finalize and drop.

use crate::circuit::mem_hygiene::{volatile_zero, volatile_zero_u64};

/// SHA3-256 digest length in bytes.
pub const SHA3_256_DIGEST_SIZE: usize = 32;
/// SHA3-512 digest length in bytes.
pub const SHA3_512_DIGEST_SIZE: usize = 64;

/// SHA3-256 sponge rate in bytes (`1088 / 8`).
const SHA3_256_RATE: usize = 136;
/// SHA3-512 sponge rate in bytes (`576 / 8`).
const SHA3_512_RATE: usize = 72;
/// SHAKE128 sponge rate in bytes (`1344 / 8`).
pub const SHAKE128_RATE: usize = 168;
/// SHAKE256 sponge rate in bytes (`1088 / 8`).
pub const SHAKE256_RATE: usize = 136;

/// FIPS 202 SHA-3 domain separation suffix (`01` followed by pad10*1 start bit -> `0x06`).
const SHA3_DOMAIN_SEP: u8 = 0x06;
/// FIPS 202 SHAKE XOF domain separation suffix (`1111` followed by pad10*1 start bit -> `0x1F`).
const SHAKE_DOMAIN_SEP: u8 = 0x1f;

/// Keccak-f[1600] 24-round iota constants (FIPS 202 Section 3.2.5).
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Cyclic permutation indices for the combined rho + pi step starting at lane 1 `(x=1, y=0)`.
const PI_LANES: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Left-rotation offsets `(t+1)(t+2)/2 mod 64` paired with [`PI_LANES`].
const RHO_OFFSETS: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// In-place FIPS 202 Keccak-f[1600] 24-round permutation over 25 little-endian 64-bit lanes.
pub fn keccak_f1600(state: &mut [u64; 25]) {
    let mut c = [0u64; 5];
    let mut d = [0u64; 5];
    let mut row = [0u64; 5];

    for &rc in &ROUND_CONSTANTS {
        // Theta: compute column parities and diffuse across adjacent columns.
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            let base = y * 5;
            for x in 0..5 {
                state[base + x] ^= d[x];
            }
        }

        // Rho + Pi: rotate and permute the 24 non-origin lanes along the single cycle.
        let mut current = state[1];
        for i in 0..24 {
            let dest = PI_LANES[i];
            let next = state[dest];
            state[dest] = current.rotate_left(RHO_OFFSETS[i]);
            current = next;
        }

        // Chi: non-linear row mixing.
        for y in 0..5 {
            let base = y * 5;
            row.copy_from_slice(&state[base..base + 5]);
            for x in 0..5 {
                state[base + x] = row[x] ^ ((!row[(x + 1) % 5]) & row[(x + 2) % 5]);
            }
        }

        // Iota: inject round constant into lane (0, 0).
        state[0] ^= rc;
    }

    volatile_zero_u64(&mut c);
    volatile_zero_u64(&mut d);
    volatile_zero_u64(&mut row);
}

/// Internal Keccak sponge supporting arbitrary FIPS 202 rate and domain separation.
struct Sponge<const RATE: usize> {
    state: [u64; 25],
    buf: [u8; RATE],
    pos: usize,
}

impl<const RATE: usize> Sponge<RATE> {
    fn new() -> Self {
        Self {
            state: [0u64; 25],
            buf: [0u8; RATE],
            pos: 0,
        }
    }

    #[inline]
    fn xor_block_and_permute(state: &mut [u64; 25], block: &[u8]) {
        let lanes = RATE / 8;
        for (idx, lane) in state.iter_mut().enumerate().take(lanes) {
            let off = idx * 8;
            let word = u64::from_le_bytes([
                block[off],
                block[off + 1],
                block[off + 2],
                block[off + 3],
                block[off + 4],
                block[off + 5],
                block[off + 6],
                block[off + 7],
            ]);
            *lane ^= word;
        }
        keccak_f1600(state);
    }

    fn absorb(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.pos > 0 {
            let needed = RATE - self.pos;
            if data.len() < needed {
                self.buf[self.pos..self.pos + data.len()].copy_from_slice(data);
                self.pos += data.len();
                return;
            }
            self.buf[self.pos..RATE].copy_from_slice(&data[..needed]);
            Self::xor_block_and_permute(&mut self.state, &self.buf);
            self.pos = 0;
            data = &data[needed..];
        }

        let mut chunks = data.chunks_exact(RATE);
        for chunk in &mut chunks {
            Self::xor_block_and_permute(&mut self.state, chunk);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.pos = rem.len();
        }
    }

    fn pad_and_finalize(&mut self, domain_sep: u8) {
        self.buf[self.pos..RATE].fill(0);
        self.buf[self.pos] ^= domain_sep;
        self.buf[RATE - 1] ^= 0x80;
        Self::xor_block_and_permute(&mut self.state, &self.buf);
        self.load_squeeze_buffer();
        self.pos = 0;
    }

    fn load_squeeze_buffer(&mut self) {
        let lanes = RATE / 8;
        for idx in 0..lanes {
            let off = idx * 8;
            self.buf[off..off + 8].copy_from_slice(&self.state[idx].to_le_bytes());
        }
    }

    fn squeeze(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.load_squeeze_buffer();
                self.pos = 0;
            }
            let avail = RATE - self.pos;
            let take = core::cmp::min(avail, out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            out = &mut out[take..];
        }
    }
}

impl<const RATE: usize> Drop for Sponge<RATE> {
    fn drop(&mut self) {
        volatile_zero_u64(&mut self.state);
        volatile_zero(&mut self.buf);
        self.pos = 0;
    }
}

/// Compute the 32-byte FIPS 202 SHA3-256 digest of `data`.
pub fn sha3_256(data: &[u8]) -> [u8; SHA3_256_DIGEST_SIZE] {
    let mut sponge = Sponge::<SHA3_256_RATE>::new();
    sponge.absorb(data);
    sponge.pad_and_finalize(SHA3_DOMAIN_SEP);
    let mut out = [0u8; SHA3_256_DIGEST_SIZE];
    sponge.squeeze(&mut out);
    out
}

/// Compute the 64-byte FIPS 202 SHA3-512 digest of `data`.
pub fn sha3_512(data: &[u8]) -> [u8; SHA3_512_DIGEST_SIZE] {
    let mut sponge = Sponge::<SHA3_512_RATE>::new();
    sponge.absorb(data);
    sponge.pad_and_finalize(SHA3_DOMAIN_SEP);
    let mut out = [0u8; SHA3_512_DIGEST_SIZE];
    sponge.squeeze(&mut out);
    out
}

/// Streaming FIPS 202 SHAKE128 extendable-output absorber.
pub struct Shake128 {
    sponge: Sponge<SHAKE128_RATE>,
}

/// Streaming FIPS 202 SHAKE128 extendable-output reader produced by [`Shake128::finalize_xof`].
pub struct Shake128Xof {
    sponge: Sponge<SHAKE128_RATE>,
}

impl Default for Shake128 {
    fn default() -> Self {
        Self::new()
    }
}

impl Shake128 {
    /// Construct a fresh SHAKE128 absorber.
    pub fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    /// Absorb `data` into the SHAKE128 sponge.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Apply FIPS 202 SHAKE domain padding and transition into squeeze mode.
    pub fn finalize_xof(mut self) -> Shake128Xof {
        self.sponge.pad_and_finalize(SHAKE_DOMAIN_SEP);
        Shake128Xof {
            sponge: self.sponge,
        }
    }
}

impl Shake128Xof {
    /// Squeeze `out.len()` pseudorandom bytes from the finalized SHAKE128 XOF state.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.sponge.squeeze(out);
    }
}

/// One-shot FIPS 202 SHAKE128 extendable-output function.
pub fn shake128(data: &[u8], out: &mut [u8]) {
    let mut hasher = Shake128::new();
    hasher.update(data);
    let mut xof = hasher.finalize_xof();
    xof.squeeze(out);
}

/// Streaming FIPS 202 SHAKE256 extendable-output absorber.
pub struct Shake256 {
    sponge: Sponge<SHAKE256_RATE>,
}

/// Streaming FIPS 202 SHAKE256 extendable-output reader produced by [`Shake256::finalize_xof`].
pub struct Shake256Xof {
    sponge: Sponge<SHAKE256_RATE>,
}

impl Default for Shake256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Shake256 {
    /// Construct a fresh SHAKE256 absorber.
    pub fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    /// Absorb `data` into the SHAKE256 sponge.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Apply FIPS 202 SHAKE domain padding and transition into squeeze mode.
    pub fn finalize_xof(mut self) -> Shake256Xof {
        self.sponge.pad_and_finalize(SHAKE_DOMAIN_SEP);
        Shake256Xof {
            sponge: self.sponge,
        }
    }
}

impl Shake256Xof {
    /// Squeeze `out.len()` pseudorandom bytes from the finalized SHAKE256 XOF state.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.sponge.squeeze(out);
    }
}

/// One-shot FIPS 202 SHAKE256 extendable-output function.
pub fn shake256(data: &[u8], out: &mut [u8]) {
    let mut hasher = Shake256::new();
    hasher.update(data);
    let mut xof = hasher.finalize_xof();
    xof.squeeze(out);
}

#[cfg(test)]
mod tests {
    use super::{sha3_256, sha3_512, shake128, shake256, Shake128, Shake256};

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
    fn sha3_256_and_512_match_nist_fips_202_vectors() {
        // Empty input ""
        assert_eq!(
            to_hex(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            to_hex(&sha3_512(b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );

        // Short input "abc"
        assert_eq!(
            to_hex(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            to_hex(&sha3_512(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );

        // Multi-block NIST 200-byte input (0xa3 repeated 200 times) exercises rate wraparound
        // for both SHA3-256 (rate=136) and SHA3-512 (rate=72).
        let msg_200 = [0xa3u8; 200];
        assert_eq!(
            to_hex(&sha3_256(&msg_200)),
            "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"
        );
        assert_eq!(
            to_hex(&sha3_512(&msg_200)),
            "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca8\
             1b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00"
        );
    }

    #[test]
    fn shake128_and_shake256_match_nist_fips_202_vectors_and_streaming() {
        // SHAKE128("", 32)
        let mut out32 = [0u8; 32];
        shake128(b"", &mut out32);
        assert_eq!(
            to_hex(&out32),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );

        // SHAKE128("abc", 32)
        shake128(b"abc", &mut out32);
        assert_eq!(
            to_hex(&out32),
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
        );

        // SHAKE256("", 64)
        let mut out64 = [0u8; 64];
        shake256(b"", &mut out64);
        assert_eq!(
            to_hex(&out64),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f\
             d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        );

        // SHAKE256("abc", 32)
        shake256(b"abc", &mut out32);
        assert_eq!(
            to_hex(&out32),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );

        // Multi-block absorb (200 bytes > rate=168 and rate=136) + multi-block squeeze (400 bytes)
        let msg_200 = [0xa3u8; 200];
        let mut oneshot_128 = [0u8; 400];
        shake128(&msg_200, &mut oneshot_128);
        let mut inc_128 = Shake128::new();
        for chunk in msg_200.chunks(19) {
            inc_128.update(chunk);
        }
        let mut xof_128 = inc_128.finalize_xof();
        let mut streamed_128 = [0u8; 400];
        for chunk in streamed_128.chunks_mut(29) {
            xof_128.squeeze(chunk);
        }
        assert_eq!(oneshot_128, streamed_128);

        let mut oneshot_256 = [0u8; 400];
        shake256(&msg_200, &mut oneshot_256);
        let mut inc_256 = Shake256::new();
        for chunk in msg_200.chunks(17) {
            inc_256.update(chunk);
        }
        let mut xof_256 = inc_256.finalize_xof();
        let mut streamed_256 = [0u8; 400];
        for chunk in streamed_256.chunks_mut(31) {
            xof_256.squeeze(chunk);
        }
        assert_eq!(oneshot_256, streamed_256);

        // Verify SHAKE128/256 prefix for 200-byte 0xa3 message matches FIPS 202.
        assert_eq!(
            to_hex(&oneshot_128[..32]),
            "131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037"
        );
        assert_eq!(
            to_hex(&oneshot_256[..32]),
            "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d"
        );
    }
}
