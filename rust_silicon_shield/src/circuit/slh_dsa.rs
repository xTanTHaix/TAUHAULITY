//! Pure zero-crate FIPS 205 `SLH-DSA-SHA2-128s` stateless hash-based digital signature algorithm.
//!
//! Parameters (FIPS 205 Table 2, Security Category 1, small signature):
//! - `n = 16`, `h = 63`, `d = 7`, `h' = 9`, `a = 12`, `k = 14`, `w = 16`, `len = 35`, `m = 30`
//! - `PK_SIZE = 32` (`PK.seed || PK.root`)
//! - `SK_SIZE = 64` (`SK.seed || SK.prf || PK.seed || PK.root`)
//! - `SIG_SIZE = 7856` (`R || SIG_FORS || SIG_HT`)
//!
//! Built strictly on the crate's zero-crate [`crate::sha256::digest`] (SHA-256,
//! HMAC-SHA-256, and MGF1-SHA-256 per FIPS 205 Section 11.2.1) with compressed
//! 22-byte `ADRS^c` tweakable hash addressing, pure FIPS 205 empty-context
//! framing (`M' = 0x00 || 0x00 || M`), and volatile zeroization of secret seeds.

use crate::circuit::mem_hygiene::volatile_zero;
use crate::sha256::{digest as sha256_digest, digest_from_midstate, midstate_from_block};

/// Security parameter `n = 16` bytes (128-bit).
pub const N: usize = 16;
/// Total hypertree height `h = 63`.
const H_TOTAL: usize = 63;
/// Number of hypertree layers `d = 7`.
const D: usize = 7;
/// XMSS subtree height `h' = h / d = 9` (512 leaves per subtree).
const H_PRIME: usize = H_TOTAL / D;
/// FORS tree height `a = 12` (4096 leaves per FORS tree).
const FORS_A: usize = 12;
/// Number of FORS trees `k = 14`.
const FORS_K: usize = 14;
/// Winternitz parameter `w = 16` (`lg_w = 4`).
const W: usize = 16;
/// WOTS+ message chains (`2 * n = 32`).
const WOTS_LEN1: usize = 2 * N;
/// WOTS+ checksum chains (`floor(log_16(32 * 15)) + 1 = 3`).
const WOTS_LEN2: usize = 3;
/// Total WOTS+ chains (`len1 + len2 = 35`).
const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2;
/// `H_msg` output digest size `m = 30` bytes (`21 + 7 + 2`).
const MSG_DIGEST_LEN: usize = 30;
/// Compressed SHA2 address (`ADRS^c`) length in bytes.
const ADRS_C_LEN: usize = 22;
/// SHA-256 block size in bytes.
const SHA256_BLOCK_SIZE: usize = 64;

/// `SLH-DSA-SHA2-128s` public key byte length (`2 * n = 32`).
pub const PK_SIZE: usize = 2 * N;
/// `SLH-DSA-SHA2-128s` secret key byte length (`4 * n = 64`).
pub const SK_SIZE: usize = 4 * N;
/// `SLH-DSA-SHA2-128s` signature byte length (`(1 + 14*13 + 63 + 7*35) * 16 = 7856`).
pub const SIG_SIZE: usize = (1 + FORS_K * (1 + FORS_A) + H_TOTAL + D * WOTS_LEN) * N;

/// FORS signature size in bytes (`k * (1 + a) * n = 2912`).
const FORS_SIG_SIZE: usize = FORS_K * (1 + FORS_A) * N;
/// Single XMSS layer signature size in bytes (`(len + h') * n = 704`).
const XMSS_SIG_SIZE: usize = (WOTS_LEN + H_PRIME) * N;

// FIPS 205 Section 4.2 ADRS type constants.
const ADRS_WOTS_HASH: u32 = 0;
const ADRS_WOTS_PK: u32 = 1;
const ADRS_TREE: u32 = 2;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_FORS_ROOTS: u32 = 4;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;

/// 32-byte FIPS 205 Address (`ADRS`) with 22-byte SHA2 compression (`ADRS^c`).
#[derive(Clone, Copy)]
struct Adrs([u8; 32]);

impl Adrs {
    fn new() -> Self {
        Self([0u8; 32])
    }

    fn set_layer(&mut self, layer: u32) {
        self.0[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    fn set_tree(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    /// Set the 32-bit type field and zero the trailing 12 type-specific bytes (FIPS 205 Sec 4.2).
    fn set_type_and_clear(&mut self, adrs_type: u32) {
        self.0[16..20].copy_from_slice(&adrs_type.to_be_bytes());
        self.0[20..32].fill(0);
    }

    fn set_keypair(&mut self, keypair: u32) {
        self.0[20..24].copy_from_slice(&keypair.to_be_bytes());
    }

    fn get_keypair(&self) -> u32 {
        u32::from_be_bytes([self.0[20], self.0[21], self.0[22], self.0[23]])
    }

    fn set_chain(&mut self, chain: u32) {
        self.0[24..28].copy_from_slice(&chain.to_be_bytes());
    }

    fn set_tree_height(&mut self, height: u32) {
        self.0[24..28].copy_from_slice(&height.to_be_bytes());
    }

    fn set_hash(&mut self, hash: u32) {
        self.0[28..32].copy_from_slice(&hash.to_be_bytes());
    }

    fn set_tree_index(&mut self, index: u32) {
        self.0[28..32].copy_from_slice(&index.to_be_bytes());
    }

    fn get_tree_index(&self) -> u32 {
        u32::from_be_bytes([self.0[28], self.0[29], self.0[30], self.0[31]])
    }

    /// Compress 32-byte `ADRS` into 22-byte `ADRS^c` per FIPS 205 Section 11.2.
    fn compress(&self) -> [u8; ADRS_C_LEN] {
        let mut out = [0u8; ADRS_C_LEN];
        out[0] = self.0[3];
        out[1..9].copy_from_slice(&self.0[8..16]);
        out[9] = self.0[19];
        out[10..22].copy_from_slice(&self.0[20..32]);
        out
    }
}

/// RFC 2104 HMAC-SHA-256 built over [`crate::sha256::digest`].
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; SHA256_BLOCK_SIZE];
    if key.len() > SHA256_BLOCK_SIZE {
        let mut h = sha256_digest(key);
        k_block[..32].copy_from_slice(&h);
        volatile_zero(&mut h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_buf = Vec::with_capacity(SHA256_BLOCK_SIZE + data.len());
    for &b in &k_block {
        inner_buf.push(b ^ 0x36);
    }
    inner_buf.extend_from_slice(data);
    let mut inner_digest = sha256_digest(&inner_buf);
    volatile_zero(&mut inner_buf);

    let mut outer_buf = [0u8; SHA256_BLOCK_SIZE + 32];
    for (i, &b) in k_block.iter().enumerate() {
        outer_buf[i] = b ^ 0x5c;
    }
    outer_buf[SHA256_BLOCK_SIZE..].copy_from_slice(&inner_digest);
    let tag = sha256_digest(&outer_buf);

    volatile_zero(&mut k_block);
    volatile_zero(&mut inner_digest);
    volatile_zero(&mut outer_buf);
    tag
}

/// MGF1-SHA-256 mask generation function (FIPS 205 Section 11.2.1).
fn mgf1_sha256(seed: &[u8], out: &mut [u8]) {
    let mut counter: u32 = 0;
    let mut offset = 0usize;
    let mut buf = Vec::with_capacity(seed.len() + 4);
    while offset < out.len() {
        buf.clear();
        buf.extend_from_slice(seed);
        buf.extend_from_slice(&counter.to_be_bytes());
        let block = sha256_digest(&buf);
        let take = core::cmp::min(32, out.len() - offset);
        out[offset..offset + take].copy_from_slice(&block[..take]);
        offset += take;
        counter += 1;
    }
}

/// Pre-compressed SHA-256 state after absorbing `PK.seed || 0^48`.
type PkMidstate = [u32; 8];

fn pk_seed_midstate(pk_seed: &[u8; N]) -> PkMidstate {
    let mut prefix = [0u8; SHA256_BLOCK_SIZE];
    prefix[..N].copy_from_slice(pk_seed);
    midstate_from_block(&prefix)
}

/// FIPS 205 SHA2-128s core tweakable hash for variable-length `T_l` payloads (`WOTS_PK` / `FORS_ROOTS`).
fn tweak_hash_tl(midstate: &PkMidstate, adrs: &Adrs, payload: &[u8]) -> [u8; N] {
    debug_assert!(payload.len() <= WOTS_LEN * N);
    let adrs_c = adrs.compress();
    let mut tail = [0u8; ADRS_C_LEN + WOTS_LEN * N];
    tail[..ADRS_C_LEN].copy_from_slice(&adrs_c);
    tail[ADRS_C_LEN..ADRS_C_LEN + payload.len()].copy_from_slice(payload);
    let full = digest_from_midstate(midstate, &tail[..ADRS_C_LEN + payload.len()]);
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

/// FIPS 205 `F(PK.seed, ADRS, M1)` for SHA2-128s (single-block continuation, zero heap allocs).
#[inline]
fn hash_f(midstate: &PkMidstate, adrs: &Adrs, m1: &[u8; N]) -> [u8; N] {
    let adrs_c = adrs.compress();
    let mut tail = [0u8; ADRS_C_LEN + N];
    tail[..ADRS_C_LEN].copy_from_slice(&adrs_c);
    tail[ADRS_C_LEN..].copy_from_slice(m1);
    let full = digest_from_midstate(midstate, &tail);
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

/// FIPS 205 `H(PK.seed, ADRS, left || right)` for SHA2-128s (single-block continuation, zero heap allocs).
#[inline]
fn hash_h(midstate: &PkMidstate, adrs: &Adrs, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    let adrs_c = adrs.compress();
    let mut tail = [0u8; ADRS_C_LEN + 2 * N];
    tail[..ADRS_C_LEN].copy_from_slice(&adrs_c);
    tail[ADRS_C_LEN..ADRS_C_LEN + N].copy_from_slice(left);
    tail[ADRS_C_LEN + N..].copy_from_slice(right);
    let full = digest_from_midstate(midstate, &tail);
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

/// FIPS 205 `PRF(PK.seed, SK.seed, ADRS)` for SHA2-128s (scrubs stack tail).
#[inline]
fn hash_prf(midstate: &PkMidstate, sk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let adrs_c = adrs.compress();
    let mut tail = [0u8; ADRS_C_LEN + N];
    tail[..ADRS_C_LEN].copy_from_slice(&adrs_c);
    tail[ADRS_C_LEN..].copy_from_slice(sk_seed);
    let full = digest_from_midstate(midstate, &tail);
    volatile_zero(&mut tail);
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

/// FIPS 205 `PRF_msg(SK.prf, opt_rand, M') = Trunc_16(HMAC-SHA-256(SK.prf, opt_rand || M'))`.
fn hash_prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], message: &[u8]) -> [u8; N] {
    // Pure SLH-DSA empty context framing: M' = 0x00 || 0x00 || message.
    let mut payload = Vec::with_capacity(N + 2 + message.len());
    payload.extend_from_slice(opt_rand);
    payload.extend_from_slice(&[0x00, 0x00]);
    payload.extend_from_slice(message);
    let mut mac = hmac_sha256(sk_prf, &payload);
    volatile_zero(&mut payload);
    let mut out = [0u8; N];
    out.copy_from_slice(&mac[..N]);
    volatile_zero(&mut mac);
    out
}

/// FIPS 205 `H_msg(R, PK.seed, PK.root, M')` for SHA2-128s (`m = 30` bytes).
fn hash_h_msg(
    r: &[u8; N],
    pk_seed: &[u8; N],
    pk_root: &[u8; N],
    message: &[u8],
) -> [u8; MSG_DIGEST_LEN] {
    let mut inner = Vec::with_capacity(3 * N + 2 + message.len());
    inner.extend_from_slice(r);
    inner.extend_from_slice(pk_seed);
    inner.extend_from_slice(pk_root);
    inner.extend_from_slice(&[0x00, 0x00]);
    inner.extend_from_slice(message);
    let h_inner = sha256_digest(&inner);

    let mut seed = [0u8; 2 * N + 32];
    seed[..N].copy_from_slice(r);
    seed[N..2 * N].copy_from_slice(pk_seed);
    seed[2 * N..].copy_from_slice(&h_inner);

    let mut digest = [0u8; MSG_DIGEST_LEN];
    mgf1_sha256(&seed, &mut digest);
    digest
}

// ============================================================================
// WOTS+ (FIPS 205 Section 5)
// ============================================================================

/// FIPS 205 Algorithm 5 `chain(X, i, s, PK.seed, ADRS)`.
fn wots_chain(
    x: &[u8; N],
    start: usize,
    steps: usize,
    midstate: &PkMidstate,
    adrs: &mut Adrs,
) -> [u8; N] {
    let mut tmp = *x;
    for j in start..start + steps {
        adrs.set_hash(j as u32);
        tmp = hash_f(midstate, adrs, &tmp);
    }
    tmp
}

/// Convert `n`-byte message plus WOTS+ checksum into 35 base-16 digits.
fn wots_message_digits(msg: &[u8; N]) -> [usize; WOTS_LEN] {
    let mut digits = [0usize; WOTS_LEN];
    let mut csum: usize = 0;
    for i in 0..N {
        let hi = usize::from(msg[i] >> 4);
        let lo = usize::from(msg[i] & 0x0f);
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (W - 1 - hi) + (W - 1 - lo);
    }
    // Left-shift checksum by 4 bits and unpack 3 MSB-first nibbles (FIPS 205 Alg 7/8).
    let shifted = (csum as u16) << 4;
    let cbytes = shifted.to_be_bytes();
    digits[WOTS_LEN1] = usize::from(cbytes[0] >> 4);
    digits[WOTS_LEN1 + 1] = usize::from(cbytes[0] & 0x0f);
    digits[WOTS_LEN1 + 2] = usize::from(cbytes[1] >> 4);
    digits
}

/// FIPS 205 Algorithm 6 `wots_pkGen(SK.seed, PK.seed, ADRS)`.
fn wots_pk_gen(sk_seed: &[u8; N], midstate: &PkMidstate, adrs: &Adrs) -> [u8; N] {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_keypair(adrs.get_keypair());

    let mut work_adrs = *adrs;
    let mut tmp = [0u8; WOTS_LEN * N];
    for i in 0..WOTS_LEN {
        sk_adrs.set_chain(i as u32);
        let mut sk_i = hash_prf(midstate, sk_seed, &sk_adrs);
        work_adrs.set_chain(i as u32);
        let end = wots_chain(&sk_i, 0, W - 1, midstate, &mut work_adrs);
        volatile_zero(&mut sk_i);
        tmp[i * N..(i + 1) * N].copy_from_slice(&end);
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.set_keypair(adrs.get_keypair());
    tweak_hash_tl(midstate, &pk_adrs, &tmp)
}

/// FIPS 205 Algorithm 7 `wots_sign(M, SK.seed, PK.seed, ADRS)`.
fn wots_sign(
    msg: &[u8; N],
    sk_seed: &[u8; N],
    midstate: &PkMidstate,
    adrs: &Adrs,
) -> [u8; WOTS_LEN * N] {
    let digits = wots_message_digits(msg);
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_keypair(adrs.get_keypair());

    let mut work_adrs = *adrs;
    let mut sig = [0u8; WOTS_LEN * N];
    for (i, &step) in digits.iter().enumerate() {
        sk_adrs.set_chain(i as u32);
        let mut sk_i = hash_prf(midstate, sk_seed, &sk_adrs);
        work_adrs.set_chain(i as u32);
        let node = wots_chain(&sk_i, 0, step, midstate, &mut work_adrs);
        volatile_zero(&mut sk_i);
        sig[i * N..(i + 1) * N].copy_from_slice(&node);
    }
    sig
}

/// FIPS 205 Algorithm 8 `wots_pkFromSig(sig, M, PK.seed, ADRS)`.
fn wots_pk_from_sig(sig: &[u8], msg: &[u8; N], midstate: &PkMidstate, adrs: &Adrs) -> [u8; N] {
    let digits = wots_message_digits(msg);
    let mut work_adrs = *adrs;
    let mut tmp = [0u8; WOTS_LEN * N];
    for (i, &step) in digits.iter().enumerate() {
        let mut sig_i = [0u8; N];
        sig_i.copy_from_slice(&sig[i * N..(i + 1) * N]);
        work_adrs.set_chain(i as u32);
        let end = wots_chain(&sig_i, step, W - 1 - step, midstate, &mut work_adrs);
        tmp[i * N..(i + 1) * N].copy_from_slice(&end);
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.set_keypair(adrs.get_keypair());
    tweak_hash_tl(midstate, &pk_adrs, &tmp)
}

// ============================================================================
// XMSS & Hypertree (FIPS 205 Sections 6 & 7)
// ============================================================================

/// FIPS 205 Algorithm 9 `xmss_node(SK.seed, i, z, PK.seed, ADRS)`.
fn xmss_node(
    sk_seed: &[u8; N],
    node_idx: u32,
    height: u32,
    midstate: &PkMidstate,
    adrs: &Adrs,
) -> [u8; N] {
    if height == 0 {
        let mut leaf_adrs = *adrs;
        leaf_adrs.set_type_and_clear(ADRS_WOTS_HASH);
        leaf_adrs.set_keypair(node_idx);
        return wots_pk_gen(sk_seed, midstate, &leaf_adrs);
    }
    let left = xmss_node(sk_seed, 2 * node_idx, height - 1, midstate, adrs);
    let right = xmss_node(sk_seed, 2 * node_idx + 1, height - 1, midstate, adrs);
    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(ADRS_TREE);
    tree_adrs.set_tree_height(height);
    tree_adrs.set_tree_index(node_idx);
    hash_h(midstate, &tree_adrs, &left, &right)
}

/// FIPS 205 Algorithm 10 `xmss_sign(M, SK.seed, idx, PK.seed, ADRS)`.
fn xmss_sign(
    msg: &[u8; N],
    sk_seed: &[u8; N],
    leaf_idx: u32,
    midstate: &PkMidstate,
    adrs: &Adrs,
) -> [u8; XMSS_SIG_SIZE] {
    let mut out = [0u8; XMSS_SIG_SIZE];

    let mut wots_adrs = *adrs;
    wots_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    wots_adrs.set_keypair(leaf_idx);
    let wots_sig = wots_sign(msg, sk_seed, midstate, &wots_adrs);
    out[..WOTS_LEN * N].copy_from_slice(&wots_sig);

    for j in 0..H_PRIME {
        let sibling = (leaf_idx >> j) ^ 1;
        let auth = xmss_node(sk_seed, sibling, j as u32, midstate, adrs);
        let off = (WOTS_LEN + j) * N;
        out[off..off + N].copy_from_slice(&auth);
    }
    out
}

/// FIPS 205 Algorithm 11 `xmss_pkFromSig(idx, SIG_XMSS, M, PK.seed, ADRS)`.
fn xmss_pk_from_sig(
    leaf_idx: u32,
    xmss_sig: &[u8],
    msg: &[u8; N],
    midstate: &PkMidstate,
    adrs: &Adrs,
) -> [u8; N] {
    let mut wots_adrs = *adrs;
    wots_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    wots_adrs.set_keypair(leaf_idx);
    let mut node = wots_pk_from_sig(&xmss_sig[..WOTS_LEN * N], msg, midstate, &wots_adrs);

    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(ADRS_TREE);
    let mut cur_idx = leaf_idx;
    for j in 0..H_PRIME {
        let mut auth = [0u8; N];
        let off = (WOTS_LEN + j) * N;
        auth.copy_from_slice(&xmss_sig[off..off + N]);
        tree_adrs.set_tree_height((j + 1) as u32);
        let is_right = (cur_idx & 1) == 1;
        cur_idx >>= 1;
        tree_adrs.set_tree_index(cur_idx);
        node = if is_right {
            hash_h(midstate, &tree_adrs, &auth, &node)
        } else {
            hash_h(midstate, &tree_adrs, &node, &auth)
        };
    }
    node
}

// ============================================================================
// FORS (FIPS 205 Section 8)
// ============================================================================

/// Unpack 21 bytes of `md` into 14 12-bit FORS leaf indices (MSB-first per FIPS 205 Alg 4).
fn fors_indices_from_md(md: &[u8]) -> [u32; FORS_K] {
    debug_assert_eq!(md.len(), 21);
    let mut indices = [0u32; FORS_K];
    for p in 0..7 {
        let b0 = u32::from(md[3 * p]);
        let b1 = u32::from(md[3 * p + 1]);
        let b2 = u32::from(md[3 * p + 2]);
        indices[2 * p] = (b0 << 4) | (b1 >> 4);
        indices[2 * p + 1] = ((b1 & 0x0f) << 8) | b2;
    }
    indices
}

/// FIPS 205 Algorithm 14 `fors_skGen(SK.seed, PK.seed, ADRS, idx)`.
fn fors_sk_gen(sk_seed: &[u8; N], midstate: &PkMidstate, adrs: &Adrs, idx: u32) -> [u8; N] {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_FORS_PRF);
    sk_adrs.set_keypair(adrs.get_keypair());
    sk_adrs.set_tree_height(0);
    sk_adrs.set_tree_index(idx);
    hash_prf(midstate, sk_seed, &sk_adrs)
}

/// FIPS 205 Algorithm 15 `fors_node(SK.seed, i, z, PK.seed, ADRS)`.
fn fors_node(
    sk_seed: &[u8; N],
    node_idx: u32,
    height: u32,
    midstate: &PkMidstate,
    adrs: &Adrs,
) -> [u8; N] {
    if height == 0 {
        let mut sk = fors_sk_gen(sk_seed, midstate, adrs, node_idx);
        let mut leaf_adrs = *adrs;
        leaf_adrs.set_tree_height(0);
        leaf_adrs.set_tree_index(node_idx);
        let leaf = hash_f(midstate, &leaf_adrs, &sk);
        volatile_zero(&mut sk);
        return leaf;
    }
    let left = fors_node(sk_seed, 2 * node_idx, height - 1, midstate, adrs);
    let right = fors_node(sk_seed, 2 * node_idx + 1, height - 1, midstate, adrs);
    let mut tree_adrs = *adrs;
    tree_adrs.set_tree_height(height);
    tree_adrs.set_tree_index(node_idx);
    hash_h(midstate, &tree_adrs, &left, &right)
}

/// FIPS 205 Algorithm 16 `fors_sign(md, SK.seed, PK.seed, ADRS)`.
fn fors_sign(
    md: &[u8],
    sk_seed: &[u8; N],
    midstate: &PkMidstate,
    adrs: &Adrs,
) -> [u8; FORS_SIG_SIZE] {
    let indices = fors_indices_from_md(md);
    let mut sig = [0u8; FORS_SIG_SIZE];
    let mut off = 0usize;

    for (t, &idx_t) in indices.iter().enumerate() {
        let leaf_global = ((t as u32) << FORS_A) + idx_t;
        let sk_leaf = fors_sk_gen(sk_seed, midstate, adrs, leaf_global);
        sig[off..off + N].copy_from_slice(&sk_leaf);
        off += N;

        for j in 0..FORS_A {
            let s = (idx_t >> j) ^ 1;
            let global_node = ((t as u32) << (FORS_A - j)) + s;
            let auth = fors_node(sk_seed, global_node, j as u32, midstate, adrs);
            sig[off..off + N].copy_from_slice(&auth);
            off += N;
        }
    }
    sig
}

/// FIPS 205 Algorithm 17 `fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS)`.
fn fors_pk_from_sig(fors_sig: &[u8], md: &[u8], midstate: &PkMidstate, adrs: &Adrs) -> [u8; N] {
    let indices = fors_indices_from_md(md);
    let mut roots = [0u8; FORS_K * N];
    let mut off = 0usize;

    for (t, &idx_t) in indices.iter().enumerate() {
        let mut sk = [0u8; N];
        sk.copy_from_slice(&fors_sig[off..off + N]);
        off += N;

        let mut work_adrs = *adrs;
        let leaf_global = ((t as u32) << FORS_A) + idx_t;
        work_adrs.set_tree_height(0);
        work_adrs.set_tree_index(leaf_global);
        let mut node = hash_f(midstate, &work_adrs, &sk);

        for j in 0..FORS_A {
            let mut auth = [0u8; N];
            auth.copy_from_slice(&fors_sig[off..off + N]);
            off += N;

            work_adrs.set_tree_height((j + 1) as u32);
            let is_right = ((idx_t >> j) & 1) == 1;
            let next_idx = if is_right {
                (work_adrs.get_tree_index() - 1) / 2
            } else {
                work_adrs.get_tree_index() / 2
            };
            work_adrs.set_tree_index(next_idx);
            node = if is_right {
                hash_h(midstate, &work_adrs, &auth, &node)
            } else {
                hash_h(midstate, &work_adrs, &node, &auth)
            };
        }
        roots[t * N..(t + 1) * N].copy_from_slice(&node);
    }

    let mut root_adrs = *adrs;
    root_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    root_adrs.set_keypair(adrs.get_keypair());
    tweak_hash_tl(midstate, &root_adrs, &roots)
}

/// Split 30-byte `H_msg` digest into `(md[21], idx_tree: u64, idx_leaf: u32)`.
fn split_digest(digest: &[u8; MSG_DIGEST_LEN]) -> (&[u8], u64, u32) {
    let md = &digest[..21];
    let mut tree_bytes = [0u8; 8];
    tree_bytes[1..8].copy_from_slice(&digest[21..28]);
    let idx_tree = u64::from_be_bytes(tree_bytes) & ((1u64 << (H_TOTAL - H_PRIME)) - 1);
    let idx_leaf =
        u32::from(u16::from_be_bytes([digest[28], digest[29]])) & ((1u32 << H_PRIME) - 1);
    (md, idx_tree, idx_leaf)
}

// ============================================================================
// Public FIPS 205 SLH-DSA-SHA2-128s API
// ============================================================================

/// FIPS 205 Algorithm 18 `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` for `SLH-DSA-SHA2-128s`.
pub fn keygen_internal(
    sk_seed: &[u8; N],
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
) -> ([u8; PK_SIZE], [u8; SK_SIZE]) {
    let midstate = pk_seed_midstate(pk_seed);
    let mut adrs = Adrs::new();
    adrs.set_layer((D - 1) as u32);
    let pk_root = xmss_node(sk_seed, 0, H_PRIME as u32, &midstate, &adrs);

    let mut pk = [0u8; PK_SIZE];
    pk[..N].copy_from_slice(pk_seed);
    pk[N..].copy_from_slice(&pk_root);

    let mut sk = [0u8; SK_SIZE];
    sk[..N].copy_from_slice(sk_seed);
    sk[N..2 * N].copy_from_slice(sk_prf);
    sk[2 * N..3 * N].copy_from_slice(pk_seed);
    sk[3 * N..4 * N].copy_from_slice(&pk_root);
    (pk, sk)
}

/// FIPS 205 Algorithm 19 `slh_sign_internal` with pure FIPS 205 empty-context framing (`M' = 0x00 || 0x00 || M`).
pub fn sign_internal(sk: &[u8; SK_SIZE], message: &[u8], opt_rand: &[u8; N]) -> [u8; SIG_SIZE] {
    let mut sk_seed = [0u8; N];
    let mut sk_prf = [0u8; N];
    let mut pk_seed = [0u8; N];
    let mut pk_root = [0u8; N];
    sk_seed.copy_from_slice(&sk[..N]);
    sk_prf.copy_from_slice(&sk[N..2 * N]);
    pk_seed.copy_from_slice(&sk[2 * N..3 * N]);
    pk_root.copy_from_slice(&sk[3 * N..4 * N]);

    let midstate = pk_seed_midstate(&pk_seed);
    let r = hash_prf_msg(&sk_prf, opt_rand, message);
    let digest = hash_h_msg(&r, &pk_seed, &pk_root, message);
    let (md, mut idx_tree, mut idx_leaf) = split_digest(&digest);

    let mut sig = [0u8; SIG_SIZE];
    let mut off = 0usize;
    sig[off..off + N].copy_from_slice(&r);
    off += N;

    // FORS signature at layer 0.
    let mut fors_adrs = Adrs::new();
    fors_adrs.set_tree(idx_tree);
    fors_adrs.set_type_and_clear(ADRS_FORS_TREE);
    fors_adrs.set_keypair(idx_leaf);
    let fors_sig = fors_sign(md, &sk_seed, &midstate, &fors_adrs);
    sig[off..off + FORS_SIG_SIZE].copy_from_slice(&fors_sig);
    off += FORS_SIG_SIZE;

    let mut root = fors_pk_from_sig(&fors_sig, md, &midstate, &fors_adrs);

    // Hypertree signature across d = 7 layers.
    for layer in 0..D {
        let mut ht_adrs = Adrs::new();
        ht_adrs.set_layer(layer as u32);
        ht_adrs.set_tree(idx_tree);

        let xmss_sig = xmss_sign(&root, &sk_seed, idx_leaf, &midstate, &ht_adrs);
        sig[off..off + XMSS_SIG_SIZE].copy_from_slice(&xmss_sig);
        off += XMSS_SIG_SIZE;

        if layer + 1 < D {
            root = xmss_pk_from_sig(idx_leaf, &xmss_sig, &root, &midstate, &ht_adrs);
            idx_leaf = (idx_tree & ((1u64 << H_PRIME) - 1)) as u32;
            idx_tree >>= H_PRIME;
        }
    }

    volatile_zero(&mut sk_seed);
    volatile_zero(&mut sk_prf);
    sig
}

/// FIPS 205 Algorithm 20 `slh_verify_internal` with pure FIPS 205 empty-context framing (`M' = 0x00 || 0x00 || M`).
pub fn verify(pk: &[u8; PK_SIZE], message: &[u8], sig: &[u8; SIG_SIZE]) -> bool {
    let mut pk_seed = [0u8; N];
    let mut pk_root = [0u8; N];
    pk_seed.copy_from_slice(&pk[..N]);
    pk_root.copy_from_slice(&pk[N..]);

    let midstate = pk_seed_midstate(&pk_seed);
    let mut r = [0u8; N];
    r.copy_from_slice(&sig[..N]);

    let digest = hash_h_msg(&r, &pk_seed, &pk_root, message);
    let (md, mut idx_tree, mut idx_leaf) = split_digest(&digest);

    let fors_sig = &sig[N..N + FORS_SIG_SIZE];
    let mut fors_adrs = Adrs::new();
    fors_adrs.set_tree(idx_tree);
    fors_adrs.set_type_and_clear(ADRS_FORS_TREE);
    fors_adrs.set_keypair(idx_leaf);
    let mut node = fors_pk_from_sig(fors_sig, md, &midstate, &fors_adrs);

    let mut off = N + FORS_SIG_SIZE;
    for layer in 0..D {
        let mut ht_adrs = Adrs::new();
        ht_adrs.set_layer(layer as u32);
        ht_adrs.set_tree(idx_tree);
        let xmss_sig = &sig[off..off + XMSS_SIG_SIZE];
        off += XMSS_SIG_SIZE;

        node = xmss_pk_from_sig(idx_leaf, xmss_sig, &node, &midstate, &ht_adrs);
        idx_leaf = (idx_tree & ((1u64 << H_PRIME) - 1)) as u32;
        idx_tree >>= H_PRIME;
    }

    let mut diff = 0u8;
    for i in 0..N {
        diff |= node[i] ^ pk_root[i];
    }
    core::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::{
        fors_indices_from_md, pk_seed_midstate, wots_pk_from_sig, wots_pk_gen, wots_sign, Adrs,
        ADRS_WOTS_HASH, FORS_K, N,
    };
    #[cfg(not(miri))]
    use super::{keygen_internal, sign_internal, verify, PK_SIZE, SIG_SIZE, SK_SIZE};

    #[test]
    fn wots_plus_and_adrs_compression_roundtrip() {
        let sk_seed = [0x11u8; N];
        let pk_seed = [0x22u8; N];
        let midstate = pk_seed_midstate(&pk_seed);
        let msg = [0xA5u8; N];

        let mut adrs = Adrs::new();
        adrs.set_layer(3);
        adrs.set_tree(0x0102_0304_0506_0708);
        adrs.set_type_and_clear(ADRS_WOTS_HASH);
        adrs.set_keypair(7);

        let compressed = adrs.compress();
        assert_eq!(compressed[0], 3);
        assert_eq!(&compressed[1..9], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(compressed[9], ADRS_WOTS_HASH as u8);

        let pk = wots_pk_gen(&sk_seed, &midstate, &adrs);
        let sig = wots_sign(&msg, &sk_seed, &midstate, &adrs);
        let recovered = wots_pk_from_sig(&sig, &msg, &midstate, &adrs);
        assert_eq!(pk, recovered);

        // Single-bit flip in message yields a different recovered WOTS+ public key.
        let mut bad_msg = msg;
        bad_msg[0] ^= 0x01;
        assert_ne!(wots_pk_from_sig(&sig, &bad_msg, &midstate, &adrs), pk);

        // Verify 21-byte FORS index extraction bounds (< 4096).
        let md = [0xABu8; 21];
        let indices = fors_indices_from_md(&md);
        assert_eq!(indices.len(), FORS_K);
        assert!(indices.iter().all(|&i| i < 4096));
    }

    #[test]
    #[cfg(not(miri))]
    fn slh_dsa_sha2_128s_roundtrip_and_tamper_rejection() {
        let sk_seed = [0x01u8; N];
        let sk_prf = [0x02u8; N];
        let pk_seed = [0x03u8; N];
        let opt_rand = [0x04u8; N];
        let message = b"TAUHAULITY FIPS 205 SLH-DSA-SHA2-128s test message";

        let (pk, sk) = keygen_internal(&sk_seed, &sk_prf, &pk_seed);
        assert_eq!(pk.len(), PK_SIZE);
        assert_eq!(sk.len(), SK_SIZE);

        let sig = sign_internal(&sk, message, &opt_rand);
        assert_eq!(sig.len(), SIG_SIZE);
        assert!(verify(&pk, message, &sig));

        // Message tamper rejected.
        let mut bad_msg = message.to_vec();
        bad_msg[0] ^= 0x01;
        assert!(!verify(&pk, &bad_msg, &sig));

        // Public key tamper rejected.
        let mut bad_pk = pk;
        bad_pk[N] ^= 0x01;
        assert!(!verify(&bad_pk, message, &sig));

        // Signature tamper rejected (FORS region and HT region).
        let mut bad_sig_fors = sig;
        bad_sig_fors[N + 5] ^= 0x01;
        assert!(!verify(&pk, message, &bad_sig_fors));

        let mut bad_sig_ht = sig;
        bad_sig_ht[SIG_SIZE - 1] ^= 0x80;
        assert!(!verify(&pk, message, &bad_sig_ht));
    }
}
