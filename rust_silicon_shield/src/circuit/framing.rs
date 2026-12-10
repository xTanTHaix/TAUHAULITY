//! Fail-closed 64 KiB chunked `CIRC` envelope framing over XChaCha20-Poly1305 and AES-256-GCM.
//!
//! Wire format (100% byte-for-byte compatible with Python `tauhaulity/circuit/framing.py`):
//!
//! - Header (1,641 bytes):
//!   `b"CIRC" || version(u16 BE) || suite_id(u16 BE) || flags(u8) || salt(32) || classical_ct(32) || pqc_ct(1568)`
//! - Sequence of one or more frames:
//!   `uint32_be(ct_with_tag_len) || uint8(is_final) || ciphertext || tag(16)`
//! - Per-chunk nonce:
//!   - `SUITE_XCHACHA20 (0x0001)` (24 bytes):
//!     `base_nonce[..24] XOR ([0u8; 15] || is_final(u8) || chunk_index(u64 BE))`
//!   - `SUITE_AES256GCM (0x0002)` (12 bytes):
//!     `base_nonce[..12] XOR ([0u8; 3] || is_final(u8) || chunk_index(u64 BE))`
//! - Per-chunk AAD (1,650 bytes):
//!   `header_bytes[..1641] || chunk_index(u64 BE) || is_final(u8)`
//!
//! An empty plaintext produces exactly one final chunk (`chunk_index = 0`,
//! `is_final = 1`, `ct_with_tag_len = 16`).

use crate::circuit::aes256_gcm::{
    aes256_gcm_open, aes256_gcm_seal, NONCE_SIZE as AES_GCM_NONCE_SIZE,
};
use crate::circuit::mem_hygiene::volatile_zero;
use crate::circuit::sha512::{
    DerivedKeys, BASE_NONCE_SIZE, CLASSICAL_CT_SIZE, PQC_CT_SIZE, SALT_SIZE,
};
use crate::circuit::xchacha20_poly1305::{
    xchacha20_poly1305_open, xchacha20_poly1305_seal, TAG_SIZE as AEAD_TAG_SIZE, XNONCE_SIZE,
};
use crate::circuit::CircuitError;

/// Envelope magic bytes (`b"CIRC"`).
pub const MAGIC: [u8; 4] = *b"CIRC";
/// Current LIB Circuit envelope version.
pub const CURRENT_VERSION: u16 = 0x0001;
/// Phase 2 XChaCha20-Poly1305 hybrid cipher suite identifier.
pub const SUITE_XCHACHA20: u16 = 0x0001;
/// Reserved AES-256-GCM hybrid cipher suite identifier.
pub const SUITE_AES256GCM: u16 = 0x0002;
/// Header flag: chunked streaming envelope.
pub const FLAG_CHUNKED: u8 = 0x01;
/// Header flag: dual classical + PQC signature attached.
pub const FLAG_DUAL_SIGNATURE: u8 = 0x02;
/// Mask of all valid header flag bits.
pub const KNOWN_FLAG_MASK: u8 = FLAG_CHUNKED | FLAG_DUAL_SIGNATURE;

/// Fixed wire size of the `CIRC` envelope header in bytes.
pub const HEADER_SIZE: usize = 1641;
/// Maximum plaintext bytes per chunk (64 KiB).
pub const CHUNK_PLAINTEXT_SIZE: usize = 65536;
/// Poly1305 tag size in bytes.
pub const TAG_SIZE: usize = AEAD_TAG_SIZE;
/// Per-chunk frame header size (`uint32_be(ct_with_tag_len) || uint8(is_final)`).
pub const CHUNK_HEADER_SIZE: usize = 5;
/// Hard ceiling on chunks per envelope to prevent unbounded counter wraparound.
pub const MAX_CHUNKS: u64 = 1u64 << 32;

/// Parsed representation of the 1,641-byte `CIRC` envelope header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub suite_id: u16,
    pub flags: u8,
    pub salt: [u8; SALT_SIZE],
    pub classical_ct: [u8; CLASSICAL_CT_SIZE],
    pub pqc_ct: [u8; PQC_CT_SIZE],
}

impl CircuitHeader {
    /// Validate header invariants and serialize to the exact 1,641-byte wire image.
    pub fn serialize(&self) -> Result<[u8; HEADER_SIZE], CircuitError> {
        validate_header_fields(&self.magic, self.version, self.suite_id, self.flags)?;
        let mut out = [0u8; HEADER_SIZE];
        out[0..4].copy_from_slice(&self.magic);
        out[4..6].copy_from_slice(&self.version.to_be_bytes());
        out[6..8].copy_from_slice(&self.suite_id.to_be_bytes());
        out[8] = self.flags;
        out[9..41].copy_from_slice(&self.salt);
        out[41..73].copy_from_slice(&self.classical_ct);
        out[73..HEADER_SIZE].copy_from_slice(&self.pqc_ct);
        Ok(out)
    }

    /// Parse and validate the 1,641-byte `CIRC` header from the front of `bytes`.
    pub fn parse(bytes: &[u8]) -> Result<Self, CircuitError> {
        if bytes.len() < HEADER_SIZE {
            return Err(CircuitError::TruncatedHeader);
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        let suite_id = u16::from_be_bytes([bytes[6], bytes[7]]);
        let flags = bytes[8];
        validate_header_fields(&magic, version, suite_id, flags)?;

        let mut salt = [0u8; SALT_SIZE];
        salt.copy_from_slice(&bytes[9..41]);
        let mut classical_ct = [0u8; CLASSICAL_CT_SIZE];
        classical_ct.copy_from_slice(&bytes[41..73]);
        let mut pqc_ct = [0u8; PQC_CT_SIZE];
        pqc_ct.copy_from_slice(&bytes[73..HEADER_SIZE]);

        Ok(Self {
            magic,
            version,
            suite_id,
            flags,
            salt,
            classical_ct,
            pqc_ct,
        })
    }
}

fn validate_header_fields(
    magic: &[u8; 4],
    version: u16,
    suite_id: u16,
    flags: u8,
) -> Result<(), CircuitError> {
    if magic != &MAGIC {
        return Err(CircuitError::InvalidMagic);
    }
    if version != CURRENT_VERSION {
        return Err(CircuitError::InvalidVersion);
    }
    if suite_id != SUITE_XCHACHA20 && suite_id != SUITE_AES256GCM {
        return Err(CircuitError::UnsupportedSuiteId);
    }
    if (flags & !KNOWN_FLAG_MASK) != 0 {
        return Err(CircuitError::InvalidFlags);
    }
    Ok(())
}

/// Derive the 24-byte per-chunk XChaCha20 nonce matching `tauhaulity/circuit/combiner.py`.
///
/// Places `(is_final_byte || uint64_be(chunk_index))` in the trailing 9 bytes of
/// a 24-byte zero mask and XORs it with `base_nonce[..24]`.
pub fn derive_chunk_nonce(
    base_nonce: &[u8; BASE_NONCE_SIZE],
    chunk_index: u64,
    is_final: bool,
) -> [u8; XNONCE_SIZE] {
    let mut mask = [0u8; XNONCE_SIZE];
    mask[XNONCE_SIZE - 9] = u8::from(is_final);
    mask[XNONCE_SIZE - 8..XNONCE_SIZE].copy_from_slice(&chunk_index.to_be_bytes());

    let mut out = [0u8; XNONCE_SIZE];
    for idx in 0..XNONCE_SIZE {
        out[idx] = base_nonce[idx] ^ mask[idx];
    }
    out
}

/// Derive the 12-byte per-chunk AES-256-GCM nonce matching `tauhaulity/circuit/combiner.py`.
///
/// Places `(is_final_byte || uint64_be(chunk_index))` in the trailing 9 bytes of
/// a 12-byte zero mask and XORs it with `base_nonce[..12]`.
pub fn derive_chunk_nonce_12(
    base_nonce: &[u8; BASE_NONCE_SIZE],
    chunk_index: u64,
    is_final: bool,
) -> [u8; AES_GCM_NONCE_SIZE] {
    let mut mask = [0u8; AES_GCM_NONCE_SIZE];
    mask[AES_GCM_NONCE_SIZE - 9] = u8::from(is_final);
    mask[AES_GCM_NONCE_SIZE - 8..AES_GCM_NONCE_SIZE].copy_from_slice(&chunk_index.to_be_bytes());

    let mut out = [0u8; AES_GCM_NONCE_SIZE];
    for idx in 0..AES_GCM_NONCE_SIZE {
        out[idx] = base_nonce[idx] ^ mask[idx];
    }
    out
}

/// Build the 1,650-byte per-chunk AAD (`header_bytes || uint64_be(chunk_index) || uint8(is_final)`).
pub fn build_chunk_aad(
    header_bytes: &[u8; HEADER_SIZE],
    chunk_index: u64,
    is_final: bool,
) -> [u8; HEADER_SIZE + 9] {
    let mut aad = [0u8; HEADER_SIZE + 9];
    aad[..HEADER_SIZE].copy_from_slice(header_bytes);
    aad[HEADER_SIZE..HEADER_SIZE + 8].copy_from_slice(&chunk_index.to_be_bytes());
    aad[HEADER_SIZE + 8] = u8::from(is_final);
    aad
}

/// Seal `plaintext` into a complete `CIRC` chunked envelope bound to `header` and `keys`.
pub fn seal_envelope(
    header: &CircuitHeader,
    keys: &DerivedKeys,
    plaintext: &[u8],
) -> Result<Vec<u8>, CircuitError> {
    seal_envelope_with_chunk_size(header, keys, plaintext, CHUNK_PLAINTEXT_SIZE)
}

fn seal_envelope_with_chunk_size(
    header: &CircuitHeader,
    keys: &DerivedKeys,
    plaintext: &[u8],
    chunk_plaintext_size: usize,
) -> Result<Vec<u8>, CircuitError> {
    debug_assert!(chunk_plaintext_size > 0);
    let header_bytes = header.serialize()?;

    let num_chunks: usize = if plaintext.is_empty() {
        1
    } else {
        plaintext.len().div_ceil(chunk_plaintext_size)
    };
    if (num_chunks as u64) > MAX_CHUNKS {
        return Err(CircuitError::ChunkIndexOverflow);
    }

    let overhead = HEADER_SIZE
        .checked_add(
            num_chunks
                .checked_mul(CHUNK_HEADER_SIZE + TAG_SIZE)
                .ok_or(CircuitError::OutputTooLarge)?,
        )
        .ok_or(CircuitError::OutputTooLarge)?;
    let total_capacity = overhead
        .checked_add(plaintext.len())
        .ok_or(CircuitError::OutputTooLarge)?;

    let mut out = Vec::with_capacity(total_capacity);
    out.extend_from_slice(&header_bytes);

    for chunk_idx in 0..num_chunks {
        let start = chunk_idx * chunk_plaintext_size;
        let end = core::cmp::min(start + chunk_plaintext_size, plaintext.len());
        let chunk_pt = &plaintext[start..end];
        let is_final = chunk_idx + 1 == num_chunks;

        let aad = build_chunk_aad(&header_bytes, chunk_idx as u64, is_final);

        let ct_with_tag_len = chunk_pt.len() + TAG_SIZE;
        out.extend_from_slice(&(ct_with_tag_len as u32).to_be_bytes());
        out.push(u8::from(is_final));

        let write_start = out.len();
        out.resize(write_start + ct_with_tag_len, 0u8);
        let seal_res = match header.suite_id {
            SUITE_XCHACHA20 => {
                let mut nonce = derive_chunk_nonce(&keys.base_nonce, chunk_idx as u64, is_final);
                let res = xchacha20_poly1305_seal(
                    &keys.fek,
                    &nonce,
                    chunk_pt,
                    &aad,
                    &mut out[write_start..write_start + ct_with_tag_len],
                );
                volatile_zero(&mut nonce);
                res
            }
            SUITE_AES256GCM => {
                let mut nonce = derive_chunk_nonce_12(&keys.base_nonce, chunk_idx as u64, is_final);
                let res = aes256_gcm_seal(
                    &keys.fek,
                    &nonce,
                    chunk_pt,
                    &aad,
                    &mut out[write_start..write_start + ct_with_tag_len],
                );
                volatile_zero(&mut nonce);
                res
            }
            _ => Err(CircuitError::UnsupportedSuiteId),
        };
        if let Err(err) = seal_res {
            volatile_zero(&mut out);
            return Err(err);
        }
    }

    Ok(out)
}

/// Parse, authenticate, and decrypt a complete `CIRC` chunked envelope fail-closed.
///
/// If any structural or Poly1305 authentication check fails on any chunk, all
/// previously decrypted plaintext bytes are volatile-zeroed before returning `Err`.
pub fn open_envelope(
    raw: &[u8],
    keys: &DerivedKeys,
) -> Result<(CircuitHeader, Vec<u8>), CircuitError> {
    open_envelope_with_chunk_size(raw, keys, CHUNK_PLAINTEXT_SIZE)
}

fn open_envelope_with_chunk_size(
    raw: &[u8],
    keys: &DerivedKeys,
    max_chunk_plaintext_size: usize,
) -> Result<(CircuitHeader, Vec<u8>), CircuitError> {
    let header = CircuitHeader::parse(raw)?;
    let mut header_bytes = [0u8; HEADER_SIZE];
    header_bytes.copy_from_slice(&raw[..HEADER_SIZE]);

    let mut offset = HEADER_SIZE;
    let mut chunk_index: u64 = 0;
    let mut plaintext = Vec::new();
    let mut saw_final = false;

    while offset < raw.len() {
        if chunk_index >= MAX_CHUNKS {
            volatile_zero(&mut plaintext);
            return Err(CircuitError::ChunkIndexOverflow);
        }
        if raw.len() - offset < CHUNK_HEADER_SIZE {
            volatile_zero(&mut plaintext);
            return Err(CircuitError::TruncatedChunk);
        }

        let ct_with_tag_len = u32::from_be_bytes([
            raw[offset],
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
        ]) as usize;
        let is_final_byte = raw[offset + 4];
        offset += CHUNK_HEADER_SIZE;

        if is_final_byte > 1 {
            volatile_zero(&mut plaintext);
            return Err(CircuitError::InvalidFinalFlag);
        }
        if ct_with_tag_len < TAG_SIZE {
            volatile_zero(&mut plaintext);
            return Err(CircuitError::TruncatedChunk);
        }
        if ct_with_tag_len > max_chunk_plaintext_size + TAG_SIZE {
            volatile_zero(&mut plaintext);
            return Err(CircuitError::OversizedChunk);
        }
        if raw.len() - offset < ct_with_tag_len {
            volatile_zero(&mut plaintext);
            return Err(CircuitError::TruncatedChunk);
        }

        let ct_and_tag = &raw[offset..offset + ct_with_tag_len];
        offset += ct_with_tag_len;

        let is_final = is_final_byte == 1;
        let pt_len = ct_with_tag_len - TAG_SIZE;

        let aad = build_chunk_aad(&header_bytes, chunk_index, is_final);

        let mut chunk_pt = vec![0u8; pt_len];
        let open_res = match header.suite_id {
            SUITE_XCHACHA20 => {
                let mut nonce = derive_chunk_nonce(&keys.base_nonce, chunk_index, is_final);
                let res =
                    xchacha20_poly1305_open(&keys.fek, &nonce, ct_and_tag, &aad, &mut chunk_pt);
                volatile_zero(&mut nonce);
                res
            }
            SUITE_AES256GCM => {
                let mut nonce = derive_chunk_nonce_12(&keys.base_nonce, chunk_index, is_final);
                let res = aes256_gcm_open(&keys.fek, &nonce, ct_and_tag, &aad, &mut chunk_pt);
                volatile_zero(&mut nonce);
                res
            }
            _ => Err(CircuitError::UnsupportedSuiteId),
        };

        match open_res {
            Ok(written) => {
                debug_assert_eq!(written, pt_len);
                plaintext.extend_from_slice(&chunk_pt[..written]);
                volatile_zero(&mut chunk_pt);
            }
            Err(err) => {
                volatile_zero(&mut chunk_pt);
                volatile_zero(&mut plaintext);
                return Err(err);
            }
        }

        if is_final {
            saw_final = true;
            if offset != raw.len() {
                volatile_zero(&mut plaintext);
                return Err(CircuitError::TrailingData);
            }
            break;
        }

        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(CircuitError::ChunkIndexOverflow)?;
    }

    if !saw_final {
        volatile_zero(&mut plaintext);
        return Err(CircuitError::MissingFinalChunk);
    }

    Ok((header, plaintext))
}

#[cfg(test)]
mod tests {
    #[cfg(not(miri))]
    use super::CHUNK_PLAINTEXT_SIZE;
    use super::{
        open_envelope, open_envelope_with_chunk_size, seal_envelope, seal_envelope_with_chunk_size,
        CircuitHeader, CHUNK_HEADER_SIZE, CURRENT_VERSION, FLAG_CHUNKED, HEADER_SIZE, MAGIC,
        SUITE_AES256GCM, SUITE_XCHACHA20, TAG_SIZE,
    };
    use crate::circuit::sha512::{combine_hybrid_secrets, DerivedKeys, DEFAULT_COMBINER_LABEL};
    use crate::circuit::CircuitError;

    fn sample_header_and_keys() -> (CircuitHeader, DerivedKeys) {
        let mut salt = [0u8; 32];
        let mut ss_cl = [0u8; 32];
        let mut ss_pqc = [0u8; 32];
        let mut ct_cl = [0u8; 32];
        let mut ct_pqc = [0u8; 1568];
        for idx in 0..32 {
            salt[idx] = idx as u8;
            ss_cl[idx] = (idx + 0x10) as u8;
            ss_pqc[idx] = (idx + 0x30) as u8;
            ct_cl[idx] = (idx + 0x50) as u8;
        }
        for (idx, byte) in ct_pqc.iter_mut().enumerate() {
            *byte = ((idx * 7 + 3) & 0xff) as u8;
        }
        let header = CircuitHeader {
            magic: MAGIC,
            version: CURRENT_VERSION,
            suite_id: SUITE_XCHACHA20,
            flags: FLAG_CHUNKED,
            salt,
            classical_ct: ct_cl,
            pqc_ct: ct_pqc,
        };
        let keys = combine_hybrid_secrets(
            &salt,
            &ss_cl,
            &ss_pqc,
            &ct_cl,
            &ct_pqc,
            SUITE_XCHACHA20,
            DEFAULT_COMBINER_LABEL,
        )
        .expect("derive keys");
        (header, keys)
    }

    #[test]
    fn roundtrip_across_chunk_boundaries() {
        let (header, keys) = sample_header_and_keys();

        // Exercise default 64 KiB framing directly across boundary sizes.
        #[cfg(not(miri))]
        let default_sizes = [0usize, 1, 65535, 65536, 65537, 150_000];
        #[cfg(miri)]
        let default_sizes = [0usize, 1, 64];
        for size in default_sizes {
            let payload: Vec<u8> = (0..size).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
            let sealed = seal_envelope(&header, &keys, &payload).expect("seal succeeds");
            if size == 0 {
                assert_eq!(sealed.len(), HEADER_SIZE + CHUNK_HEADER_SIZE + TAG_SIZE);
                assert_eq!(sealed[HEADER_SIZE + 4], 1);
            }
            let (parsed, opened) = open_envelope(&sealed, &keys).expect("open succeeds");
            assert_eq!(parsed, header);
            assert_eq!(opened, payload);
        }

        // Under Miri, also exercise multi-chunk boundary splits (chunk-1, exact, chunk+1, 3 chunks)
        // with a compact chunk size so full multi-chunk logic runs fast without timeout.
        #[cfg(miri)]
        {
            const MIRI_CHUNK_SIZE: usize = 64;
            for size in [63usize, 64, 65, 150] {
                let payload: Vec<u8> = (0..size).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
                let sealed =
                    seal_envelope_with_chunk_size(&header, &keys, &payload, MIRI_CHUNK_SIZE)
                        .expect("miri multi-chunk seal succeeds");
                let (parsed, opened) =
                    open_envelope_with_chunk_size(&sealed, &keys, MIRI_CHUNK_SIZE)
                        .expect("miri multi-chunk open succeeds");
                assert_eq!(parsed, header);
                assert_eq!(opened, payload);
            }
        }
    }

    #[test]
    fn adversarial_tampering_and_framing_attacks_fail_closed() {
        let (header, keys) = sample_header_and_keys();
        #[cfg(not(miri))]
        const TEST_CHUNK_SIZE: usize = CHUNK_PLAINTEXT_SIZE;
        #[cfg(not(miri))]
        const TEST_PAYLOAD_LEN: usize = 150_000;
        #[cfg(miri)]
        const TEST_CHUNK_SIZE: usize = 64;
        #[cfg(miri)]
        const TEST_PAYLOAD_LEN: usize = 150;

        let payload: Vec<u8> = (0..TEST_PAYLOAD_LEN).map(|i| (i & 0xff) as u8).collect();
        let sealed = seal_envelope_with_chunk_size(&header, &keys, &payload, TEST_CHUNK_SIZE)
            .expect("seal 3 chunks");

        // 1. Truncation: drop final chunk (keep header + chunk 0 + chunk 1).
        let chunk0_len = CHUNK_HEADER_SIZE + TEST_CHUNK_SIZE + TAG_SIZE;
        let chunk1_len = CHUNK_HEADER_SIZE + TEST_CHUNK_SIZE + TAG_SIZE;
        let truncated = &sealed[..HEADER_SIZE + chunk0_len + chunk1_len];
        assert_eq!(
            open_envelope_with_chunk_size(truncated, &keys, TEST_CHUNK_SIZE),
            Err(CircuitError::MissingFinalChunk)
        );

        // 2. Chunk swap (reorder chunk 0 and chunk 1).
        let mut swapped = Vec::with_capacity(sealed.len());
        swapped.extend_from_slice(&sealed[..HEADER_SIZE]);
        swapped.extend_from_slice(
            &sealed[HEADER_SIZE + chunk0_len..HEADER_SIZE + chunk0_len + chunk1_len],
        );
        swapped.extend_from_slice(&sealed[HEADER_SIZE..HEADER_SIZE + chunk0_len]);
        swapped.extend_from_slice(&sealed[HEADER_SIZE + chunk0_len + chunk1_len..]);
        assert_eq!(
            open_envelope_with_chunk_size(&swapped, &keys, TEST_CHUNK_SIZE),
            Err(CircuitError::AuthFailed)
        );

        // 3. Chunk duplication (duplicate chunk 0 before chunk 1).
        let mut duplicated = Vec::with_capacity(sealed.len() + chunk0_len);
        duplicated.extend_from_slice(&sealed[..HEADER_SIZE + chunk0_len]);
        duplicated.extend_from_slice(&sealed[HEADER_SIZE..HEADER_SIZE + chunk0_len]);
        duplicated.extend_from_slice(&sealed[HEADER_SIZE + chunk0_len..]);
        assert_eq!(
            open_envelope_with_chunk_size(&duplicated, &keys, TEST_CHUNK_SIZE),
            Err(CircuitError::AuthFailed)
        );

        // 4. Header tamper (flip bit in salt -> AAD mismatch).
        let mut header_tampered = sealed.clone();
        header_tampered[10] ^= 0x01;
        assert_eq!(
            open_envelope_with_chunk_size(&header_tampered, &keys, TEST_CHUNK_SIZE),
            Err(CircuitError::AuthFailed)
        );

        // 5. Tag tamper (flip last byte of final chunk).
        let mut tag_tampered = sealed.clone();
        let last = tag_tampered.len() - 1;
        tag_tampered[last] ^= 0x80;
        assert_eq!(
            open_envelope_with_chunk_size(&tag_tampered, &keys, TEST_CHUNK_SIZE),
            Err(CircuitError::AuthFailed)
        );

        // 6. Trailing garbage after final chunk.
        let mut trailing = sealed.clone();
        trailing.push(0x00);
        assert_eq!(
            open_envelope_with_chunk_size(&trailing, &keys, TEST_CHUNK_SIZE),
            Err(CircuitError::TrailingData)
        );

        // 7. Invalid is_final byte (2).
        let mut bad_flag = sealed.clone();
        bad_flag[HEADER_SIZE + 4] = 2;
        assert_eq!(
            open_envelope_with_chunk_size(&bad_flag, &keys, TEST_CHUNK_SIZE),
            Err(CircuitError::InvalidFinalFlag)
        );

        // 8. Oversized chunk header (> TEST_CHUNK_SIZE + 16).
        let mut oversized = sealed.clone();
        let bad_len = ((TEST_CHUNK_SIZE + TAG_SIZE + 1) as u32).to_be_bytes();
        oversized[HEADER_SIZE..HEADER_SIZE + 4].copy_from_slice(&bad_len);
        assert_eq!(
            open_envelope_with_chunk_size(&oversized, &keys, TEST_CHUNK_SIZE),
            Err(CircuitError::OversizedChunk)
        );

        // 9. Unknown suite_id (0x0099) rejected cleanly.
        let mut unknown_header = header.clone();
        unknown_header.suite_id = 0x0099;
        assert_eq!(
            seal_envelope(&unknown_header, &keys, b"hello"),
            Err(CircuitError::UnsupportedSuiteId)
        );
    }

    #[test]
    fn aes256_gcm_suite_framing_roundtrip_and_tamper_rejection() {
        let (mut header, _) = sample_header_and_keys();
        header.suite_id = SUITE_AES256GCM;
        let keys = combine_hybrid_secrets(
            &header.salt,
            &[0x11u8; 32],
            &[0x22u8; 32],
            &header.classical_ct,
            &header.pqc_ct,
            SUITE_AES256GCM,
            DEFAULT_COMBINER_LABEL,
        )
        .expect("derive AES-GCM keys");

        const TEST_CHUNK: usize = 64;
        #[cfg(not(miri))]
        let sizes: &[usize] = &[0, 1, 63, 64, 65, 150];
        #[cfg(miri)]
        let sizes: &[usize] = &[0, 16];
        for &size in sizes {
            let payload: Vec<u8> = (0..size).map(|i| ((i * 19 + 5) & 0xff) as u8).collect();
            let sealed = seal_envelope_with_chunk_size(&header, &keys, &payload, TEST_CHUNK)
                .expect("AES-GCM seal");
            let (parsed, opened) =
                open_envelope_with_chunk_size(&sealed, &keys, TEST_CHUNK).expect("AES-GCM open");
            assert_eq!(parsed, header);
            assert_eq!(opened, payload);

            let mut tampered = sealed.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            assert_eq!(
                open_envelope_with_chunk_size(&tampered, &keys, TEST_CHUNK),
                Err(CircuitError::AuthFailed)
            );
        }
    }
}
