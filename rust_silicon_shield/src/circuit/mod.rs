//! Phase 2 + Phase 3 LIB Circuit cryptographic primitives, PQC core, memory hygiene, and framing.
//!
//! This module implements the zero-crate native cryptographic core for the
//! LIB Circuit protocol:
//!
//! - [`sha512`]: RFC 6234 SHA-512, RFC 2104 HMAC-SHA-512, RFC 5869 HKDF-SHA-512,
//!   and the Dual-PRF hybrid KEM combiner.
//! - [`keccak`]: FIPS 202 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256.
//! - [`xchacha20_poly1305`]: Constant-time RFC 8439 ChaCha20, Poly1305 (5x26-bit
//!   limbs), HChaCha20, and XChaCha20-Poly1305 AEAD.
//! - [`aes256_gcm`]: Constant-time algebraic FIPS 197 AES-256 and NIST SP 800-38D GCM AEAD.
//! - [`curve25519`]: Constant-time GF(2^255-19), X25519 (RFC 7748), and Ed25519 (RFC 8032).
//! - [`ml_kem1024`]: FIPS 203 ML-KEM-1024 post-quantum KEM.
//! - [`ml_dsa87`]: FIPS 204 ML-DSA-87 post-quantum digital signatures.
//! - [`slh_dsa`]: FIPS 205 SLH-DSA-SHA2-128s stateless hash-based signatures.
//! - [`dudect`]: Constant-time Welch's t-test timing leakage audit harness.
//! - [`mem_hygiene`]: Volatile memory scrubbing, OS core-dump suppression, and
//!   guard-paged locked buffers.
//! - [`framing`]: Fail-closed 64 KiB chunked `CIRC` envelope framing (suites `0x0001` & `0x0002`).

#![deny(unsafe_code)]

pub mod aes256_gcm;
pub mod curve25519;
pub mod dudect;
pub mod framing;
pub mod keccak;
pub mod mem_hygiene;
pub mod ml_dsa87;
pub mod ml_kem1024;
pub mod sha512;
pub mod slh_dsa;
pub mod xchacha20_poly1305;

use core::fmt;

/// Typed error surface for all LIB Circuit cryptographic and framing operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitError {
    /// A fixed-size input slice did not match its required byte length.
    InvalidInputLength,
    /// HKDF-Expand received a PRK shorter than HashLen (64 bytes for SHA-512).
    InvalidPrkLength,
    /// HKDF-Expand output length exceeded `255 * 64` (16,320 bytes).
    OutputTooLarge,
    /// Caller-provided output buffer is smaller than required.
    OutputBufferTooSmall,
    /// Cipher suite identifier is unsupported or disallowed.
    UnsupportedSuiteId,
    /// Envelope header magic bytes did not equal `b"CIRC"`.
    InvalidMagic,
    /// Envelope header version is unsupported.
    InvalidVersion,
    /// Envelope header flags contained unknown bits.
    InvalidFlags,
    /// Input buffer was shorter than the 1,641-byte `CIRC` header.
    TruncatedHeader,
    /// Chunk frame header or ciphertext was truncated or shorter than 16 bytes.
    TruncatedChunk,
    /// Chunk frame declared a ciphertext length above `65536 + 16` bytes.
    OversizedChunk,
    /// Chunk `is_final` byte was neither `0` nor `1`.
    InvalidFinalFlag,
    /// Envelope ended without a terminal `is_final == 1` chunk.
    MissingFinalChunk,
    /// Extra unauthenticated bytes appeared after the terminal chunk.
    TrailingData,
    /// Poly1305 authentication tag verification failed.
    AuthFailed,
    /// Chunk counter exceeded the permitted maximum.
    ChunkIndexOverflow,
    /// X25519 key agreement produced an all-zero low-order shared secret.
    LowOrderPoint,
    /// Encoded public key failed canonical range or modulus validation.
    InvalidPublicKey,
    /// Encoded secret/decapsulation key failed integrity or structural validation.
    InvalidSecretKey,
    /// Rejection-sampling signing loop exhausted its iteration ceiling.
    SigningRejected,
}

impl fmt::Display for CircuitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidInputLength => "invalid input length",
            Self::InvalidPrkLength => "HKDF PRK length must be at least 64 bytes",
            Self::OutputTooLarge => "HKDF output length exceeds 255 * 64 bytes",
            Self::OutputBufferTooSmall => "output buffer is too small",
            Self::UnsupportedSuiteId => "unsupported cipher suite id",
            Self::InvalidMagic => "invalid circuit header magic",
            Self::InvalidVersion => "unsupported circuit header version",
            Self::InvalidFlags => "unknown circuit header flag bits",
            Self::TruncatedHeader => "truncated circuit header",
            Self::TruncatedChunk => "truncated circuit chunk",
            Self::OversizedChunk => "chunk length exceeds 65536 + 16 bytes",
            Self::InvalidFinalFlag => "invalid chunk is_final byte",
            Self::MissingFinalChunk => "envelope stream ended without final chunk",
            Self::TrailingData => "trailing bytes after final chunk",
            Self::AuthFailed => "AEAD authentication tag verification failed",
            Self::ChunkIndexOverflow => "chunk index exceeded maximum limit",
            Self::LowOrderPoint => "X25519 shared secret is all-zero low-order point",
            Self::InvalidPublicKey => "public key failed canonical modulus/encoding check",
            Self::InvalidSecretKey => "secret key failed integrity/encoding check",
            Self::SigningRejected => "ML-DSA signing rejection loop exceeded limit",
        };
        f.write_str(message)
    }
}

impl std::error::Error for CircuitError {}
