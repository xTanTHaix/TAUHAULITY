//! Phase 2 LIB Circuit cryptographic primitives, memory hygiene, and framing.
//!
//! This module implements the zero-crate native cryptographic core for the
//! LIB Circuit protocol:
//!
//! - [`sha512`]: RFC 6234 SHA-512, RFC 2104 HMAC-SHA-512, RFC 5869 HKDF-SHA-512,
//!   and the Dual-PRF hybrid KEM combiner.
//! - [`xchacha20_poly1305`]: Constant-time RFC 8439 ChaCha20, Poly1305 (5x26-bit
//!   limbs), HChaCha20, and XChaCha20-Poly1305 AEAD.
//! - [`mem_hygiene`]: Volatile memory scrubbing, OS core-dump suppression, and
//!   guard-paged locked buffers.
//! - [`framing`]: Fail-closed 64 KiB chunked `CIRC` envelope framing.

#![deny(unsafe_code)]

pub mod framing;
pub mod mem_hygiene;
pub mod sha512;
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
        };
        f.write_str(message)
    }
}

impl std::error::Error for CircuitError {}
