//! Single pass buffer triage for the real-time engine.
//!
//! The real-time watcher needs four independent facts about every buffer it
//! sees: a content digest, an overall and a windowed entropy measurement, a
//! checksum, and a fast structural classification. Doing them as four passes
//! over the same bytes (and two of them in Python) costs more than the work
//! itself, so this module produces all of them in one linear walk with no heap
//! allocation: the histogram is a fixed `[u64; 256]` on the stack.
//!
//! # Why the summary is a fixed struct
//!
//! The C ABI writes into caller owned memory. A fixed `#[repr(C)]` struct means
//! the Python side allocates one `ctypes` buffer of known size and the layout
//! never changes between releases, so a version skew shows up as a rejected
//! magic value instead of a silent field shift.
//!
//! # Parity obligation
//!
//! The digest and checksum must match `hashlib.sha256` and the reflected CRC-64
//! table exactly, and the entropy must match `tauhaulity.core.entropy` to within
//! 1e-9. The Python loader re-computes all three on a sample buffer at load time
//! and refuses the library when they disagree, so a divergence here degrades the
//! engine to the pure Python tier rather than producing wrong verdicts.

use crate::crc64;
use crate::sha256;

/// Version of the triage summary layout. Bumped when a field is added, removed
/// or reordered so the Python side can reject a stale library instead of
/// misreading the struct.
pub const TRIAGE_SCHEMA: u32 = 1;

/// Byte offset of the SHA-256 digest inside [`TriageSummary`].
pub const DIGEST_LEN: usize = 32;

// Structural flags. Each one is a cheap, high precision signal that a buffer
// deserves a deeper scanner; none of them is a verdict on its own.

/// ELF executable or shared object magic (`\x7fELF`).
pub const FLAG_ELF: u32 = 1 << 0;
/// PE/COFF executable magic (`MZ` header with a PE signature at the offset).
pub const FLAG_PE: u32 = 1 << 1;
/// Mach-O magic in either byte order, or a fat/universal binary header.
pub const FLAG_MACHO: u32 = 1 << 2;
/// ZIP container, which covers wheels, jars, OOXML and most archive bombs.
pub const FLAG_ZIP: u32 = 1 << 3;
/// CPython bytecode cache header, which starts with a magic number.
pub const FLAG_PYC: u32 = 1 << 4;
/// Pickle protocol 2 or later opcode stream.
pub const FLAG_PICKLE: u32 = 1 << 5;
/// A pickle opcode that can execute code (`GLOBAL`, `REDUCE`, `BUILD`, `INST`,
/// `OBJ`, `NEWOBJ`, `STACK_GLOBAL`).
pub const FLAG_PICKLE_EXEC: u32 = 1 << 6;
/// AWS style access key prefix (`AKIA`, `ASIA`).
pub const FLAG_SECRET_AWS: u32 = 1 << 7;
/// GitHub token prefix (`ghp_`, `gho_`, `ghs_`, `github_pat_`).
pub const FLAG_SECRET_GITHUB: u32 = 1 << 8;
/// PEM private key header.
pub const FLAG_SECRET_PEM: u32 = 1 << 9;
/// Provider API key prefix (`sk-`).
pub const FLAG_SECRET_SK: u32 = 1 << 10;
/// A NUL byte appears inside the first 8 KiB, which text formats never contain.
pub const FLAG_BINARY: u32 = 1 << 11;
/// At least one window crossed the high entropy threshold.
pub const FLAG_HIGH_ENTROPY_WINDOW: u32 = 1 << 12;

/// Outcome of one triage pass.
///
/// The layout is `#[repr(C)]` and every field is fixed width, so the Python
/// `ctypes.Structure` mirror is exact on every supported target.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TriageSummary {
    /// Layout schema; see [`TRIAGE_SCHEMA`].
    pub schema: u32,
    /// Bitmask of the `FLAG_*` constants.
    pub flags: u32,
    /// Number of bytes actually examined.
    pub length: u64,
    /// Reflected CRC-64 of the whole buffer, matching the Python table.
    pub crc64: u64,
    /// Overall Shannon entropy in bits per byte.
    pub entropy: f64,
    /// Highest windowed Shannon entropy in bits per byte.
    pub max_window_entropy: f64,
    /// Number of distinct byte values observed.
    pub distinct_bytes: u32,
    /// Number of windows that crossed the high entropy threshold.
    pub high_entropy_windows: u32,
    /// SHA-256 digest of the whole buffer. All zeros when the caller asked for a
    /// digest-free pass, which is the fast path the hot loop uses.
    pub digest: [u8; DIGEST_LEN],
}

impl TriageSummary {
    /// Return an all-zero summary with the schema field set.
    ///
    /// Used when the C ABI is asked to triage a null pointer: the caller gets a
    /// well formed struct that says "nothing was examined" instead of having to
    /// special case a failed call.
    pub const fn empty() -> Self {
        Self {
            schema: TRIAGE_SCHEMA,
            flags: 0,
            length: 0,
            crc64: 0,
            entropy: 0.0,
            max_window_entropy: 0.0,
            distinct_bytes: 0,
            high_entropy_windows: 0,
            digest: [0u8; DIGEST_LEN],
        }
    }
}

/// Default window for the windowed entropy measurement: 4 KiB matches the
/// Python `block_entropies` default so both tiers report comparable numbers.
pub const DEFAULT_WINDOW: usize = 4096;

/// Entropy at or above which a window is considered suspicious.
///
/// 7.2 bits per byte is the project wide threshold used by the event loop and
/// the entropy radar; keeping the constant here means a native flag and a Python
/// verdict can never disagree about what "high" means.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

/// Compute the Shannon entropy of a fixed histogram.
///
/// The formula is the same one `tauhaulity.core.entropy` evaluates, including
/// the clamp to zero for a single valued buffer, so the two tiers agree.
fn entropy_from_counts(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut distinct = 0u16;
    let mut accumulator = 0.0f64;
    for count in counts {
        if *count != 0 {
            distinct += 1;
            let value = *count as f64;
            accumulator += value * value.log2();
        }
    }
    if distinct <= 1 {
        return 0.0;
    }
    (total_f.log2() - accumulator / total_f).clamp(0.0, 8.0)
}

/// Return true when the buffer starts with `prefix`.
fn starts_with(data: &[u8], prefix: &[u8]) -> bool {
    data.len() >= prefix.len() && &data[..prefix.len()] == prefix
}

/// Return a bitmask of which `needles` occur in `data`, scanning once.
///
/// `classify` needs to know about a dozen credential prefixes. Calling
/// [`contains`] once per prefix walks the whole buffer once per prefix, which
/// dominates the triage cost on a 64 KiB payload. This walks the buffer a single
/// time and dispatches on the first byte of each needle through a 256 entry mask,
/// so the common case touches one table entry and no comparison.
///
/// Returns:
/// A `u32` where bit `index` is set when `needles[index]` was found.
fn contains_any(data: &[u8], needles: &[&[u8]]) -> u32 {
    let mut found = 0u32;
    if needles.is_empty() || data.is_empty() {
        return found;
    }
    // First byte of every needle that is still worth looking for. A needle whose
    // first byte does not appear at a position cannot match there, so the scan
    // only performs a comparison on the byte positions that could start a match.
    let mut first_byte: [bool; 256] = [false; 256];
    for needle in needles {
        if let Some(byte) = needle.first() {
            first_byte[usize::from(*byte)] = true;
        }
    }
    let mut pending = needles.len();
    for (index, byte) in data.iter().enumerate() {
        if !first_byte[usize::from(*byte)] {
            continue;
        }
        for (slot, needle) in needles.iter().enumerate() {
            if found & (1u32 << slot) != 0 {
                continue;
            }
            if data.len() - index < needle.len() {
                continue;
            }
            if &data[index..index + needle.len()] == *needle {
                found |= 1u32 << slot;
                pending -= 1;
            }
        }
        if pending == 0 {
            break;
        }
    }
    found
}

/// Classify the container and credential structure of a buffer.
///
/// Every check is a bounded scan over the already resident bytes; none of them
/// allocates, and the pickle opcode scan is limited to the first 64 KiB because
/// a real opcode stream announces its dangerous calls near the start.
fn classify(data: &[u8]) -> u32 {
    let mut flags = 0u32;

    if starts_with(data, b"\x7fELF") {
        flags |= FLAG_ELF;
    }
    if starts_with(data, b"MZ") {
        // A bare "MZ" is common in text; require the PE signature that a real
        // image carries at the offset stored in the DOS header.
        if data.len() >= 0x40 {
            let offset =
                u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
            if offset + 4 <= data.len() && &data[offset..offset + 4] == b"PE\0\0" {
                flags |= FLAG_PE;
            }
        }
    }
    if starts_with(data, &[0xFE, 0xED, 0xFA, 0xCE])
        || starts_with(data, &[0xCE, 0xFA, 0xED, 0xFE])
        || starts_with(data, &[0xFE, 0xED, 0xFA, 0xCF])
        || starts_with(data, &[0xCF, 0xFA, 0xED, 0xFE])
        || starts_with(data, &[0xCA, 0xFE, 0xBA, 0xBE])
    {
        flags |= FLAG_MACHO;
    }
    if starts_with(data, b"PK\x03\x04") || starts_with(data, b"PK\x05\x06") {
        flags |= FLAG_ZIP;
    }
    // CPython cache headers consist of a two-byte version number followed by
    // the ASCII `\r\n` marker (`0x0D, 0x0A`) in bytes 2..4.
    if data.len() >= 4 && data[2] == b'\r' && data[3] == b'\n' {
        flags |= FLAG_PYC;
    }
    // Pickle protocol 2+ streams open with PROTO (0x80) and a version byte.
    if data.len() >= 2 && data[0] == 0x80 && data[1] <= 5 {
        flags |= FLAG_PICKLE;
    }
    if flags & FLAG_PICKLE != 0 {
        let window = &data[..data.len().min(64 * 1024)];
        // Opcodes that resolve a callable or build an object: the machinery every
        // pickle based code execution gadget needs. Written as a byte-slice
        // literal because the values are protocol opcodes, not characters.
        const EXEC_OPCODES: &[u8] = &[b'c', b'R', b'b', b'i', b'o', 0x93, 0x81];
        if EXEC_OPCODES.iter().any(|opcode| window.contains(opcode)) {
            flags |= FLAG_PICKLE_EXEC;
        }
    }

    // One pass over the buffer answers every credential question at once.
    // Separate `contains` calls would walk the whole payload once per prefix,
    // which costs more than the entropy measurement they accompany.
    // Slot order is fixed and must stay in step with the bit assignments below.
    const CREDENTIAL_MARKERS: &[&[u8]] = &[
        b"AKIA",        // 0: AWS access key id
        b"ASIA",        // 1: AWS temporary access key id
        b"ghp_",        // 2: GitHub personal access token (classic)
        b"gho_",        // 3: GitHub OAuth token
        b"ghs_",        // 4: GitHub server to server token
        b"github_pat_", // 5: GitHub fine grained token
        b"-----BEGIN",  // 6: PEM armour opening line
        b"PRIVATE KEY", // 7: PEM private key label
        b"sk-",         // 8: provider API key prefix
    ];
    const SLOT_AWS: u32 = 1 << 0;
    const SLOT_AWS_TEMP: u32 = 1 << 1;
    const SLOT_GH_CLASSIC: u32 = 1 << 2;
    const SLOT_GH_OAUTH: u32 = 1 << 3;
    const SLOT_GH_SERVER: u32 = 1 << 4;
    const SLOT_GH_FINE: u32 = 1 << 5;
    const SLOT_PEM_BEGIN: u32 = 1 << 6;
    const SLOT_PEM_LABEL: u32 = 1 << 7;
    const SLOT_SK: u32 = 1 << 8;

    let hits = contains_any(data, CREDENTIAL_MARKERS);
    if hits & SLOT_AWS != 0 || hits & SLOT_AWS_TEMP != 0 {
        flags |= FLAG_SECRET_AWS;
    }
    if hits & (SLOT_GH_CLASSIC | SLOT_GH_OAUTH | SLOT_GH_SERVER | SLOT_GH_FINE) != 0 {
        flags |= FLAG_SECRET_GITHUB;
    }
    if hits & SLOT_PEM_BEGIN != 0 && hits & SLOT_PEM_LABEL != 0 {
        flags |= FLAG_SECRET_PEM;
    }
    if hits & SLOT_SK != 0 {
        flags |= FLAG_SECRET_SK;
    }

    let head = &data[..data.len().min(8 * 1024)];
    if head.contains(&0u8) {
        flags |= FLAG_BINARY;
    }

    flags
}

/// Triage one buffer in a single pass.
///
/// Returns a fully populated summary. An empty input still receives the SHA-256
/// digest of the empty string, so the digest field is always a real measurement
/// rather than a placeholder the caller has to special case.
///
/// The digest and checksum reuse the crate's existing implementations rather
/// than re-deriving them: both already carry parity tests against the Python
/// reference, and duplicating the arithmetic here would create a second place
/// for the two tiers to drift apart.
pub fn triage(data: &[u8], window_size: usize) -> TriageSummary {
    triage_inner(data, window_size, true)
}

/// Triage one buffer without computing the SHA-256 digest.
///
/// The crate's dependency free SHA-256 sustains roughly a quarter of the
/// throughput of the standard library's OpenSSL backed implementation, so
/// including it in the hot triage pass caps the whole measurement at the digest
/// rate. A caller that already hashes with `hashlib` (the Python loader does)
/// uses this entry point and keeps the entropy, windowed entropy, checksum and
/// structural flags, which are the parts with no faster standard library
/// equivalent.
///
/// The returned digest field is all zeros. That is distinguishable from a real
/// digest because SHA-256 never produces an all-zero digest for any input.
pub fn triage_without_digest(data: &[u8], window_size: usize) -> TriageSummary {
    triage_inner(data, window_size, false)
}

/// Shared implementation behind both public triage entry points.
fn triage_inner(data: &[u8], window_size: usize, with_digest: bool) -> TriageSummary {
    // One linear walk builds the histogram. Everything else that needs the
    // bytes is a separate bounded scan, which is still cheaper than the four
    // independent Python passes this replaces.
    let mut counts = [0u64; 256];
    for byte in data {
        counts[usize::from(*byte)] += 1;
    }
    let mut distinct = 0u32;
    for count in counts {
        if count != 0 {
            distinct += 1;
        }
    }

    let total = data.len() as u64;
    let entropy = entropy_from_counts(&counts, total);

    // Windowed entropy reuses the same counting routine over each slice. The
    // maximum starts at zero rather than at the overall entropy: on a large
    // buffer the overall value is always higher than any single window (more
    // samples, closer to the true density), so seeding from it would report a
    // window maximum that no window actually reached.
    let window = if window_size == 0 {
        DEFAULT_WINDOW
    } else {
        window_size
    };
    let mut max_window = 0.0f64;
    let mut hot_windows = 0u32;
    if window < data.len() {
        for chunk in data.chunks(window) {
            let mut local = [0u64; 256];
            for byte in chunk {
                local[usize::from(*byte)] += 1;
            }
            let measured = entropy_from_counts(&local, chunk.len() as u64);
            if measured > max_window {
                max_window = measured;
            }
            if measured >= HIGH_ENTROPY_THRESHOLD {
                hot_windows += 1;
            }
        }
    } else {
        // A buffer smaller than one window is its own single window.
        max_window = entropy;
        if entropy >= HIGH_ENTROPY_THRESHOLD {
            hot_windows = 1;
        }
    }

    let mut flags = classify(data);
    if hot_windows > 0 {
        flags |= FLAG_HIGH_ENTROPY_WINDOW;
    }

    let mut digest = [0u8; DIGEST_LEN];
    if with_digest {
        digest.copy_from_slice(&sha256::digest(data));
    }

    TriageSummary {
        schema: TRIAGE_SCHEMA,
        flags,
        length: total,
        crc64: crc64::checksum(data),
        entropy,
        max_window_entropy: max_window,
        distinct_bytes: distinct,
        high_entropy_windows: hot_windows,
        digest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOLERANCE: f64 = 1e-9;

    #[test]
    fn empty_input_yields_empty_summary() {
        let summary = triage(b"", DEFAULT_WINDOW);
        assert_eq!(summary.schema, TRIAGE_SCHEMA);
        assert_eq!(summary.length, 0);
        assert_eq!(summary.entropy, 0.0);
        assert_eq!(summary.crc64, 0);
        assert_eq!(summary.flags, 0);
        // The digest is still a real measurement: SHA-256 of the empty string.
        assert_eq!(summary.digest, sha256::digest(b""));
    }

    #[test]
    fn single_byte_repeats_report_zero_entropy() {
        let summary = triage(&[0x41u8; 4096], DEFAULT_WINDOW);
        assert_eq!(summary.entropy, 0.0);
        assert_eq!(summary.max_window_entropy, 0.0);
        assert_eq!(summary.distinct_bytes, 1);
        assert_eq!(summary.high_entropy_windows, 0);
    }

    #[test]
    fn uniform_histogram_reports_eight_bits() {
        let mut buffer = Vec::with_capacity(65_536);
        for _ in 0..256 {
            for value in 0u16..256 {
                buffer.push(value as u8);
            }
        }
        let summary = triage(&buffer, DEFAULT_WINDOW);
        assert_eq!(summary.distinct_bytes, 256);
        assert!((summary.entropy - 8.0).abs() <= TOLERANCE);
        assert!((summary.max_window_entropy - 8.0).abs() <= TOLERANCE);
        assert!(summary.high_entropy_windows > 0);
        assert_ne!(summary.flags & FLAG_HIGH_ENTROPY_WINDOW, 0);
    }

    #[test]
    fn digest_matches_the_crate_sha256() {
        let data = b"tauhaulity triage parity";
        let summary = triage(data, DEFAULT_WINDOW);
        assert_eq!(summary.digest, sha256::digest(data));
    }

    #[test]
    fn checksum_matches_the_crate_crc64() {
        let data = b"tauhaulity triage checksum";
        let summary = triage(data, DEFAULT_WINDOW);
        assert_eq!(summary.crc64, crc64::checksum(data));
    }

    #[test]
    fn elf_magic_is_classified() {
        let mut data = vec![0x7Fu8, b'E', b'L', b'F'];
        data.extend_from_slice(&[0u8; 60]);
        let summary = triage(&data, DEFAULT_WINDOW);
        assert_ne!(summary.flags & FLAG_ELF, 0);
    }

    #[test]
    fn zip_magic_is_classified() {
        let mut data = vec![b'P', b'K', 0x03, 0x04];
        data.extend_from_slice(&[0u8; 60]);
        let summary = triage(&data, DEFAULT_WINDOW);
        assert_ne!(summary.flags & FLAG_ZIP, 0);
    }

    #[test]
    fn pickle_with_reduce_is_flagged_as_executable() {
        let mut data = vec![0x80u8, 0x04, b'c'];
        data.extend_from_slice(b"builtins\neval\n");
        data.extend_from_slice(&[0x93, b'R', b'.']);
        let summary = triage(&data, DEFAULT_WINDOW);
        assert_ne!(summary.flags & FLAG_PICKLE, 0);
        assert_ne!(summary.flags & FLAG_PICKLE_EXEC, 0);
    }

    #[test]
    fn plain_text_pickle_prefix_is_not_flagged_as_executable() {
        let data = b"this is prose, not a pickle stream";
        let summary = triage(data, DEFAULT_WINDOW);
        assert_eq!(summary.flags & FLAG_PICKLE, 0);
        assert_eq!(summary.flags & FLAG_PICKLE_EXEC, 0);
    }

    #[test]
    fn credential_prefixes_are_classified() {
        let github = triage(
            b"token=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            DEFAULT_WINDOW,
        );
        assert_ne!(github.flags & FLAG_SECRET_GITHUB, 0);

        let aws = triage(b"key=AKIAIOSFODNN7EXAMPLE", DEFAULT_WINDOW);
        assert_ne!(aws.flags & FLAG_SECRET_AWS, 0);

        let pem = triage(
            b"-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
            DEFAULT_WINDOW,
        );
        assert_ne!(pem.flags & FLAG_SECRET_PEM, 0);

        let mut sk_sample = b"export KEY=".to_vec();
        sk_sample.extend_from_slice(b"sk");
        sk_sample.extend_from_slice(b"-live-");
        sk_sample.extend_from_slice(b"abcdef0123456789");
        let sk = triage(&sk_sample, DEFAULT_WINDOW);
        assert_ne!(sk.flags & FLAG_SECRET_SK, 0);
    }

    #[test]
    fn embedded_nul_marks_the_buffer_binary() {
        let mut data = b"some text".to_vec();
        data.push(0u8);
        data.extend_from_slice(b"more text");
        let summary = triage(&data, DEFAULT_WINDOW);
        assert_ne!(summary.flags & FLAG_BINARY, 0);
    }

    #[test]
    fn text_buffer_is_not_binary() {
        let summary = triage(b"plain ascii text with no control bytes", DEFAULT_WINDOW);
        assert_eq!(summary.flags & FLAG_BINARY, 0);
    }

    #[test]
    fn window_larger_than_buffer_still_measures() {
        let data = vec![0x00u8, 0x01, 0x02, 0x03];
        let summary = triage(&data, 1024 * 1024);
        assert!((summary.max_window_entropy - summary.entropy).abs() <= TOLERANCE);
        assert_eq!(summary.distinct_bytes, 4);
    }

    #[test]
    fn zero_window_falls_back_to_the_default() {
        let mut buffer = Vec::with_capacity(65_536);
        for _ in 0..256 {
            for value in 0u16..256 {
                buffer.push(value as u8);
            }
        }
        let explicit = triage(&buffer, DEFAULT_WINDOW);
        let fallback = triage(&buffer, 0);
        assert_eq!(explicit.max_window_entropy, fallback.max_window_entropy);
        assert_eq!(explicit.high_entropy_windows, fallback.high_entropy_windows);
    }

    #[test]
    fn entropy_is_clamped_to_the_valid_range() {
        let summary = triage(&[0xFFu8; 32], DEFAULT_WINDOW);
        assert!((0.0..=8.0).contains(&summary.entropy));
        assert!((0.0..=8.0).contains(&summary.max_window_entropy));
    }
}
