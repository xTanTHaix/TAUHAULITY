#![no_main]

use libfuzzer_sys::fuzz_target;
use tauhaulity_silicon_shield::circuit::framing::{
    open_envelope, CircuitHeader, CURRENT_VERSION, FLAG_CHUNKED, HEADER_SIZE, MAGIC,
    SUITE_XCHACHA20,
};
use tauhaulity_silicon_shield::circuit::sha512::DerivedKeys;
use tauhaulity_silicon_shield::circuit::xchacha20_poly1305::{
    xchacha20_poly1305_open, KEY_SIZE, XNONCE_SIZE,
};

fuzz_target!(|data: &[u8]| {
    // Derive deterministic key material from the input prefix.
    let mut fek = [0u8; KEY_SIZE];
    let mut base_nonce = [0u8; 32];
    let fek_take = core::cmp::min(KEY_SIZE, data.len());
    fek[..fek_take].copy_from_slice(&data[..fek_take]);
    if data.len() > KEY_SIZE {
        let rest = &data[KEY_SIZE..];
        let nonce_take = core::cmp::min(32, rest.len());
        base_nonce[..nonce_take].copy_from_slice(&rest[..nonce_take]);
    }
    let keys = DerivedKeys { fek, base_nonce };

    // 1. Fuzz raw header parsing and full envelope opening directly on attacker bytes.
    let _ = CircuitHeader::parse(data);
    let _ = open_envelope(data, &keys);

    // 2. Also exercise chunk framing & AEAD open past a valid 1,641-byte CIRC header.
    let mut prefixed = Vec::with_capacity(HEADER_SIZE + data.len());
    prefixed.extend_from_slice(&MAGIC);
    prefixed.extend_from_slice(&CURRENT_VERSION.to_be_bytes());
    prefixed.extend_from_slice(&SUITE_XCHACHA20.to_be_bytes());
    prefixed.push(FLAG_CHUNKED);
    prefixed.resize(HEADER_SIZE, 0xA5);
    prefixed.extend_from_slice(data);
    let _ = open_envelope(&prefixed, &keys);

    // 3. Fuzz XChaCha20-Poly1305 open directly with arbitrary key, nonce, AAD, and ciphertext.
    let mut xnonce = [0u8; XNONCE_SIZE];
    xnonce.copy_from_slice(&keys.base_nonce[..XNONCE_SIZE]);
    let split = data.len() / 2;
    let (aad, ct_and_tag) = data.split_at(split);
    let mut plaintext_out = vec![0u8; ct_and_tag.len()];
    let _ = xchacha20_poly1305_open(&keys.fek, &xnonce, ct_and_tag, aad, &mut plaintext_out);
});
