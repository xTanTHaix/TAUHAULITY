#![no_main]

use libfuzzer_sys::fuzz_target;
use tauhaulity_silicon_shield::circuit::sha512::{
    hkdf_sha512_expand, hkdf_sha512_extract, hmac_sha512, sha512,
};
use tauhaulity_silicon_shield::{crc64, gf128, sha256, shannon};

fuzz_target!(|data: &[u8]| {
    let _ = sha256::digest(data);
    let _ = crc64::checksum(data);

    let h = shannon::entropy(data);
    debug_assert!(h.is_finite() && (0.0..=8.000_001).contains(&h));

    let _ = sha512(data);

    // Split arbitrary input into key/salt, AAD/info, and message/IKM slices.
    let mut h_key = [0u8; 16];
    let key_take = core::cmp::min(16, data.len());
    h_key[..key_take].copy_from_slice(&data[..key_take]);
    let rest = &data[key_take..];
    let split = rest.len() / 2;
    let (aad_or_info, msg_or_ikm) = rest.split_at(split);

    let _ = gf128::ghash(&h_key, aad_or_info, msg_or_ikm);

    let key_slice = &data[..key_take];
    let _ = hmac_sha512(key_slice, rest);
    let prk = hkdf_sha512_extract(key_slice, msg_or_ikm);

    // Exercise valid and boundary HKDF-Expand output lengths (0..=256 bytes).
    let out_len = data.first().map_or(0usize, |b| usize::from(*b));
    let mut okm = vec![0u8; out_len];
    let _ = hkdf_sha512_expand(&prk, aad_or_info, &mut okm);

    // Exercise short-PRK error path directly with attacker-controlled bytes.
    let mut short_out = [0u8; 32];
    let _ = hkdf_sha512_expand(rest, aad_or_info, &mut short_out);
});
