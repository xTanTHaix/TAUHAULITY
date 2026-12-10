#![no_main]

use libfuzzer_sys::fuzz_target;
use tauhaulity_silicon_shield::circuit::aes256_gcm::{aes256_gcm_open, aes256_gcm_seal};
use tauhaulity_silicon_shield::circuit::curve25519::{
    ed25519_public_key, ed25519_sign, ed25519_verify, x25519_public_key, x25519_shared_secret,
};
use tauhaulity_silicon_shield::circuit::keccak::{sha3_256, sha3_512, shake128, shake256};
use tauhaulity_silicon_shield::circuit::ml_dsa87;
use tauhaulity_silicon_shield::circuit::ml_kem1024;
use tauhaulity_silicon_shield::circuit::sha512::{
    hkdf_sha512_expand, hkdf_sha512_extract, hmac_sha512, sha512,
};
use tauhaulity_silicon_shield::circuit::slh_dsa;
use tauhaulity_silicon_shield::{crc64, gf128, sha256, shannon};

fuzz_target!(|data: &[u8]| {
    let _ = sha256::digest(data);
    let _ = crc64::checksum(data);

    let h = shannon::entropy(data);
    debug_assert!(h.is_finite() && (0.0..=8.000_001).contains(&h));

    let _ = sha512(data);
    let _ = sha3_256(data);
    let _ = sha3_512(data);

    let mut xof_out = [0u8; 64];
    shake128(data, &mut xof_out);
    shake256(data, &mut xof_out);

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

    // AES-256-GCM seal/open roundtrip + raw attacker ciphertext rejection.
    let mut key32 = [0u8; 32];
    let k32_take = core::cmp::min(32, data.len());
    key32[..k32_take].copy_from_slice(&data[..k32_take]);
    let mut nonce12 = [0u8; 12];
    let n12_take = core::cmp::min(12, rest.len());
    nonce12[..n12_take].copy_from_slice(&rest[..n12_take]);

    let mut gcm_sealed = vec![0u8; msg_or_ikm.len() + 16];
    if let Ok(written) = aes256_gcm_seal(&key32, &nonce12, msg_or_ikm, aad_or_info, &mut gcm_sealed)
    {
        let mut gcm_opened = vec![0u8; msg_or_ikm.len()];
        let opened = aes256_gcm_open(
            &key32,
            &nonce12,
            &gcm_sealed[..written],
            aad_or_info,
            &mut gcm_opened,
        );
        debug_assert_eq!(opened, Ok(msg_or_ikm.len()));
        debug_assert_eq!(gcm_opened.as_slice(), msg_or_ikm);
    }
    let mut raw_open = vec![0u8; rest.len()];
    let _ = aes256_gcm_open(&key32, &nonce12, rest, aad_or_info, &mut raw_open);

    // X25519 + Ed25519 fuzzing over arbitrary bytes.
    let mut peer_or_sig = [0u8; 64];
    let p_take = core::cmp::min(64, rest.len());
    peer_or_sig[..p_take].copy_from_slice(&rest[..p_take]);
    let mut peer32 = [0u8; 32];
    peer32.copy_from_slice(&peer_or_sig[..32]);

    let _ = x25519_public_key(&key32);
    let _ = x25519_shared_secret(&key32, &peer32);
    let ed_pk = ed25519_public_key(&key32);
    let ed_sig = ed25519_sign(&key32, msg_or_ikm);
    debug_assert!(ed25519_verify(&ed_pk, msg_or_ikm, &ed_sig));
    let _ = ed25519_verify(&peer32, msg_or_ikm, &peer_or_sig);

    // ML-KEM-1024 validation on arbitrary attacker-controlled ek / dk / ct bytes.
    if data.len() >= ml_kem1024::EK_SIZE {
        let mut ek = [0u8; ml_kem1024::EK_SIZE];
        ek.copy_from_slice(&data[..ml_kem1024::EK_SIZE]);
        let _ = ml_kem1024::encaps_internal(&ek, &key32);
    }
    if data.len() >= ml_kem1024::DK_SIZE {
        let mut dk = [0u8; ml_kem1024::DK_SIZE];
        dk.copy_from_slice(&data[..ml_kem1024::DK_SIZE]);
        let ct = [0u8; ml_kem1024::CT_SIZE];
        let _ = ml_kem1024::decaps_internal(&dk, &ct);
    }

    // ML-DSA-87 & SLH-DSA verification parsers must never panic on arbitrary bytes.
    if data.len() >= ml_dsa87::SIG_SIZE {
        let mut sig = [0u8; ml_dsa87::SIG_SIZE];
        sig.copy_from_slice(&data[..ml_dsa87::SIG_SIZE]);
        let pk = [0u8; ml_dsa87::PK_SIZE];
        let _ = ml_dsa87::verify_internal(&pk, msg_or_ikm, &sig);
    }
    if data.len() >= slh_dsa::SIG_SIZE {
        let mut sig = [0u8; slh_dsa::SIG_SIZE];
        sig.copy_from_slice(&data[..slh_dsa::SIG_SIZE]);
        let pk = [0u8; slh_dsa::PK_SIZE];
        let _ = slh_dsa::verify(&pk, msg_or_ikm, &sig);
    }
});
