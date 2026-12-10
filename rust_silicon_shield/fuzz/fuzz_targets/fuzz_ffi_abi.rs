#![no_main]

use core::ptr;
use libfuzzer_sys::fuzz_target;
use tauhaulity_silicon_shield::circuit::sha512::MAX_HKDF_EXPAND_LEN;
use tauhaulity_silicon_shield::circuit::xchacha20_poly1305::{KEY_SIZE, TAG_SIZE, XNONCE_SIZE};
use tauhaulity_silicon_shield::circuit::{ml_dsa87, ml_kem1024, slh_dsa};
use tauhaulity_silicon_shield::{
    tauhaulity_aes256_gcm_open, tauhaulity_aes256_gcm_seal, tauhaulity_crc64,
    tauhaulity_dudect_ct_eq_tstat, tauhaulity_ed25519_public_key, tauhaulity_ed25519_sign,
    tauhaulity_ed25519_verify, tauhaulity_gf128_tag, tauhaulity_hkdf_sha512,
    tauhaulity_mldsa87_keygen, tauhaulity_mldsa87_sign, tauhaulity_mldsa87_verify,
    tauhaulity_mlkem1024_decaps, tauhaulity_mlkem1024_encaps, tauhaulity_mlkem1024_keygen,
    tauhaulity_secure_zero, tauhaulity_sha256, tauhaulity_sha512, tauhaulity_shannon,
    tauhaulity_slhdsa_sha2_128s_keygen, tauhaulity_slhdsa_sha2_128s_sign,
    tauhaulity_slhdsa_sha2_128s_verify, tauhaulity_x25519_public_key,
    tauhaulity_x25519_shared_secret, tauhaulity_xchacha20_poly1305_open,
    tauhaulity_xchacha20_poly1305_seal,
};

fn build_oversized_len(data: &[u8]) -> usize {
    let mut raw_bytes = [0xffu8; core::mem::size_of::<usize>()];
    let take = core::cmp::min(raw_bytes.len(), data.len());
    raw_bytes[..take].copy_from_slice(&data[..take]);
    // Force high bit so the resulting length is strictly greater than `isize::MAX`.
    usize::from_le_bytes(raw_bytes) | ((isize::MAX as usize) + 1)
}

fuzz_target!(|data: &[u8]| {
    let adv_len = build_oversized_len(data);
    let mut digest32 = [0u8; 32];
    let mut digest64 = [0u8; 64];
    let mut tag16 = [0u8; 16];
    let mut scratch = data.to_vec();

    // 1. Valid in-bounds FFI calls over attacker-controlled bytes.
    // SAFETY: All pointers and lengths match live Rust slices owned by this frame.
    unsafe {
        let _ = tauhaulity_crc64(data.as_ptr(), data.len());
        let rc_sha256 = tauhaulity_sha256(data.as_ptr(), data.len(), digest32.as_mut_ptr());
        debug_assert_eq!(rc_sha256, 0);

        let entropy = tauhaulity_shannon(data.as_ptr(), data.len());
        debug_assert!(entropy.is_finite() && (0.0..=8.000_001).contains(&entropy));

        let rc_sha512 = tauhaulity_sha512(data.as_ptr(), data.len(), digest64.as_mut_ptr());
        debug_assert_eq!(rc_sha512, 0);

        let rc_zero = tauhaulity_secure_zero(scratch.as_mut_ptr(), scratch.len());
        debug_assert_eq!(rc_zero, 0);
        debug_assert!(scratch.iter().all(|&b| b == 0));

        // Partition `data` into key/nonce/salt/ikm/aad/payload slices.
        let mut key = [0u8; KEY_SIZE];
        let key_take = core::cmp::min(KEY_SIZE, data.len());
        key[..key_take].copy_from_slice(&data[..key_take]);

        let mut nonce = [0u8; XNONCE_SIZE];
        if data.len() > KEY_SIZE {
            let rest = &data[KEY_SIZE..];
            let nonce_take = core::cmp::min(XNONCE_SIZE, rest.len());
            nonce[..nonce_take].copy_from_slice(&rest[..nonce_take]);
        }

        let payload_start = core::cmp::min(KEY_SIZE + XNONCE_SIZE, data.len());
        let body = &data[payload_start..];
        let split = body.len() / 2;
        let (aad, msg) = body.split_at(split);

        let mut h_key = [0u8; 16];
        h_key.copy_from_slice(&key[..16]);
        let rc_gf = tauhaulity_gf128_tag(
            h_key.as_ptr(),
            aad.as_ptr(),
            aad.len(),
            msg.as_ptr(),
            msg.len(),
            tag16.as_mut_ptr(),
        );
        debug_assert_eq!(rc_gf, 0);

        // HKDF-SHA-512 valid bounded output length (0..=255).
        let okm_len = data.first().map_or(0usize, |b| usize::from(*b));
        let mut okm = vec![0u8; okm_len];
        let rc_hkdf = tauhaulity_hkdf_sha512(
            aad.as_ptr(),
            aad.len(),
            msg.as_ptr(),
            msg.len(),
            key.as_ptr(),
            key.len(),
            okm.as_mut_ptr(),
            okm.len(),
        );
        debug_assert_eq!(rc_hkdf, 0);

        // XChaCha20-Poly1305 seal + open roundtrip + raw attacker ciphertext open.
        let mut sealed = vec![0u8; msg.len() + TAG_SIZE];
        let mut sealed_len: usize = 0;
        let rc_seal = tauhaulity_xchacha20_poly1305_seal(
            key.as_ptr(),
            nonce.as_ptr(),
            msg.as_ptr(),
            msg.len(),
            aad.as_ptr(),
            aad.len(),
            sealed.as_mut_ptr(),
            sealed.len(),
            &mut sealed_len,
        );
        debug_assert_eq!(rc_seal, 0);
        debug_assert_eq!(sealed_len, msg.len() + TAG_SIZE);

        let mut opened = vec![0u8; msg.len()];
        let mut opened_len: usize = 0;
        let rc_open = tauhaulity_xchacha20_poly1305_open(
            key.as_ptr(),
            nonce.as_ptr(),
            sealed.as_ptr(),
            sealed_len,
            aad.as_ptr(),
            aad.len(),
            opened.as_mut_ptr(),
            opened.len(),
            &mut opened_len,
        );
        debug_assert_eq!(rc_open, 0);
        debug_assert_eq!(opened_len, msg.len());
        debug_assert_eq!(opened.as_slice(), msg);

        // Feed raw attacker bytes directly as `ct` to `tauhaulity_xchacha20_poly1305_open`.
        let mut raw_out = vec![0xEEu8; body.len()];
        let mut raw_out_len: usize = 99;
        let _ = tauhaulity_xchacha20_poly1305_open(
            key.as_ptr(),
            nonce.as_ptr(),
            body.as_ptr(),
            body.len(),
            aad.as_ptr(),
            aad.len(),
            raw_out.as_mut_ptr(),
            raw_out.len(),
            &mut raw_out_len,
        );

        // 2. Adversarial NULL pointers and huge `usize` lengths (`> isize::MAX`, overflow edges).
        let one_byte = [0x5Au8; 1];
        let mut small_out = [0u8; 64];
        let mut out_len: usize = 123;

        debug_assert_eq!(tauhaulity_crc64(ptr::null(), adv_len), 0);
        debug_assert_eq!(tauhaulity_crc64(one_byte.as_ptr(), adv_len), 0);

        debug_assert_eq!(tauhaulity_shannon(ptr::null(), adv_len), 0.0);
        debug_assert_eq!(tauhaulity_shannon(one_byte.as_ptr(), adv_len), 0.0);

        debug_assert_eq!(
            tauhaulity_sha256(ptr::null(), adv_len, digest32.as_mut_ptr()),
            -1
        );
        debug_assert_eq!(
            tauhaulity_sha256(one_byte.as_ptr(), adv_len, digest32.as_mut_ptr()),
            -1
        );
        debug_assert_eq!(tauhaulity_sha256(one_byte.as_ptr(), 1, ptr::null_mut()), -1);

        debug_assert_eq!(
            tauhaulity_sha512(ptr::null(), adv_len, digest64.as_mut_ptr()),
            -1
        );
        debug_assert_eq!(
            tauhaulity_sha512(one_byte.as_ptr(), adv_len, digest64.as_mut_ptr()),
            -1
        );
        debug_assert_eq!(tauhaulity_sha512(one_byte.as_ptr(), 1, ptr::null_mut()), -1);

        debug_assert_eq!(tauhaulity_secure_zero(ptr::null_mut(), adv_len), -1);
        debug_assert_eq!(tauhaulity_secure_zero(small_out.as_mut_ptr(), adv_len), -1);
        debug_assert_eq!(tauhaulity_secure_zero(ptr::null_mut(), 0), 0);

        debug_assert_eq!(
            tauhaulity_gf128_tag(
                h_key.as_ptr(),
                one_byte.as_ptr(),
                adv_len,
                ptr::null(),
                0,
                tag16.as_mut_ptr()
            ),
            -1
        );
        debug_assert_eq!(
            tauhaulity_gf128_tag(
                h_key.as_ptr(),
                ptr::null(),
                0,
                one_byte.as_ptr(),
                adv_len,
                tag16.as_mut_ptr()
            ),
            -1
        );
        debug_assert_eq!(
            tauhaulity_gf128_tag(
                ptr::null(),
                ptr::null(),
                0,
                ptr::null(),
                0,
                tag16.as_mut_ptr()
            ),
            -1
        );

        debug_assert_eq!(
            tauhaulity_hkdf_sha512(
                one_byte.as_ptr(),
                adv_len,
                ptr::null(),
                0,
                ptr::null(),
                0,
                small_out.as_mut_ptr(),
                32
            ),
            -1
        );
        debug_assert_eq!(
            tauhaulity_hkdf_sha512(
                ptr::null(),
                0,
                one_byte.as_ptr(),
                adv_len,
                ptr::null(),
                0,
                small_out.as_mut_ptr(),
                32
            ),
            -1
        );
        debug_assert_eq!(
            tauhaulity_hkdf_sha512(
                ptr::null(),
                0,
                ptr::null(),
                0,
                one_byte.as_ptr(),
                adv_len,
                small_out.as_mut_ptr(),
                32
            ),
            -1
        );
        debug_assert_eq!(
            tauhaulity_hkdf_sha512(
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                0,
                small_out.as_mut_ptr(),
                adv_len
            ),
            -3
        );
        debug_assert_eq!(
            tauhaulity_hkdf_sha512(
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                0,
                small_out.as_mut_ptr(),
                MAX_HKDF_EXPAND_LEN + 1
            ),
            -3
        );

        for huge_pt_len in [adv_len, usize::MAX - 4, usize::MAX] {
            out_len = 77;
            let rc = tauhaulity_xchacha20_poly1305_seal(
                key.as_ptr(),
                nonce.as_ptr(),
                one_byte.as_ptr(),
                huge_pt_len,
                ptr::null(),
                0,
                small_out.as_mut_ptr(),
                small_out.len(),
                &mut out_len,
            );
            debug_assert!(rc < 0);
            debug_assert_eq!(out_len, 0);
        }

        // Seal with huge `aad_len` or `out_cap` must also fail cleanly before slicing.
        let rc_seal_adv_aad = tauhaulity_xchacha20_poly1305_seal(
            key.as_ptr(),
            nonce.as_ptr(),
            one_byte.as_ptr(),
            1,
            one_byte.as_ptr(),
            adv_len,
            small_out.as_mut_ptr(),
            small_out.len(),
            &mut out_len,
        );
        debug_assert!(rc_seal_adv_aad < 0);
        debug_assert_eq!(out_len, 0);

        let rc_seal_adv_cap = tauhaulity_xchacha20_poly1305_seal(
            key.as_ptr(),
            nonce.as_ptr(),
            one_byte.as_ptr(),
            1,
            ptr::null(),
            0,
            small_out.as_mut_ptr(),
            adv_len,
            &mut out_len,
        );
        debug_assert!(rc_seal_adv_cap < 0);
        debug_assert_eq!(out_len, 0);

        // Open with huge `ct_len`, `aad_len`, `out_cap`, or undersized `out_cap` must fail cleanly.
        for huge_ct_len in [adv_len, usize::MAX - 4, usize::MAX] {
            out_len = 88;
            let rc = tauhaulity_xchacha20_poly1305_open(
                key.as_ptr(),
                nonce.as_ptr(),
                one_byte.as_ptr(),
                huge_ct_len,
                ptr::null(),
                0,
                small_out.as_mut_ptr(),
                small_out.len(),
                &mut out_len,
            );
            debug_assert!(rc < 0);
            debug_assert_eq!(out_len, 0);
        }

        out_len = 88;
        let rc_open_small_cap = tauhaulity_xchacha20_poly1305_open(
            key.as_ptr(),
            nonce.as_ptr(),
            one_byte.as_ptr(),
            small_out.len() + TAG_SIZE + 1,
            ptr::null(),
            0,
            small_out.as_mut_ptr(),
            small_out.len(),
            &mut out_len,
        );
        debug_assert_eq!(rc_open_small_cap, -4);
        debug_assert_eq!(out_len, 0);

        let rc_open_adv_cap = tauhaulity_xchacha20_poly1305_open(
            key.as_ptr(),
            nonce.as_ptr(),
            one_byte.as_ptr(),
            1,
            ptr::null(),
            0,
            small_out.as_mut_ptr(),
            adv_len,
            &mut out_len,
        );
        debug_assert!(rc_open_adv_cap < 0);
        debug_assert_eq!(out_len, 0);

        // 3. Phase 3 C-ABI exports: valid roundtrips + adversarial null / >isize::MAX guards.
        let mut nonce12 = [0u8; 12];
        nonce12.copy_from_slice(&nonce[..12]);
        let mut gcm_sealed = vec![0u8; msg.len() + TAG_SIZE];
        let mut gcm_sealed_len: usize = 0;
        let rc_gcm_seal = tauhaulity_aes256_gcm_seal(
            key.as_ptr(),
            nonce12.as_ptr(),
            msg.as_ptr(),
            msg.len(),
            aad.as_ptr(),
            aad.len(),
            gcm_sealed.as_mut_ptr(),
            gcm_sealed.len(),
            &mut gcm_sealed_len,
        );
        debug_assert_eq!(rc_gcm_seal, 0);
        let mut gcm_opened = vec![0u8; msg.len()];
        let mut gcm_opened_len: usize = 0;
        let rc_gcm_open = tauhaulity_aes256_gcm_open(
            key.as_ptr(),
            nonce12.as_ptr(),
            gcm_sealed.as_ptr(),
            gcm_sealed_len,
            aad.as_ptr(),
            aad.len(),
            gcm_opened.as_mut_ptr(),
            gcm_opened.len(),
            &mut gcm_opened_len,
        );
        debug_assert_eq!(rc_gcm_open, 0);
        debug_assert_eq!(gcm_opened.as_slice(), msg);

        out_len = 55;
        debug_assert!(
            tauhaulity_aes256_gcm_seal(
                key.as_ptr(),
                nonce12.as_ptr(),
                one_byte.as_ptr(),
                adv_len,
                ptr::null(),
                0,
                small_out.as_mut_ptr(),
                small_out.len(),
                &mut out_len
            ) < 0
        );
        debug_assert_eq!(out_len, 0);
        debug_assert!(
            tauhaulity_aes256_gcm_open(
                key.as_ptr(),
                nonce12.as_ptr(),
                one_byte.as_ptr(),
                adv_len,
                ptr::null(),
                0,
                small_out.as_mut_ptr(),
                small_out.len(),
                &mut out_len
            ) < 0
        );
        debug_assert_eq!(out_len, 0);

        let mut pk32 = [0u8; 32];
        let mut ss32 = [0u8; 32];
        let mut sig64 = [0u8; 64];
        debug_assert_eq!(
            tauhaulity_x25519_public_key(key.as_ptr(), pk32.as_mut_ptr()),
            0
        );
        let _ = tauhaulity_x25519_shared_secret(key.as_ptr(), pk32.as_ptr(), ss32.as_mut_ptr());
        debug_assert_eq!(
            tauhaulity_x25519_public_key(ptr::null(), pk32.as_mut_ptr()),
            -1
        );
        debug_assert_eq!(
            tauhaulity_x25519_shared_secret(key.as_ptr(), ptr::null(), ss32.as_mut_ptr()),
            -1
        );

        debug_assert_eq!(
            tauhaulity_ed25519_public_key(key.as_ptr(), pk32.as_mut_ptr()),
            0
        );
        debug_assert_eq!(
            tauhaulity_ed25519_sign(key.as_ptr(), msg.as_ptr(), msg.len(), sig64.as_mut_ptr()),
            0
        );
        debug_assert_eq!(
            tauhaulity_ed25519_verify(pk32.as_ptr(), msg.as_ptr(), msg.len(), sig64.as_ptr()),
            0
        );
        debug_assert_eq!(
            tauhaulity_ed25519_sign(key.as_ptr(), one_byte.as_ptr(), adv_len, sig64.as_mut_ptr()),
            -1
        );
        debug_assert_eq!(
            tauhaulity_ed25519_verify(pk32.as_ptr(), one_byte.as_ptr(), adv_len, sig64.as_ptr()),
            -1
        );

        debug_assert_eq!(
            tauhaulity_mlkem1024_keygen(
                ptr::null(),
                key.as_ptr(),
                small_out.as_mut_ptr(),
                small_out.as_mut_ptr()
            ),
            -1
        );
        debug_assert_eq!(
            tauhaulity_mlkem1024_encaps(
                ptr::null(),
                key.as_ptr(),
                small_out.as_mut_ptr(),
                small_out.as_mut_ptr()
            ),
            -1
        );
        debug_assert_eq!(
            tauhaulity_mlkem1024_decaps(ptr::null(), key.as_ptr(), small_out.as_mut_ptr()),
            -1
        );
        if data.len() >= ml_kem1024::EK_SIZE {
            let mut ct = [0u8; ml_kem1024::CT_SIZE];
            let _ = tauhaulity_mlkem1024_encaps(
                data.as_ptr(),
                key.as_ptr(),
                ct.as_mut_ptr(),
                ss32.as_mut_ptr(),
            );
        }

        debug_assert_eq!(
            tauhaulity_mldsa87_keygen(ptr::null(), small_out.as_mut_ptr(), small_out.as_mut_ptr()),
            -1
        );
        debug_assert_eq!(
            tauhaulity_mldsa87_sign(
                key.as_ptr(),
                one_byte.as_ptr(),
                adv_len,
                key.as_ptr(),
                small_out.as_mut_ptr()
            ),
            -1
        );
        debug_assert_eq!(
            tauhaulity_mldsa87_verify(key.as_ptr(), one_byte.as_ptr(), adv_len, small_out.as_ptr()),
            -1
        );
        if data.len() >= ml_dsa87::SIG_SIZE {
            let pk = [0u8; ml_dsa87::PK_SIZE];
            let _ = tauhaulity_mldsa87_verify(pk.as_ptr(), msg.as_ptr(), msg.len(), data.as_ptr());
        }

        debug_assert_eq!(
            tauhaulity_slhdsa_sha2_128s_keygen(
                ptr::null(),
                key.as_ptr(),
                key.as_ptr(),
                small_out.as_mut_ptr(),
                small_out.as_mut_ptr()
            ),
            -1
        );
        debug_assert_eq!(
            tauhaulity_slhdsa_sha2_128s_sign(
                key.as_ptr(),
                one_byte.as_ptr(),
                adv_len,
                key.as_ptr(),
                small_out.as_mut_ptr()
            ),
            -1
        );
        debug_assert_eq!(
            tauhaulity_slhdsa_sha2_128s_verify(
                key.as_ptr(),
                one_byte.as_ptr(),
                adv_len,
                small_out.as_ptr()
            ),
            -1
        );
        if data.len() >= slh_dsa::SIG_SIZE {
            let pk = [0u8; slh_dsa::PK_SIZE];
            let _ = tauhaulity_slhdsa_sha2_128s_verify(
                pk.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                data.as_ptr(),
            );
        }

        debug_assert_eq!(tauhaulity_dudect_ct_eq_tstat(adv_len), 0.0);
        debug_assert!(tauhaulity_dudect_ct_eq_tstat(16).is_finite());
    }
});
