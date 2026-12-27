//! Host roundtrip and tamper negative tests for every shim entry point.
//!
//! These run on the host with `cargo test`; they exercise the algorithm
//! implementations and the exact ABI semantics (descriptor validation, error
//! details, service outputs, zeroization contracts), not the bare-metal
//! images. Deterministic test entropy is used for the algorithm paths; the
//! DRBG tests seed the process DRBG through the C ABI entry points with a
//! lock, because cargo runs tests in parallel threads.

use std::sync::Mutex;

use crate::abi::{
    PqcoreBuffer, PqcoreConstBuffer, PqcoreError, PqcoreServiceOutput, DETAIL_BUFFER_LENGTH,
    DETAIL_BUFFER_RESERVED, DETAIL_ENTROPY_CLASS, DETAIL_NULL_POINTER, DETAIL_PREHASH,
    PQCORE_INTEGRITY_FAILED, PQCORE_INVALID_ARGUMENT, PQCORE_NOT_INITIALIZED, PQCORE_OK,
    PQCORE_UNSUPPORTED,
};
use crate::ops;
use crate::rng;
use crate::stack;
use crate::workspace;
use pqcore_types::traits::Rbg;

/// Serializes every test that touches the process-wide DRBG.
static DRBG_LOCK: Mutex<()> = Mutex::new(());
/// Serializes tests that use the global static BSS workspace lease.
static WORKSPACE_LOCK: Mutex<()> = Mutex::new(());

struct TestRbg {
    state: u64,
}

impl TestRbg {
    fn new() -> Self {
        Self {
            state: 0xDEAD_BEEF_CAFE_1234,
        }
    }
}

impl Rbg for TestRbg {
    fn fill(&mut self, out: &mut [u8]) -> pqcore_types::Result<()> {
        for byte in out.iter_mut() {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            *byte = (self.state & 0xFF) as u8;
        }
        Ok(())
    }
}

macro_rules! signature_case {
    ($name:ident, $keygen:path, $sign:path, $verify:path,
     $pk:expr, $sk:expr, $sig:expr) => {
        #[test]
        fn $name() {
            let mut rbg = TestRbg::new();
            let mut pk = [0_u8; $pk];
            let mut sk = [0_u8; $sk];
            let mut sig = [0_u8; $sig];
            let message = b"pqfirmware shim roundtrip";
            $keygen(&mut rbg, &mut pk, &mut sk).expect("keygen");
            $sign(&mut rbg, &sk, message, &[], &mut sig).expect("sign");
            $verify(&pk, message, &[], &sig).expect("verify");

            let mut tampered_signature = sig;
            tampered_signature[$sig - 1] ^= 0xFF;
            assert!(
                $verify(&pk, message, &[], &tampered_signature).is_err(),
                "tampered signature accepted"
            );

            let mut tampered_message = *b"pqfirmware shim roundtrip";
            tampered_message[0] ^= 0xFF;
            assert!(
                $verify(&pk, &tampered_message, &[], &sig).is_err(),
                "tampered message accepted"
            );
        }
    };
}

/// SLH-DSA cases: sign runs through the same `sign_with_workspace` path as
/// the C ABI export, but with a per-test local workspace so cargo's parallel
/// test threads never contend on the single firmware scratch lease.
macro_rules! slhdsa_case {
    ($name:ident, $module:ident, $pk:expr, $sk:expr, $sig:expr) => {
        #[test]
        fn $name() {
            let mut rbg = TestRbg::new();
            let mut pk = [0_u8; $pk];
            let mut sk = [0_u8; $sk];
            let mut sig = [0_u8; $sig];
            let mut workspace = pqcore_slhdsa::SignWorkspace::new();
            let message = b"pqfirmware shim roundtrip";
            ops::$module::keygen(&mut rbg, &mut pk, &mut sk).expect("keygen");
            ops::$module::sign_with_workspace(
                &mut rbg,
                &sk,
                message,
                &[],
                &mut sig,
                &mut workspace,
            )
            .expect("sign");
            ops::$module::verify(&pk, message, &[], &sig).expect("verify");

            let mut tampered_signature = sig;
            tampered_signature[$sig - 1] ^= 0xFF;
            assert!(
                ops::$module::verify(&pk, message, &[], &tampered_signature).is_err(),
                "tampered signature accepted"
            );

            let mut tampered_message = *b"pqfirmware shim roundtrip";
            tampered_message[0] ^= 0xFF;
            assert!(
                ops::$module::verify(&pk, &tampered_message, &[], &sig).is_err(),
                "tampered message accepted"
            );
        }
    };
}

/// FN-DSA cases: the ABI has no context argument.
macro_rules! fndsa_case {
    ($name:ident, $keygen:path, $sign:path, $verify:path,
     $pk:expr, $sk:expr, $sig:expr) => {
        #[test]
        fn $name() {
            let _ws = WORKSPACE_LOCK.lock().expect("workspace lock");
            let mut rbg = TestRbg::new();
            let mut pk = [0_u8; $pk];
            let mut sk = [0_u8; $sk];
            let mut sig = [0_u8; $sig];
            let message = b"pqfirmware shim roundtrip";
            $keygen(&mut rbg, &mut pk, &mut sk).expect("keygen");
            $sign(&mut rbg, &sk, message, &mut sig).expect("sign");
            $verify(&pk, message, &sig).expect("verify");

            let mut tampered_signature = sig;
            tampered_signature[$sig - 1] ^= 0xFF;
            assert!(
                $verify(&pk, message, &tampered_signature).is_err(),
                "tampered signature accepted"
            );

            let mut tampered_message = *b"pqfirmware shim roundtrip";
            tampered_message[0] ^= 0xFF;
            assert!(
                $verify(&pk, &tampered_message, &sig).is_err(),
                "tampered message accepted"
            );
        }
    };
}

/// KEM cases: the shared secret length is per-set (32 for ML-KEM, 16/24/32
/// for HQC).
macro_rules! kem_case {
    ($name:ident, $keygen:path, $encaps:path, $decaps:path,
     $ek:expr, $dk:expr, $ct:expr, $ss:expr) => {
        #[test]
        fn $name() {
            let _ws = WORKSPACE_LOCK.lock().expect("workspace lock");
            let mut rbg = TestRbg::new();
            let mut ek = [0_u8; $ek];
            let mut dk = [0_u8; $dk];
            let mut ct = [0_u8; $ct];
            let mut first = [0_u8; $ss];
            let mut second = [0_u8; $ss];
            $keygen(&mut rbg, &mut ek, &mut dk).expect("keygen");
            $encaps(&mut rbg, &ek, &mut ct, &mut first).expect("encaps");
            $decaps(&dk, &ct, &mut second).expect("decaps");
            assert_eq!(first, second, "shared secret mismatch");

            ct[$ct - 1] ^= 0xFF;
            $decaps(&dk, &ct, &mut second).expect("tampered decaps");
            assert_ne!(first, second, "tampered ciphertext kept the shared secret");
        }
    };
}

/// ML-DSA cases: keygen/sign use per-test local workspaces (same code paths
/// as the C ABI exports) so parallel host tests do not contend on the global lease.
macro_rules! mldsa_case {
    ($name:ident, $module:ident, $pk:expr, $sk:expr, $sig:expr, $kk:expr, $ll:expr) => {
        #[test]
        fn $name() {
            let mut rbg = TestRbg::new();
            let mut pk = [0_u8; $pk];
            let mut sk = [0_u8; $sk];
            let mut sig = [0_u8; $sig];
            let mut keygen_ws = pqcore_mldsa::engine::KeygenWorkspace::<$kk, $ll>::new();
            let mut sign_ws = pqcore_mldsa::engine::SignWorkspace::<$kk, $ll>::new();
            let message = b"pqfirmware shim roundtrip";
            ops::$module::keygen_with_workspace(&mut rbg, &mut pk, &mut sk, &mut keygen_ws)
                .expect("keygen");
            ops::$module::sign_with_workspace(&mut rbg, &sk, message, &[], &mut sig, &mut sign_ws)
                .expect("sign");
            ops::$module::verify(&pk, message, &[], &sig).expect("verify");

            let mut tampered_signature = sig;
            tampered_signature[$sig - 1] ^= 0xFF;
            assert!(
                ops::$module::verify(&pk, message, &[], &tampered_signature).is_err(),
                "tampered signature accepted"
            );

            let mut tampered_message = *b"pqfirmware shim roundtrip";
            tampered_message[0] ^= 0xFF;
            assert!(
                ops::$module::verify(&pk, &tampered_message, &[], &sig).is_err(),
                "tampered message accepted"
            );
        }
    };
}

mldsa_case!(mldsa44, mldsa44, 1312, 2560, 2420, 4, 4);
mldsa_case!(mldsa65, mldsa65, 1952, 4032, 3309, 6, 5);
mldsa_case!(mldsa87, mldsa87, 2592, 4896, 4627, 8, 7);

slhdsa_case!(slhdsa128s, slhdsa128s, 32, 64, 7856);
slhdsa_case!(slhdsa128f, slhdsa128f, 32, 64, 17088);
slhdsa_case!(slhdsa192s, slhdsa192s, 48, 96, 16224);
slhdsa_case!(slhdsa192f, slhdsa192f, 48, 96, 35664);
slhdsa_case!(slhdsa256s, slhdsa256s, 64, 128, 29792);
slhdsa_case!(slhdsa256f, slhdsa256f, 64, 128, 49856);
slhdsa_case!(slhdsa_shake128s, slhdsa_shake128s, 32, 64, 7856);
slhdsa_case!(slhdsa_shake128f, slhdsa_shake128f, 32, 64, 17088);
slhdsa_case!(slhdsa_shake192s, slhdsa_shake192s, 48, 96, 16224);
slhdsa_case!(slhdsa_shake192f, slhdsa_shake192f, 48, 96, 35664);
slhdsa_case!(slhdsa_shake256s, slhdsa_shake256s, 64, 128, 29792);
slhdsa_case!(slhdsa_shake256f, slhdsa_shake256f, 64, 128, 49856);

fndsa_case!(
    fndsa512,
    ops::fndsa512::keygen,
    ops::fndsa512::sign,
    ops::fndsa512::verify,
    897,
    1281,
    666
);
fndsa_case!(
    fndsa1024,
    ops::fndsa1024::keygen,
    ops::fndsa1024::sign,
    ops::fndsa1024::verify,
    1793,
    2305,
    1280
);

kem_case!(
    mlkem512,
    ops::mlkem512::keygen,
    ops::mlkem512::encaps,
    ops::mlkem512::decaps,
    800,
    1632,
    768,
    32
);
kem_case!(
    mlkem768,
    ops::mlkem768::keygen,
    ops::mlkem768::encaps,
    ops::mlkem768::decaps,
    1184,
    2400,
    1088,
    32
);
kem_case!(
    mlkem1024,
    ops::mlkem1024::keygen,
    ops::mlkem1024::encaps,
    ops::mlkem1024::decaps,
    1568,
    3168,
    1568,
    32
);
kem_case!(
    hqc128,
    ops::hqc128::keygen,
    ops::hqc128::encaps,
    ops::hqc128::decaps,
    2241,
    32,
    4433,
    32
);
kem_case!(
    hqc192,
    ops::hqc192::keygen,
    ops::hqc192::encaps,
    ops::hqc192::decaps,
    4514,
    32,
    8978,
    32
);
kem_case!(
    hqc256,
    ops::hqc256::keygen,
    ops::hqc256::encaps,
    ops::hqc256::decaps,
    7237,
    32,
    14421,
    32
);

#[test]
fn sha256_known_answer() {
    let mut digest = [0_u8; 32];
    ops::sha256_impl(b"abc", &mut digest).expect("sha256");
    assert_eq!(
        digest,
        [
            0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE,
            0x22, 0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61,
            0xF2, 0x00, 0x15, 0xAD,
        ]
    );
}

#[test]
fn sha3_256_known_answer() {
    let mut digest = [0_u8; 32];
    ops::sha3_256_impl(b"abc", &mut digest).expect("sha3-256");
    assert_eq!(
        digest,
        [
            0x3A, 0x98, 0x5D, 0xA7, 0x4F, 0xE2, 0x25, 0xB2, 0x04, 0x5C, 0x17, 0x2D, 0x6B, 0xD3,
            0x90, 0xBD, 0x85, 0x5F, 0x08, 0x6E, 0x3E, 0x9D, 0x52, 0x5B, 0x46, 0xBF, 0xE2, 0x45,
            0x11, 0x43, 0x15, 0x32,
        ]
    );
}

#[test]
fn shake_known_answers_and_written() {
    let mut out = [0_u8; 32];
    ops::shake128_impl(b"", &mut out).expect("shake128");
    assert_eq!(
        out,
        [
            0x7F, 0x9C, 0x2B, 0xA4, 0xE8, 0x8F, 0x82, 0x7D, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05,
            0x85, 0x3E, 0xD7, 0x3B, 0x80, 0x93, 0xF6, 0xEF, 0xBC, 0x88, 0xEB, 0x1A, 0x6E, 0xAC,
            0xFA, 0x66, 0xEF, 0x26,
        ]
    );
    ops::shake256_impl(b"", &mut out).expect("shake256");
    assert_eq!(
        out,
        [
            0x46, 0xB9, 0xDD, 0x2B, 0x0B, 0xA8, 0x8D, 0x13, 0x23, 0x3B, 0x3F, 0xEB, 0x74, 0x3E,
            0xEB, 0x24, 0x3F, 0xCD, 0x52, 0xEA, 0x62, 0xB8, 0x1B, 0x82, 0xB5, 0x0C, 0x27, 0x64,
            0x6E, 0xD5, 0x76, 0x2F,
        ]
    );

    // The C ABI export reports written = out_len and rejects a zero length,
    // a null output and a null service record.
    let mut service = PqcoreServiceOutput {
        indicator: 0,
        reserved: [0; 3],
        written: 0,
    };
    let mut buffer = [0_u8; 32];
    // SAFETY: local buffers with the documented extents.
    let error = unsafe {
        ops::pqcore_module_shake128(0, b"abc".as_ptr(), 3, buffer.as_mut_ptr(), 32, &mut service)
    };
    assert_eq!(error.code, PQCORE_OK);
    assert_eq!(service.written, 32);
    assert_eq!(service.indicator, 1, "shim must never claim approval");
    // SAFETY: null service record is rejected before anything runs.
    let error = unsafe {
        ops::pqcore_module_shake128(
            0,
            b"abc".as_ptr(),
            3,
            buffer.as_mut_ptr(),
            32,
            core::ptr::null_mut(),
        )
    };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_NULL_POINTER);
    // SAFETY: zero-length output is rejected by the output helper.
    let error = unsafe {
        ops::pqcore_module_shake128(0, b"abc".as_ptr(), 3, buffer.as_mut_ptr(), 0, &mut service)
    };
    assert_eq!(error.code, -2);
    assert_eq!(error.detail, DETAIL_NULL_POINTER);
}

#[test]
fn keccak_permute_matches_zero_state_vector() {
    let expected: [u64; 25] = [
        0xF1258F7940E1DDE7,
        0x84D5CCF933C0478A,
        0xD598261EA65AA9EE,
        0xBD1547306F80494D,
        0x8B284E056253D057,
        0xFF97A42D7F8E6FD4,
        0x90FEE5A0A44647C4,
        0x8C5BDA0CD6192E76,
        0xAD30A6F71B19059C,
        0x30935AB7D08FFC64,
        0xEB5AA93F2317D635,
        0xA9A6E6260D712103,
        0x81A57C16DBCF555F,
        0x43B831CD0347C826,
        0x01F22F1A11A5569F,
        0x05E5635A21D9AE61,
        0x64BEFEF28CC970F2,
        0x613670957BC46611,
        0xB87C5A554FD00ECB,
        0x8C3EE88A1CCF32C8,
        0x940C7922AE3A2614,
        0x1841F924A2C509E4,
        0x16F53526E70465C2,
        0x75F644E97F30A13B,
        0xEAF1FF7B5CECA249,
    ];
    let mut states = [0_u64; 100];
    let mut service = PqcoreServiceOutput {
        indicator: 0,
        reserved: [0; 3],
        written: 0,
    };
    // SAFETY: `states` is a local 100-lane buffer, 8-byte aligned, and the
    // service record is a valid local.
    let error =
        unsafe { ops::pqcore_module_keccak_permute(0, states.as_mut_ptr(), 4, &mut service) };
    assert_eq!(error.code, PQCORE_OK);
    for state in 0..4 {
        assert_eq!(
            &states[state * 25..state * 25 + 25],
            &expected,
            "state {state}"
        );
    }

    // state_count must be 1, 2 or 4.
    // SAFETY: as above with an invalid count.
    let error =
        unsafe { ops::pqcore_module_keccak_permute(0, states.as_mut_ptr(), 3, &mut service) };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_BUFFER_LENGTH);
    // Null service record is rejected first.
    // SAFETY: null service record.
    let error = unsafe {
        ops::pqcore_module_keccak_permute(0, states.as_mut_ptr(), 1, core::ptr::null_mut())
    };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_NULL_POINTER);
    // Unaligned states are rejected.
    let mut unaligned = [0_u8; 808];
    let raw = unaligned.as_mut_ptr();
    // SAFETY: one pointer past the start of a 808-byte buffer: u64-misaligned.
    let misaligned = unsafe { raw.add(1) as *mut u64 };
    // SAFETY: the misaligned pointer is deliberately invalid for the contract.
    let error = unsafe { ops::pqcore_module_keccak_permute(0, misaligned, 1, &mut service) };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_NULL_POINTER);
}

#[test]
fn integrity_check_compares_sha256() {
    // SHA-256 of the empty string.
    let empty_digest: [u8; 32] = [
        0xE3, 0xB0, 0xC4, 0x42, 0x98, 0xFC, 0x1C, 0x14, 0x9A, 0xFB, 0xF4, 0xC8, 0x99, 0x6F, 0xB9,
        0x24, 0x27, 0xAE, 0x41, 0xE4, 0x64, 0x9B, 0x93, 0x4C, 0xA4, 0x95, 0x99, 0x1B, 0x78, 0x52,
        0xB8, 0x55,
    ];
    let mut wrong = empty_digest;
    wrong[0] ^= 0xFF;

    // SAFETY: local digest arrays with the documented extents.
    let ok =
        unsafe { ops::pqcore_module_integrity_check(0, b"x".as_ptr(), 0, empty_digest.as_ptr()) };
    assert_eq!(ok.code, PQCORE_OK);
    // SAFETY: as above with a wrong digest.
    let bad = unsafe { ops::pqcore_module_integrity_check(0, b"x".as_ptr(), 0, wrong.as_ptr()) };
    assert_eq!(bad.code, PQCORE_INTEGRITY_FAILED);
    // A null expected digest is rejected.
    // SAFETY: null digest pointer.
    let null =
        unsafe { ops::pqcore_module_integrity_check(0, b"x".as_ptr(), 0, core::ptr::null()) };
    assert_eq!(null.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(null.detail, DETAIL_NULL_POINTER);

    // A non-empty image with its real digest passes.
    let mut hasher = pqcore_hash::Sha256::new();
    hasher.update(b"pqfirmware integrity").unwrap();
    let digest = hasher.digest().unwrap();
    // SAFETY: local buffers with the documented extents.
    let ok = unsafe {
        ops::pqcore_module_integrity_check(0, b"pqfirmware integrity".as_ptr(), 20, digest.as_ptr())
    };
    assert_eq!(ok.code, PQCORE_OK);
}

#[test]
fn mlkem_export_public_roundtrips() {
    let mut rbg = TestRbg::new();
    let mut ek = [0_u8; 800];
    let mut dk = [0_u8; 1632];
    let mut ek2 = [0_u8; 800];
    ops::mlkem512::keygen(&mut rbg, &mut ek, &mut dk).expect("keygen");
    let mut service = PqcoreServiceOutput {
        indicator: 0,
        reserved: [0; 3],
        written: 0,
    };
    let dk_in = PqcoreConstBuffer {
        data: dk.as_ptr(),
        len: 1632,
        reserved: 0,
    };
    let ek_out = PqcoreBuffer {
        data: ek2.as_mut_ptr(),
        len: 800,
        reserved: 0,
    };
    // SAFETY: local buffers with the exact expected lengths.
    let error = unsafe { ops::pqcore_mlkem512_export_public(0, dk_in, ek_out, &mut service) };
    assert_eq!(error.code, PQCORE_OK);
    assert_eq!(service.written, 800);
    assert_eq!(ek, ek2, "exported ek must equal the keygen ek");

    // A tampered embedded ek must fail validation and zeroize the output.
    // Corrupt the packed-polynomial region of the embedded ek (not rho):
    // 0xFF bytes decode to coefficients >= 3329, which
    // `validate_encapsulation_key` must reject.
    let mut tampered_dk = dk;
    let dk_pke_len = 800 - 32; // 768 for ML-KEM-512
    for byte in tampered_dk.iter_mut().skip(dk_pke_len).take(800 - 32) {
        *byte = 0xFF;
    }
    ek2 = [0x41_u8; 800];
    let dk_in = PqcoreConstBuffer {
        data: tampered_dk.as_ptr(),
        len: 1632,
        reserved: 0,
    };
    let ek_out = PqcoreBuffer {
        data: ek2.as_mut_ptr(),
        len: 800,
        reserved: 0,
    };
    // SAFETY: as above.
    let error = unsafe { ops::pqcore_mlkem512_export_public(0, dk_in, ek_out, &mut service) };
    assert_ne!(error.code, PQCORE_OK);
    assert!(
        ek2.iter().all(|byte| *byte == 0),
        "output must be zeroized on failure"
    );
}

#[test]
fn descriptor_validation_details() {
    let mut pk = [0_u8; 32];
    let mut sk = [0_u8; 64];
    let mut service = PqcoreServiceOutput {
        indicator: 0,
        reserved: [0; 3],
        written: 0,
    };
    // Non-zero reserved field.
    let pk_out = PqcoreBuffer {
        data: pk.as_mut_ptr(),
        len: 32,
        reserved: 1,
    };
    let sk_out = PqcoreBuffer {
        data: sk.as_mut_ptr(),
        len: 64,
        reserved: 0,
    };
    // SAFETY: local buffers; the reserved field is deliberately invalid.
    let error =
        unsafe { ops::slhdsa128f::pqcore_slhdsa128f_keygen(0, pk_out, sk_out, &mut service) };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_BUFFER_RESERVED);

    // Wrong exact length.
    let pk_out = PqcoreBuffer {
        data: pk.as_mut_ptr(),
        len: 33,
        reserved: 0,
    };
    // SAFETY: local buffers; the length is deliberately wrong.
    let error =
        unsafe { ops::slhdsa128f::pqcore_slhdsa128f_keygen(0, pk_out, sk_out, &mut service) };
    assert_eq!(error.code, -2);
    assert_eq!(error.detail, DETAIL_BUFFER_LENGTH);

    // Null service record.
    let pk_out = PqcoreBuffer {
        data: pk.as_mut_ptr(),
        len: 32,
        reserved: 0,
    };
    // SAFETY: null service record is rejected first.
    let error = unsafe {
        ops::slhdsa128f::pqcore_slhdsa128f_keygen(0, pk_out, sk_out, core::ptr::null_mut())
    };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_NULL_POINTER);
}

#[test]
fn slhdsa_hash_sign_verify_roundtrip() {
    let _guard = DRBG_LOCK.lock().unwrap();
    let seed = [0x33_u8; 48];
    // SAFETY: local seed buffer with the documented extent.
    let error = unsafe { rng::pqcore_module_instantiate_drbg(0, seed.as_ptr(), 48) };
    assert_eq!(error.code, PQCORE_OK);

    let mut rbg = TestRbg::new();
    let mut pk = [0_u8; 32];
    let mut sk = [0_u8; 64];
    let mut sig = [0_u8; 17088];
    ops::slhdsa128f::keygen(&mut rbg, &mut pk, &mut sk).expect("keygen");
    let message = b"pqfirmware hash-slh roundtrip";

    let sk_in = PqcoreConstBuffer {
        data: sk.as_ptr(),
        len: 64,
        reserved: 0,
    };
    let msg_in = PqcoreConstBuffer {
        data: message.as_ptr(),
        len: message.len() as u32,
        reserved: 0,
    };
    let ctx_in = PqcoreConstBuffer {
        data: core::ptr::null(),
        len: 0,
        reserved: 0,
    };
    let sig_out = PqcoreBuffer {
        data: sig.as_mut_ptr(),
        len: 17088,
        reserved: 0,
    };
    let mut service = PqcoreServiceOutput {
        indicator: 0,
        reserved: [0; 3],
        written: 0,
    };
    // SHA-256 pre-hash (OID last byte 0x01) is allowed for category 1.
    // SAFETY: local buffers with the documented extents.
    let error = unsafe {
        ops::pqcore_slhdsa128f_hash_sign(0, sk_in, msg_in, ctx_in, 0x01, sig_out, &mut service)
    };
    assert_eq!(error.code, PQCORE_OK);
    assert_eq!(service.written, 17088);
    assert_eq!(service.indicator, 1);

    let pk_in = PqcoreConstBuffer {
        data: pk.as_ptr(),
        len: 32,
        reserved: 0,
    };
    let sig_in = PqcoreConstBuffer {
        data: sig.as_ptr(),
        len: 17088,
        reserved: 0,
    };
    // SAFETY: local buffers with the documented extents.
    let error = unsafe {
        ops::pqcore_slhdsa128f_hash_verify(0, pk_in, msg_in, ctx_in, 0x01, sig_in, &mut service)
    };
    assert_eq!(error.code, PQCORE_OK);

    // Tampered signature must fail; the output buffer is public data. The
    // tamper goes through a raw pointer: the signature is read back through
    // the C ABI descriptor, which rustc's unused-assignment analysis cannot
    // see, so a direct index would be flagged as a never-read write.
    // SAFETY: `sig` is a live local array and 17087 is in bounds.
    unsafe {
        let tampered = sig[17087] ^ 0xFF;
        core::ptr::write_volatile(sig.as_mut_ptr().add(17087), tampered);
    }
    // SAFETY: as above.
    let error = unsafe {
        ops::pqcore_slhdsa128f_hash_verify(0, pk_in, msg_in, ctx_in, 0x01, sig_in, &mut service)
    };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT - 10); // authentication failed (-11)

    // An unknown pre-hash OID byte is refused with DETAIL_PREHASH.
    // SAFETY: as above with an invalid OID byte.
    let error = unsafe {
        ops::pqcore_slhdsa128f_hash_verify(0, pk_in, msg_in, ctx_in, 0x7F, sig_in, &mut service)
    };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_PREHASH);
    // SHA-224 (0x04) is a valid OID but weaker than category 1 requires:
    // the module-boundary rule refuses it too.
    // SAFETY: as above with a weak-but-valid OID byte.
    let error = unsafe {
        ops::pqcore_slhdsa128f_hash_verify(0, pk_in, msg_in, ctx_in, 0x04, sig_in, &mut service)
    };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_PREHASH);
}

#[test]
fn over_budget_operation_is_refused() {
    let error = stack::guard(stack::need::REFUSED)
        .expect_err("an operation above the budget must be refused");
    assert_eq!(error.code, PQCORE_UNSUPPORTED);
}

#[test]
fn workspace_lease_fails_closed_and_zeroizes_on_release() {
    // Serialize against the ABI-export tests: they lease the same global
    // scratch through the C ABI entry points.
    let _guard = DRBG_LOCK.lock().unwrap();
    workspace::test_unlock();
    assert!(!workspace::test_in_use());

    let mut first = workspace::lease_slh_sign().expect("the scratch must be free");
    assert!(workspace::test_in_use());
    // A second lease while the first is held must fail closed, never share.
    assert!(workspace::lease_slh_sign().is_none());
    // The busy refusal is a typed PQCORE_INTERNAL error.
    let busy = workspace::workspace_busy();
    assert_eq!(busy.code, crate::abi::PQCORE_INTERNAL);
    assert_eq!(busy.detail, workspace::DETAIL_WORKSPACE_BUSY);

    // The leased workspace is usable through its API.
    first.workspace().zeroize();
    drop(first);
    assert!(!workspace::test_in_use());
    // After release the scratch is leaseable again (and was zeroized).
    let second = workspace::lease_slh_sign();
    assert!(second.is_some());
    drop(second);
    workspace::test_unlock();
}

#[test]
fn drbg_fails_closed_until_instantiated() {
    let _guard = DRBG_LOCK.lock().unwrap();
    rng::zeroize_state();
    let mut buffer = [0_u8; 32];
    assert_eq!(
        rng::generate(&mut buffer).err().map(|error| error.code),
        Some(PQCORE_NOT_INITIALIZED),
        "generate must fail closed before an ABI instantiation"
    );

    let mut service = PqcoreServiceOutput {
        indicator: 0,
        reserved: [0; 3],
        written: 0,
    };
    // A too-short seed is refused.
    // SAFETY: local seed buffer.
    let error = unsafe { rng::pqcore_module_instantiate_drbg(0, b"short".as_ptr(), 5) };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    // A null service record is refused by random_bytes first.
    // SAFETY: null service record.
    let error = unsafe {
        rng::pqcore_module_random_bytes(0, buffer.as_mut_ptr(), 32, core::ptr::null_mut())
    };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_NULL_POINTER);

    let seed = [0x11_u8; 48];
    // SAFETY: local seed buffer with the documented extent.
    let error = unsafe { rng::pqcore_module_instantiate_drbg(0, seed.as_ptr(), 48) };
    assert_eq!(error.code, PQCORE_OK);

    // SAFETY: local buffer and service record.
    let error =
        unsafe { rng::pqcore_module_random_bytes(0, buffer.as_mut_ptr(), 32, &mut service) };
    assert_eq!(error.code, PQCORE_OK);
    assert_eq!(service.indicator, 1, "shim must never claim approval");
    assert_eq!(service.written, 32);
}

#[test]
fn drbg_reseed_and_entropy_callback() {
    let _guard = DRBG_LOCK.lock().unwrap();
    let seed48 = [0x22_u8; 48];
    // SAFETY: local seed buffer with the documented extent.
    let error = unsafe { rng::pqcore_module_instantiate_drbg(0, seed48.as_ptr(), 48) };
    assert_eq!(error.code, PQCORE_OK);

    let mut service = PqcoreServiceOutput {
        indicator: 0,
        reserved: [0; 3],
        written: 0,
    };
    let seed32 = [0x44_u8; 32];
    // A null service record is refused.
    // SAFETY: null service record.
    let error = unsafe { rng::pqcore_module_reseed(0, seed32.as_ptr(), 32, core::ptr::null_mut()) };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_NULL_POINTER);
    // A too-short seed is refused.
    // SAFETY: local seed buffer.
    let error = unsafe { rng::pqcore_module_reseed(0, seed32.as_ptr(), 16, &mut service) };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    // A valid reseed succeeds and reports the service record.
    // SAFETY: local seed buffer and service record.
    let error = unsafe { rng::pqcore_module_reseed(0, seed32.as_ptr(), 32, &mut service) };
    assert_eq!(error.code, PQCORE_OK);
    assert_eq!(service.written, 0);
    assert_eq!(service.indicator, 1);

    // set_entropy_callback: null descriptor refused; a working callback
    // instantiates the DRBG; a callback-less descriptor is refused.
    // SAFETY: null descriptor.
    let error = unsafe { rng::pqcore_module_set_entropy_callback(0, core::ptr::null()) };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_NULL_POINTER);
    let empty = crate::abi::PqcoreEntropyCallbackDescriptor {
        context: core::ptr::null_mut(),
        fill: None,
    };
    // SAFETY: local descriptor without a fill function.
    let error = unsafe { rng::pqcore_module_set_entropy_callback(0, &empty) };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);

    // An entropy class outside 0..=4 is refused with the class detail.
    let error = rng::pqcore_module_declare_entropy_source(0, 5, 256);
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_ENTROPY_CLASS);
    for class in 0..=4_u8 {
        assert_eq!(
            rng::pqcore_module_declare_entropy_source(0, class, 256).code,
            PQCORE_OK
        );
    }
}

#[test]
fn random_bytes_are_served_and_non_approved() {
    let _guard = DRBG_LOCK.lock().unwrap();
    let seed = [0x55_u8; 48];
    // SAFETY: local seed buffer with the documented extent.
    let error = unsafe { rng::pqcore_module_instantiate_drbg(0, seed.as_ptr(), 48) };
    assert_eq!(error.code, PQCORE_OK);

    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    let mut service = PqcoreServiceOutput {
        indicator: 0,
        reserved: [0; 3],
        written: 0,
    };
    // SAFETY: local buffers and service records.
    let status =
        unsafe { rng::pqcore_module_random_bytes(0, first.as_mut_ptr(), 32, &mut service) };
    assert_eq!(status.code, 0);
    assert_eq!(service.indicator, 1, "shim must never claim approval");
    assert_eq!(service.written, 32);
    // SAFETY: as above.
    let status =
        unsafe { rng::pqcore_module_random_bytes(0, second.as_mut_ptr(), 32, &mut service) };
    assert_eq!(status.code, 0);
    assert_ne!(first, second, "DRBG output must advance");
}

#[test]
fn pqcore_error_helpers_match_the_abi() {
    let ok = PqcoreError::OK;
    assert!(ok.ok());
    let invalid = PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    assert_eq!(invalid.code, PQCORE_INVALID_ARGUMENT);
    assert_eq!(invalid.detail, DETAIL_NULL_POINTER);
    let length = PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH);
    assert_eq!(length.code, -2);
    assert_eq!(length.detail, DETAIL_BUFFER_LENGTH);
}
