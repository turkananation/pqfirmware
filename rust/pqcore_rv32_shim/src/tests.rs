//! Host roundtrip and tamper negative tests for every shim entry point.
//!
//! These run on the host with `cargo test`; they exercise the algorithm
//! implementations, not the bare-metal images. Deterministic test entropy is
//! used, never the firmware DRBG.

use crate::abi::{PqcoreServiceOutput, PQCORE_UNSUPPORTED};
use crate::ops;
use crate::stack;
use pqcore_types::traits::Rbg;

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

macro_rules! kem_case {
    ($name:ident, $keygen:path, $encaps:path, $decaps:path,
     $ek:expr, $dk:expr, $ct:expr) => {
        #[test]
        fn $name() {
            let mut rbg = TestRbg::new();
            let mut ek = [0_u8; $ek];
            let mut dk = [0_u8; $dk];
            let mut ct = [0_u8; $ct];
            let mut first = [0_u8; 32];
            let mut second = [0_u8; 32];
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

signature_case!(
    mldsa44,
    ops::mldsa44::keygen,
    ops::mldsa44::sign,
    ops::mldsa44::verify,
    1312,
    2560,
    2420
);
signature_case!(
    mldsa65,
    ops::mldsa65::keygen,
    ops::mldsa65::sign,
    ops::mldsa65::verify,
    1952,
    4032,
    3309
);
signature_case!(
    mldsa87,
    ops::mldsa87::keygen,
    ops::mldsa87::sign,
    ops::mldsa87::verify,
    2592,
    4896,
    4627
);
signature_case!(
    slhdsa128f,
    ops::slhdsa128f::keygen,
    ops::slhdsa128f::sign,
    ops::slhdsa128f::verify,
    32,
    64,
    17088
);
signature_case!(
    fndsa512,
    ops::fndsa512::keygen,
    ops::fndsa512::sign,
    ops::fndsa512::verify,
    897,
    1281,
    666
);
signature_case!(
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
    768
);
kem_case!(
    mlkem768,
    ops::mlkem768::keygen,
    ops::mlkem768::encaps,
    ops::mlkem768::decaps,
    1184,
    2400,
    1088
);
kem_case!(
    mlkem1024,
    ops::mlkem1024::keygen,
    ops::mlkem1024::encaps,
    ops::mlkem1024::decaps,
    1568,
    3168,
    1568
);
kem_case!(
    hqc128,
    ops::hqc128::keygen,
    ops::hqc128::encaps,
    ops::hqc128::decaps,
    2241,
    32,
    4433
);
kem_case!(
    hqc192,
    ops::hqc192::keygen,
    ops::hqc192::encaps,
    ops::hqc192::decaps,
    4514,
    32,
    8978
);
kem_case!(
    hqc256,
    ops::hqc256::keygen,
    ops::hqc256::encaps,
    ops::hqc256::decaps,
    7237,
    32,
    14421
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
fn over_budget_operation_is_refused() {
    let error = stack::guard(stack::need::REFUSED)
        .expect_err("an operation above the budget must be refused");
    assert_eq!(error.code, PQCORE_UNSUPPORTED);
}

#[test]
fn random_bytes_are_served_and_non_approved() {
    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    let mut service = PqcoreServiceOutput {
        indicator: 0,
        reserved: [0; 3],
        written: 0,
    };
    // SAFETY: the buffers are valid for the requested lengths in this test.
    let status =
        unsafe { crate::rng::pqcore_module_random_bytes(0, first.as_mut_ptr(), 32, &mut service) };
    assert_eq!(status.code, 0);
    assert_eq!(service.indicator, 1, "shim must never claim approval");
    assert_eq!(service.written, 32);
    // SAFETY: as above.
    let status =
        unsafe { crate::rng::pqcore_module_random_bytes(0, second.as_mut_ptr(), 32, &mut service) };
    assert_eq!(status.code, 0);
    assert_ne!(first, second, "DRBG output must advance");
}
