//! Per-operation stack measurement harness for the `PQFW_STACK_MEASURE`
//! images.
//!
//! The harness paints the free stack below the current frame with `0xA5`,
//! runs one operation, and reports the extra depth that operation consumed.
//! It calls the internal implementations directly (not the guarded C ABI
//! wrappers): the measurement image keeps its 512 KiB instrumentation stack
//! (docs/plans/STACK_BUDGET.md) so an operation above the declared platform
//! budget can still be measured once. The verdict against the declared budget
//! is computed by the caller; the product images still refuse an operation the
//! guard does not admit.
//!
//! Deterministic test entropy is used here, never the firmware DRBG, so the
//! numbers are reproducible and no secret is derived from the measurement.
//! The DRBG/entropy rows are the exception: they exercise the process DRBG
//! itself, seeded from fixed test bytes, because those are the exact code
//! paths the C ABI entry points run.

use pqcore_types::traits::Rbg;

/// Report callback supplied by the firmware: name, stack bytes, status.
///
/// `status` is 0 when the operation behaved as expected, a negative PQCore
/// code when it failed, and 1 when a negative check unexpectedly succeeded.
pub type ReportFn = extern "C" fn(name: *const u8, name_len: u32, stack_bytes: u32, status: i32);

/// Deterministic xorshift RBG for measurement only.
struct TestRbg {
    state: u64,
}

impl TestRbg {
    fn new() -> Self {
        Self {
            state: 0x9E37_79B9_7F4A_7C15,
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

#[cfg(not(test))]
mod harness {
    use super::{ReportFn, TestRbg};
    use crate::abi::PqcoreEntropyCallbackDescriptor;
    use crate::ops;
    use crate::rng;
    use pqcore_lms::kernel::PortableLmsKernel;
    use pqcore_lms::params::{LmOtsParams, LmsHash, LmsSpec};
    use pqcore_lms::{hss, lms};
    use pqcore_secret::SecretBytes;

    const PAINT: u8 = 0xA5;

    extern "C" {
        static _sstack: u8;
        static _estack: u8;
    }

    fn stack_pointer() -> usize {
        let sp: usize;
        // SAFETY: reading the stack pointer has no side effects.
        #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
        unsafe { core::arch::asm!("mv {}, sp", out(reg) sp) };
        #[cfg(target_arch = "arm")]
        unsafe { core::arch::asm!("mov {}, sp", out(reg) sp) };
        #[cfg(target_arch = "aarch64")]
        unsafe { core::arch::asm!("mov {}, sp", out(reg) sp) };
        #[cfg(target_arch = "s390x")]
        unsafe { core::arch::asm!("lgr {}, %r15", out(reg) sp) };
        #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64", target_arch = "arm", target_arch = "aarch64", target_arch = "s390x")))]
        compile_error!("unsupported target arch for stack_pointer");
        sp
    }

    /// Byte-slice equality without a libc `bcmp`/`memcmp` call.
    fn same(left: &[u8], right: &[u8]) -> bool {
        if left.len() != right.len() {
            return false;
        }
        let mut difference = 0_u8;
        for (a, b) in left.iter().zip(right.iter()) {
            difference |= a ^ b;
        }
        difference == 0
    }

    /// Runs the operation in a fresh, non-inlined frame.
    ///
    /// Without this, the measuring function's own prologue allocates the
    /// operation's locals (the closure body is inlined), so the painted region
    /// below SP is never touched and the measurement collapses to the frame
    /// overhead. The `#[inline(never)]` boundary keeps the operation's stack
    /// use below the SP sampled by `measure`.
    #[inline(never)]
    fn invoke<R>(op: impl FnOnce() -> R) -> R {
        op()
    }

    /// Paints, runs one operation, reports its extra stack depth.
    fn measure(report: ReportFn, name: &str, op: impl FnOnce() -> i32) {
        let sp = stack_pointer();
        let base = core::ptr::addr_of!(_sstack) as usize;
        let top = core::ptr::addr_of!(_estack) as usize;
        let mut cursor = base;
        while cursor < sp {
            // SAFETY: [base, sp) is free stack owned by this frame.
            unsafe { core::ptr::write_volatile(cursor as *mut u8, PAINT) };
            cursor += 1;
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let status = invoke(op);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let mut depth = top.saturating_sub(sp);
        let mut cursor = base;
        while cursor < sp {
            // SAFETY: as above; reading back the painted region.
            if unsafe { core::ptr::read_volatile(cursor as *const u8) } != PAINT {
                depth = top.saturating_sub(cursor);
                break;
            }
            cursor += 1;
        }
        let operation = depth.saturating_sub(top.saturating_sub(sp));
        report(name.as_ptr(), name.len() as u32, operation as u32, status);
    }

    macro_rules! measure_signature {
        ($report:expr, $label:expr,
         $keygen:path, $sign:path, $verify:path,
         $pk_n:expr, $sk_n:expr, $sig_n:expr,
         $pk:expr, $sk:expr, $sig:expr, $msg:expr) => {{
            let mut rbg = TestRbg::new();
            measure($report, concat!($label, " keygen"), || {
                match $keygen(&mut rbg, &mut $pk[..$pk_n], &mut $sk[..$sk_n]) {
                    Ok(_) => 0,
                    Err(error) => error.code,
                }
            });
            measure($report, concat!($label, " sign"), || {
                match $sign(&mut rbg, &$sk[..$sk_n], &$msg[..], &[], &mut $sig[..$sig_n]) {
                    Ok(_) => 0,
                    Err(error) => error.code,
                }
            });
            measure($report, concat!($label, " verify"), || {
                match $verify(&$pk[..$pk_n], &$msg[..], &[], &$sig[..$sig_n]) {
                    Ok(()) => 0,
                    Err(error) => error.code,
                }
            });
            $sig[$sig_n - 1] ^= 0xFF;
            measure(
                $report,
                concat!($label, " verify (tampered)"),
                || match $verify(&$pk[..$pk_n], &$msg[..], &[], &$sig[..$sig_n]) {
                    Ok(()) => 1,
                    Err(_) => 0,
                },
            );
            pqcore_secret::zeroize_volatile(&mut $pk[..$pk_n]);
            pqcore_secret::zeroize_volatile(&mut $sk[..$sk_n]);
            pqcore_secret::zeroize_volatile(&mut $sig[..$sig_n]);
        }};
    }

    /// FN-DSA rows: the sign/verify internals have no context argument.
    macro_rules! measure_fndsa {
        ($report:expr, $label:expr,
         $keygen:path, $sign:path, $verify:path,
         $pk_n:expr, $sk_n:expr, $sig_n:expr,
         $pk:expr, $sk:expr, $sig:expr, $msg:expr) => {{
            let mut rbg = TestRbg::new();
            measure($report, concat!($label, " keygen"), || {
                match $keygen(&mut rbg, &mut $pk[..$pk_n], &mut $sk[..$sk_n]) {
                    Ok(_) => 0,
                    Err(error) => error.code,
                }
            });
            measure($report, concat!($label, " sign"), || {
                match $sign(&mut rbg, &$sk[..$sk_n], &$msg[..], &mut $sig[..$sig_n]) {
                    Ok(_) => 0,
                    Err(error) => error.code,
                }
            });
            measure($report, concat!($label, " verify"), || {
                match $verify(&$pk[..$pk_n], &$msg[..], &$sig[..$sig_n]) {
                    Ok(()) => 0,
                    Err(error) => error.code,
                }
            });
            $sig[$sig_n - 1] ^= 0xFF;
            measure(
                $report,
                concat!($label, " verify (tampered)"),
                || match $verify(&$pk[..$pk_n], &$msg[..], &$sig[..$sig_n]) {
                    Ok(()) => 1,
                    Err(_) => 0,
                },
            );
            pqcore_secret::zeroize_volatile(&mut $pk[..$pk_n]);
            pqcore_secret::zeroize_volatile(&mut $sk[..$sk_n]);
            pqcore_secret::zeroize_volatile(&mut $sig[..$sig_n]);
        }};
    }

    macro_rules! measure_kem {
        ($report:expr, $label:expr,
         $keygen:path, $encaps:path, $decaps:path,
         $ek_n:expr, $dk_n:expr, $ct_n:expr, $ss_n:expr,
         $ek:expr, $dk:expr, $ct:expr, $ss:expr, $good:expr) => {{
            let mut rbg = TestRbg::new();
            measure($report, concat!($label, " keygen"), || {
                match $keygen(&mut rbg, &mut $ek[..$ek_n], &mut $dk[..$dk_n]) {
                    Ok(_) => 0,
                    Err(error) => error.code,
                }
            });
            measure($report, concat!($label, " encaps"), || {
                match $encaps(
                    &mut rbg,
                    &$ek[..$ek_n],
                    &mut $ct[..$ct_n],
                    &mut $ss[..$ss_n],
                ) {
                    Ok(_) => 0,
                    Err(error) => error.code,
                }
            });
            $good[..$ss_n].copy_from_slice(&$ss[..$ss_n]);
            measure($report, concat!($label, " decaps"), || {
                match $decaps(&$dk[..$dk_n], &$ct[..$ct_n], &mut $ss[..$ss_n]) {
                    Ok(_) if same(&$ss[..$ss_n], &$good[..$ss_n]) => 0,
                    Ok(_) => 1,
                    Err(error) => error.code,
                }
            });
            $ct[$ct_n - 1] ^= 0xFF;
            measure($report, concat!($label, " decaps (tampered)"), || {
                match $decaps(&$dk[..$dk_n], &$ct[..$ct_n], &mut $ss[..$ss_n]) {
                    // Implicit rejection: the call succeeds with a different
                    // shared secret, never the original one.
                    Ok(_) if !same(&$ss[..$ss_n], &$good[..$ss_n]) => 0,
                    Ok(_) => 1,
                    Err(error) => error.code,
                }
            });
            pqcore_secret::zeroize_volatile(&mut $ek[..$ek_n]);
            pqcore_secret::zeroize_volatile(&mut $dk[..$dk_n]);
            pqcore_secret::zeroize_volatile(&mut $ct[..$ct_n]);
            pqcore_secret::zeroize_volatile(&mut $ss[..$ss_n]);
            pqcore_secret::zeroize_volatile(&mut $good[..$ss_n]);
        }};
    }

    /// ML-KEM export_public rows: the ek embedded in the dk must round-trip
    /// to the ek produced by keygen. The measured call goes through the real
    /// C ABI export (descriptor validation included).
    macro_rules! measure_mlkem_export {
        ($report:expr, $label:expr, $keygen:path, $export:expr,
         $ek_n:expr, $dk_n:expr, $ek:expr, $dk:expr, $ek2:expr) => {{
            let mut rbg = TestRbg::new();
            let keygen_ok = $keygen(&mut rbg, &mut $ek[..$ek_n], &mut $dk[..$dk_n]).is_ok();
            if keygen_ok {
                let mut service = crate::abi::PqcoreServiceOutput {
                    indicator: 0,
                    reserved: [0; 3],
                    written: 0,
                };
                measure($report, concat!($label, " export_public"), || {
                    let ek_out = crate::abi::PqcoreBuffer {
                        data: $ek2.as_mut_ptr(),
                        len: $ek_n as u32,
                        reserved: 0,
                    };
                    let dk_in = crate::abi::PqcoreConstBuffer {
                        data: $dk.as_ptr(),
                        len: $dk_n as u32,
                        reserved: 0,
                    };
                    // SAFETY: caller-owned local buffers with the exact
                    // expected lengths; the output does not alias the input.
                    let error = unsafe { $export(0, dk_in, ek_out, &mut service) };
                    if error.code != 0 {
                        return error.code;
                    }
                    if service.written != $ek_n as u32 {
                        return 1;
                    }
                    if same(&$ek[..$ek_n], &$ek2[..$ek_n]) {
                        0
                    } else {
                        1
                    }
                });
            }
            pqcore_secret::zeroize_volatile(&mut $ek[..$ek_n]);
            pqcore_secret::zeroize_volatile(&mut $dk[..$dk_n]);
            pqcore_secret::zeroize_volatile(&mut $ek2[..$ek_n]);
        }};
    }

    /// Entropy-callback fill for the `set_entropy_callback` rows: a fixed
    /// deterministic pattern, clearly not an entropy source.
    unsafe extern "C" fn test_entropy_fill(
        _context: *mut core::ffi::c_void,
        out: *mut u8,
        len: usize,
    ) -> i32 {
        let mut state = 0x0BAD_C0DE_1234_5678_u64;
        for index in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            // SAFETY: the caller guarantees `out` is valid for `len` writes.
            unsafe { *out.add(index) = (state & 0xFF) as u8 };
        }
        0
    }

    fn measure_lms(report: ReportFn, message: &[u8]) {
        // Same bring-up spec as the shim's test signer: SHA-256, LM-OTS w=8,
        // LMS h=5. A real key and signature are generated so the verify path
        // runs its full math rather than bailing out on a malformed input.
        const SPEC: LmsSpec = LmsSpec {
            ots: LmOtsParams::new(LmsHash::Sha256, 8),
            ots_typecode: 4,
            lms_typecode: 5,
            height: 5,
        };
        let kernel = PortableLmsKernel::new();
        let id = [0x11_u8; 16];
        let seed = [0x22_u8; 32];
        let randomizer = [0x33_u8; 32];
        let mut public_key = [0_u8; 56];
        let mut signature = [0_u8; 1292];
        if lms::encode_public_key(&kernel, SPEC, &id, &seed, &mut public_key).is_err() {
            return;
        }
        if lms::sign(
            &kernel,
            SPEC,
            &id,
            &seed,
            3,
            &randomizer,
            message,
            &mut signature,
        )
        .is_err()
        {
            return;
        }
        let mut tampered = signature;
        tampered[100] ^= 0xFF;
        measure(report, "LMS verify (h=5)", || {
            match pqcore_lms::verify(&public_key, message, &signature) {
                Ok(()) => 0,
                Err(error) => error.code().status(),
            }
        });
        measure(
            report,
            "LMS verify (tampered)",
            || match pqcore_lms::verify(&public_key, message, &tampered) {
                Ok(()) => 1,
                Err(_) => 0,
            },
        );
        pqcore_secret::zeroize_volatile(&mut signature);
        pqcore_secret::zeroize_volatile(&mut tampered);
    }

    fn measure_hss(report: ReportFn) {
        // Two-level HSS with the same small bring-up parameters. Only the
        // public-key levels parse is measured here; the full HSS verify path
        // is measured by the C++ secure-boot row with the embedded vector.
        let kernel = PortableLmsKernel::new();
        let spec = LmsSpec {
            ots: LmOtsParams::new(LmsHash::Sha256, 8),
            ots_typecode: 4,
            lms_typecode: 5,
            height: 5,
        };
        let hss_spec = match hss::HssSpec::new(&[spec, spec]) {
            Ok(spec) => spec,
            Err(_) => return,
        };
        let mut public_key = [0_u8; 128];
        let key_bytes = match hss_spec.public_key_bytes() {
            Ok(bytes) if bytes <= public_key.len() => bytes,
            _ => return,
        };
        let id = [0x44_u8; 16];
        let seed = [0x55_u8; 32];
        if hss::public_key(&kernel, &hss_spec, &id, &seed, &mut public_key[..key_bytes]).is_err() {
            return;
        }
        measure(report, "HSS public key levels", || {
            match hss::levels(&public_key[..key_bytes]) {
                Ok(_) => 0,
                Err(error) => error.code().status(),
            }
        });
        pqcore_secret::zeroize_volatile(&mut public_key);
    }

    /// Runs the whole per-operation matrix on the instrumentation stack.
    #[no_mangle]
    pub extern "C" fn pqfw_shim_measure_all(report: ReportFn) {
        // Reusable caller buffers: they live in this frame, above the painted
        // region, so writes into them never count as stack use.
        let mut pk = [0_u8; 8192];
        let mut sk = [0_u8; 8192];
        let mut sig = [0_u8; 49856];
        let mut ek = [0_u8; 8192];
        let mut ek2 = [0_u8; 8192];
        let mut dk = [0_u8; 8192];
        let mut ct = [0_u8; 16384];
        let mut ss = [0_u8; 64];
        let mut good = [0_u8; 64];
        let mut msg = [0x42_u8; 64];
        let mut digest = [0_u8; 64];

        // Hashes and XOF.
        measure(report, "SHA-256 hash (64 B)", || {
            match ops::sha256_impl(&msg, &mut digest[..32]) {
                Ok(_) => 0,
                Err(error) => error.code,
            }
        });
        measure(
            report,
            "SHA3-256 hash (64 B)",
            || match ops::sha3_256_impl(&msg, &mut digest[..32]) {
                Ok(_) => 0,
                Err(error) => error.code,
            },
        );
        measure(report, "SHA-384 hash (64 B)", || {
            match ops::sha384_impl(&msg, &mut digest[..48]) {
                Ok(_) => 0,
                Err(error) => error.code,
            }
        });
        measure(report, "SHA-512 hash (64 B)", || {
            match ops::sha512_impl(&msg, &mut digest[..64]) {
                Ok(_) => 0,
                Err(error) => error.code,
            }
        });
        measure(
            report,
            "SHA3-384 hash (64 B)",
            || match ops::sha3_384_impl(&msg, &mut digest[..48]) {
                Ok(_) => 0,
                Err(error) => error.code,
            },
        );
        measure(
            report,
            "SHA3-512 hash (64 B)",
            || match ops::sha3_512_impl(&msg, &mut digest[..64]) {
                Ok(_) => 0,
                Err(error) => error.code,
            },
        );
        measure(
            report,
            "SHAKE128 squeeze (64 B)",
            || match ops::shake128_impl(&msg, &mut digest[..32]) {
                Ok(()) => 0,
                Err(error) => error.code,
            },
        );
        measure(
            report,
            "SHAKE256 squeeze (64 B)",
            || match ops::shake256_impl(&msg, &mut digest[..64]) {
                Ok(()) => 0,
                Err(error) => error.code,
            },
        );
        // Keccak-f[1600] permute over 1/2/4 states: the same body the C ABI
        // export runs (copy in, permute, copy out).
        for count in [1_usize, 2, 4] {
            let label: &str = match count {
                1 => "Keccak permute (1 state)",
                2 => "Keccak permute (2 states)",
                _ => "Keccak permute (4 states)",
            };
            let mut states: [[u64; 25]; 4] = [[0_u64; 25]; 4];
            measure(report, label, move || {
                for state in states.iter_mut().take(count) {
                    pqcore_hash::keccak_f1600(state);
                }
                0
            });
        }

        // DRBG / entropy paths: the real process DRBG, seeded from fixed
        // test bytes through the same code paths the C ABI entry points run.
        let mut seed48 = [0x5A_u8; 48];
        let mut seed32 = [0xA5_u8; 32];
        measure(
            report,
            "DRBG instantiate (48 B seed)",
            || match rng::instantiate_from_seed(&seed48) {
                Ok(()) => 0,
                Err(error) => error.code,
            },
        );
        let descriptor = PqcoreEntropyCallbackDescriptor {
            context: core::ptr::null_mut(),
            fill: Some(test_entropy_fill),
        };
        measure(
            report,
            "DRBG set_entropy_callback",
            || match rng::instantiate_from_callback(descriptor) {
                Ok(()) => 0,
                Err(error) => error.code,
            },
        );
        measure(
            report,
            "DRBG reseed (32 B seed)",
            || match rng::reseed_from_seed(&seed32) {
                Ok(()) => 0,
                Err(error) => error.code,
            },
        );
        let mut random = [0_u8; 32];
        measure(report, "random bytes (32)", || {
            match rng::generate(&mut random) {
                Ok(()) => 0,
                Err(error) => error.code,
            }
        });
        pqcore_secret::zeroize_volatile(&mut random);
        pqcore_secret::zeroize_volatile(&mut seed48);
        pqcore_secret::zeroize_volatile(&mut seed32);

        // Integrity check: streamed SHA-256 over a caller image (the same
        // math `pqcore_module_integrity_check` runs).
        let mut expected = [0_u8; 32];
        {
            let mut hasher = pqcore_hash::Sha256::new();
            let _ = hasher.update(&msg);
            if let Ok(value) = hasher.digest() {
                expected.copy_from_slice(&value);
            }
        }
        measure(report, "integrity check (64 B image)", || {
            let mut hasher = pqcore_hash::Sha256::new();
            if hasher.update(&msg).is_err() {
                return -12;
            }
            let digest = match hasher.digest() {
                Ok(digest) => digest,
                Err(_) => return -12,
            };
            let mut difference = 0_u8;
            for (a, b) in digest.iter().zip(expected.iter()) {
                difference |= a ^ b;
            }
            if difference == 0 {
                0
            } else {
                -9
            }
        });
        pqcore_secret::zeroize_volatile(&mut expected);

        // Signatures.
        measure_signature!(
            report,
            "ML-DSA-44",
            ops::mldsa44::keygen,
            ops::mldsa44::sign,
            ops::mldsa44::verify,
            1312,
            2560,
            2420,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "ML-DSA-65",
            ops::mldsa65::keygen,
            ops::mldsa65::sign,
            ops::mldsa65::verify,
            1952,
            4032,
            3309,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "ML-DSA-87",
            ops::mldsa87::keygen,
            ops::mldsa87::sign,
            ops::mldsa87::verify,
            2592,
            4896,
            4627,
            pk,
            sk,
            sig,
            msg
        );

        // SLH-DSA: all 12 parameter sets.
        measure_signature!(
            report,
            "SLH-DSA-SHA2-128s",
            ops::slhdsa128s::keygen,
            ops::slhdsa128s::sign,
            ops::slhdsa128s::verify,
            32,
            64,
            7856,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "SLH-DSA-SHA2-128f",
            ops::slhdsa128f::keygen,
            ops::slhdsa128f::sign,
            ops::slhdsa128f::verify,
            32,
            64,
            17088,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "SLH-DSA-SHA2-192s",
            ops::slhdsa192s::keygen,
            ops::slhdsa192s::sign,
            ops::slhdsa192s::verify,
            48,
            96,
            16224,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "SLH-DSA-SHA2-192f",
            ops::slhdsa192f::keygen,
            ops::slhdsa192f::sign,
            ops::slhdsa192f::verify,
            48,
            96,
            35664,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "SLH-DSA-SHA2-256s",
            ops::slhdsa256s::keygen,
            ops::slhdsa256s::sign,
            ops::slhdsa256s::verify,
            64,
            128,
            29792,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "SLH-DSA-SHA2-256f",
            ops::slhdsa256f::keygen,
            ops::slhdsa256f::sign,
            ops::slhdsa256f::verify,
            64,
            128,
            49856,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "SLH-DSA-SHAKE-128s",
            ops::slhdsa_shake128s::keygen,
            ops::slhdsa_shake128s::sign,
            ops::slhdsa_shake128s::verify,
            32,
            64,
            7856,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "SLH-DSA-SHAKE-128f",
            ops::slhdsa_shake128f::keygen,
            ops::slhdsa_shake128f::sign,
            ops::slhdsa_shake128f::verify,
            32,
            64,
            17088,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "SLH-DSA-SHAKE-192s",
            ops::slhdsa_shake192s::keygen,
            ops::slhdsa_shake192s::sign,
            ops::slhdsa_shake192s::verify,
            48,
            96,
            16224,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "SLH-DSA-SHAKE-192f",
            ops::slhdsa_shake192f::keygen,
            ops::slhdsa_shake192f::sign,
            ops::slhdsa_shake192f::verify,
            48,
            96,
            35664,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "SLH-DSA-SHAKE-256s",
            ops::slhdsa_shake256s::keygen,
            ops::slhdsa_shake256s::sign,
            ops::slhdsa_shake256s::verify,
            64,
            128,
            29792,
            pk,
            sk,
            sig,
            msg
        );
        measure_signature!(
            report,
            "SLH-DSA-SHAKE-256f",
            ops::slhdsa_shake256f::keygen,
            ops::slhdsa_shake256f::sign,
            ops::slhdsa_shake256f::verify,
            64,
            128,
            49856,
            pk,
            sk,
            sig,
            msg
        );

        // HashSLH-DSA pre-hash sign/verify (SHA2-128f, SHA-256 pre-hash: the
        // same parameter set, pre-hash, and production code path the C ABI
        // export runs, including the static BSS workspace lease).
        {
            let mut rbg = TestRbg::new();
            let mut sk128f = SecretBytes::<64>::zeroed();
            if ops::slhdsa128f::keygen(&mut rbg, &mut pk[..32], sk128f.as_mut_secret_slice())
                .is_err()
            {
                return;
            }
            measure(
                report,
                "SLH-DSA-SHA2-128f hash_sign",
                || match ops::slhdsa128f_hash::hash_sign(
                    &mut rbg,
                    sk128f.as_secret_slice(),
                    &msg,
                    &[],
                    0x01,
                    &mut sig[..17088],
                ) {
                    Ok(_) => 0,
                    Err(error) => error.code,
                },
            );
            measure(report, "SLH-DSA-SHA2-128f hash_verify", || {
                match ops::slhdsa128f_hash::hash_verify(&pk[..32], &msg, &[], 0x01, &sig[..17088]) {
                    Ok(()) => 0,
                    Err(error) => error.code,
                }
            });
            sig[17088 - 1] ^= 0xFF;
            measure(report, "SLH-DSA-SHA2-128f hash_verify (tampered)", || {
                match ops::slhdsa128f_hash::hash_verify(&pk[..32], &msg, &[], 0x01, &sig[..17088]) {
                    Ok(()) => 1,
                    Err(_) => 0,
                }
            });
            pqcore_secret::zeroize_volatile(&mut pk[..32]);
            pqcore_secret::zeroize_volatile(&mut sig[..17088]);
        }

        // FN-DSA (no context in the ABI).
        measure_fndsa!(
            report,
            "FN-DSA-512",
            ops::fndsa512::keygen,
            ops::fndsa512::sign,
            ops::fndsa512::verify,
            897,
            1281,
            666,
            pk,
            sk,
            sig,
            msg
        );
        measure_fndsa!(
            report,
            "FN-DSA-1024",
            ops::fndsa1024::keygen,
            ops::fndsa1024::sign,
            ops::fndsa1024::verify,
            1793,
            2305,
            1280,
            pk,
            sk,
            sig,
            msg
        );

        // KEMs.
        measure_kem!(
            report,
            "ML-KEM-512",
            ops::mlkem512::keygen,
            ops::mlkem512::encaps,
            ops::mlkem512::decaps,
            800,
            1632,
            768,
            32,
            ek,
            dk,
            ct,
            ss,
            good
        );
        measure_kem!(
            report,
            "ML-KEM-768",
            ops::mlkem768::keygen,
            ops::mlkem768::encaps,
            ops::mlkem768::decaps,
            1184,
            2400,
            1088,
            32,
            ek,
            dk,
            ct,
            ss,
            good
        );
        measure_kem!(
            report,
            "ML-KEM-1024",
            ops::mlkem1024::keygen,
            ops::mlkem1024::encaps,
            ops::mlkem1024::decaps,
            1568,
            3168,
            1568,
            32,
            ek,
            dk,
            ct,
            ss,
            good
        );

        // ML-KEM export_public: the ek embedded in the dk must equal the ek
        // the keygen produced.
        measure_mlkem_export!(
            report,
            "ML-KEM-512",
            ops::mlkem512::keygen,
            ops::pqcore_mlkem512_export_public,
            800,
            1632,
            ek,
            dk,
            ek2
        );
        measure_mlkem_export!(
            report,
            "ML-KEM-768",
            ops::mlkem768::keygen,
            ops::pqcore_mlkem768_export_public,
            1184,
            2400,
            ek,
            dk,
            ek2
        );
        measure_mlkem_export!(
            report,
            "ML-KEM-1024",
            ops::mlkem1024::keygen,
            ops::pqcore_mlkem1024_export_public,
            1568,
            3168,
            ek,
            dk,
            ek2
        );

        measure_kem!(
            report,
            "HQC-128",
            ops::hqc128::keygen,
            ops::hqc128::encaps,
            ops::hqc128::decaps,
            2241,
            32,
            4433,
            32,
            ek,
            dk,
            ct,
            ss,
            good
        );
        measure_kem!(
            report,
            "HQC-192",
            ops::hqc192::keygen,
            ops::hqc192::encaps,
            ops::hqc192::decaps,
            4514,
            32,
            8978,
            32,
            ek,
            dk,
            ct,
            ss,
            good
        );
        measure_kem!(
            report,
            "HQC-256",
            ops::hqc256::keygen,
            ops::hqc256::encaps,
            ops::hqc256::decaps,
            7237,
            32,
            14421,
            32,
            ek,
            dk,
            ct,
            ss,
            good
        );

        // Hash-based signatures.
        measure_lms(report, &msg);
        measure_hss(report);

        pqcore_secret::zeroize_volatile(&mut msg);
        pqcore_secret::zeroize_volatile(&mut digest);
    }
}
