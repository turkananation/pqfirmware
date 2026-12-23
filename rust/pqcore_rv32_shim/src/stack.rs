//! Stack-budget guard for every shim entry point.
//!
//! The firmware stack budget is a locked owner decision: 64 KiB, asserted by
//! the linker scripts. A shim entry point must refuse, with a typed error,
//! before running an operation whose known stack need could exceed either the
//! budget or the stack actually left below the caller.
//!
//! The per-operation needs are the measured high-water marks from the
//! `PQFW_STACK_MEASURE` images plus a fixed safety margin; see
//! `docs/ALGORITHM_DEMONSTRATION.md`. A need larger than the budget can never
//! be satisfied, so such an operation is always refused on device.

use crate::abi::{PqcoreError, DETAIL_STACK_BUDGET, PQCORE_UNSUPPORTED};

/// Locked normative stack budget (matches `_stack_size` in the linker
/// scripts). Never raised here.
pub const STACK_BUDGET_BYTES: usize = 65_536;

/// Headroom kept for the wrapper frame, the trap path and the reporting code
/// that runs between the guard and the operation.
pub const STACK_MARGIN_BYTES: usize = 1_024;

/// Per-operation stack needs (bytes), measured on RV32/RV64 and rounded up.
/// A value above [`STACK_BUDGET_BYTES`] means "known not to fit": the entry
/// point always refuses.
pub mod need {
    use super::STACK_BUDGET_BYTES;

    /// Placeholder for an operation that has not been admitted: one byte over
    /// the budget, so the guard always refuses.
    pub const REFUSED: usize = STACK_BUDGET_BYTES + 1;

// --- Measured needs (PQFW_STACK_MEASURE images, 2026-12-23) ---
//
// Each value is the maximum measured high-water across the recorded
// runs on that target, plus a 512 B wrapper allowance, rounded up to
// 64 B; randomized operations also include the measured HMAC_DRBG draw.
// The guard adds its 1 KiB margin on top and refuses anything above the
// locked 64 KiB budget. See docs/ALGORITHM_DEMONSTRATION.md section 10.
// SHA-256 hash (64 B): RV32 616 B, RV64 752 B
#[cfg(target_arch = "riscv64")]
pub const SHA256: usize = 1280;
#[cfg(not(target_arch = "riscv64"))]
pub const SHA256: usize = 1152;
// SHA3-256 hash (64 B): RV32 1476 B, RV64 1448 B
#[cfg(target_arch = "riscv64")]
pub const SHA3_256: usize = 1984;
#[cfg(not(target_arch = "riscv64"))]
pub const SHA3_256: usize = 2048;
// random bytes (32): RV32 1400 B, RV64 1632 B
#[cfg(target_arch = "riscv64")]
pub const RANDOM_BYTES: usize = 2176;
#[cfg(not(target_arch = "riscv64"))]
pub const RANDOM_BYTES: usize = 1920;
// ML-DSA-44 keygen: RV32 116948 B, RV64 117144 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA44_KEYGEN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA44_KEYGEN: usize = 65537;
// ML-DSA-44 sign: RV32 188180 B, RV64 188536 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA44_SIGN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA44_SIGN: usize = 65537;
// ML-DSA-44 verify: RV32 43748 B, RV64 43976 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA44_VERIFY: usize = 44544;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA44_VERIFY: usize = 44288;
// ML-DSA-44 verify (tampered): RV32 36872 B, RV64 36992 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA44_VERIFY_TAMPERED: usize = 37504;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA44_VERIFY_TAMPERED: usize = 37440;
// ML-DSA-65 keygen: RV32 121188 B, RV64 121368 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA65_KEYGEN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA65_KEYGEN: usize = 65537;
// ML-DSA-65 sign: RV32 190564 B, RV64 190936 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA65_SIGN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA65_SIGN: usize = 65537;
// ML-DSA-65 verify: RV32 45284 B, RV64 45560 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA65_VERIFY: usize = 46080;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA65_VERIFY: usize = 45824;
// ML-DSA-65 verify (tampered): RV32 38408 B, RV64 38576 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA65_VERIFY_TAMPERED: usize = 39104;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA65_VERIFY_TAMPERED: usize = 38976;
// ML-DSA-87 keygen: RV32 124212 B, RV64 124440 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA87_KEYGEN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA87_KEYGEN: usize = 65537;
// ML-DSA-87 sign: RV32 192804 B, RV64 193240 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA87_SIGN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA87_SIGN: usize = 65537;
// ML-DSA-87 verify: RV32 47236 B, RV64 47512 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA87_VERIFY: usize = 48064;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA87_VERIFY: usize = 47808;
// ML-DSA-87 verify (tampered): RV32 40360 B, RV64 40512 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA87_VERIFY_TAMPERED: usize = 41024;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA87_VERIFY_TAMPERED: usize = 40896;
// SLH-DSA-128f keygen: RV32 7464 B, RV64 8080 B
#[cfg(target_arch = "riscv64")]
pub const SLHDSA128F_KEYGEN: usize = 10240;
#[cfg(not(target_arch = "riscv64"))]
pub const SLHDSA128F_KEYGEN: usize = 9408;
// SLH-DSA-128f sign: RV32 77880 B, RV64 78608 B
#[cfg(target_arch = "riscv64")]
pub const SLHDSA128F_SIGN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const SLHDSA128F_SIGN: usize = 65537;
// SLH-DSA-128f verify: RV32 21784 B, RV64 22272 B
#[cfg(target_arch = "riscv64")]
pub const SLHDSA128F_VERIFY: usize = 22784;
#[cfg(not(target_arch = "riscv64"))]
pub const SLHDSA128F_VERIFY: usize = 22336;
// SLH-DSA-128f verify (tampered): RV32 21784 B, RV64 22272 B
#[cfg(target_arch = "riscv64")]
pub const SLHDSA128F_VERIFY_TAMPERED: usize = 22784;
#[cfg(not(target_arch = "riscv64"))]
pub const SLHDSA128F_VERIFY_TAMPERED: usize = 22336;
// FN-DSA-512 keygen: RV32 291972 B, RV64 292512 B
#[cfg(target_arch = "riscv64")]
pub const FNDSA512_KEYGEN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const FNDSA512_KEYGEN: usize = 65537;
// FN-DSA-512 sign: RV32 178988 B, RV64 179496 B
#[cfg(target_arch = "riscv64")]
pub const FNDSA512_SIGN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const FNDSA512_SIGN: usize = 65537;
// FN-DSA-512 verify: RV32 9588 B, RV64 9880 B
#[cfg(target_arch = "riscv64")]
pub const FNDSA512_VERIFY: usize = 10432;
#[cfg(not(target_arch = "riscv64"))]
pub const FNDSA512_VERIFY: usize = 10112;
// FN-DSA-512 verify (tampered): RV32 7368 B, RV64 7496 B
#[cfg(target_arch = "riscv64")]
pub const FNDSA512_VERIFY_TAMPERED: usize = 8064;
#[cfg(not(target_arch = "riscv64"))]
pub const FNDSA512_VERIFY_TAMPERED: usize = 7936;
// FN-DSA-1024 keygen: RV32 296068 B, RV64 296608 B
#[cfg(target_arch = "riscv64")]
pub const FNDSA1024_KEYGEN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const FNDSA1024_KEYGEN: usize = 65537;
// FN-DSA-1024 sign: RV32 286540 B, RV64 287080 B
#[cfg(target_arch = "riscv64")]
pub const FNDSA1024_SIGN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const FNDSA1024_SIGN: usize = 65537;
// FN-DSA-1024 verify: RV32 16228 B, RV64 16520 B
#[cfg(target_arch = "riscv64")]
pub const FNDSA1024_VERIFY: usize = 17088;
#[cfg(not(target_arch = "riscv64"))]
pub const FNDSA1024_VERIFY: usize = 16768;
// FN-DSA-1024 verify (tampered): RV32 14008 B, RV64 14136 B
#[cfg(target_arch = "riscv64")]
pub const FNDSA1024_VERIFY_TAMPERED: usize = 14656;
#[cfg(not(target_arch = "riscv64"))]
pub const FNDSA1024_VERIFY_TAMPERED: usize = 14528;
// ML-KEM-512 keygen: RV32 13460 B, RV64 13976 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM512_KEYGEN: usize = 16128;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM512_KEYGEN: usize = 15424;
// ML-KEM-512 encaps: RV32 10276 B, RV64 10600 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM512_ENCAPS: usize = 12800;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM512_ENCAPS: usize = 12224;
// ML-KEM-512 decaps: RV32 15732 B, RV64 16008 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM512_DECAPS: usize = 16576;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM512_DECAPS: usize = 16256;
// ML-KEM-512 decaps (tampered): RV32 15732 B, RV64 16008 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM512_DECAPS_TAMPERED: usize = 16576;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM512_DECAPS_TAMPERED: usize = 16256;
// ML-KEM-768 keygen: RV32 16532 B, RV64 17048 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM768_KEYGEN: usize = 19200;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM768_KEYGEN: usize = 18496;
// ML-KEM-768 encaps: RV32 11300 B, RV64 11640 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM768_ENCAPS: usize = 13824;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM768_ENCAPS: usize = 13248;
// ML-KEM-768 decaps: RV32 16820 B, RV64 17096 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM768_DECAPS: usize = 17664;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM768_DECAPS: usize = 17344;
// ML-KEM-768 decaps (tampered): RV32 16820 B, RV64 17096 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM768_DECAPS_TAMPERED: usize = 17664;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM768_DECAPS_TAMPERED: usize = 17344;
// ML-KEM-1024 keygen: RV32 19604 B, RV64 20120 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM1024_KEYGEN: usize = 22272;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM1024_KEYGEN: usize = 21568;
// ML-KEM-1024 encaps: RV32 12644 B, RV64 12984 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM1024_ENCAPS: usize = 15168;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM1024_ENCAPS: usize = 14592;
// ML-KEM-1024 decaps: RV32 18068 B, RV64 18344 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM1024_DECAPS: usize = 18880;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM1024_DECAPS: usize = 18624;
// ML-KEM-1024 decaps (tampered): RV32 18068 B, RV64 18344 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM1024_DECAPS_TAMPERED: usize = 18880;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM1024_DECAPS_TAMPERED: usize = 18624;
// HQC-128 keygen: RV32 101772 B, RV64 102424 B
#[cfg(target_arch = "riscv64")]
pub const HQC128_KEYGEN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC128_KEYGEN: usize = 65537;
// HQC-128 encaps: RV32 122060 B, RV64 122728 B
#[cfg(target_arch = "riscv64")]
pub const HQC128_ENCAPS: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC128_ENCAPS: usize = 65537;
// HQC-128 decaps: RV32 159468 B, RV64 160120 B
#[cfg(target_arch = "riscv64")]
pub const HQC128_DECAPS: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC128_DECAPS: usize = 65537;
// HQC-128 decaps (tampered): RV32 159468 B, RV64 160120 B
#[cfg(target_arch = "riscv64")]
pub const HQC128_DECAPS_TAMPERED: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC128_DECAPS_TAMPERED: usize = 65537;
// HQC-192 keygen: RV32 106380 B, RV64 107080 B
#[cfg(target_arch = "riscv64")]
pub const HQC192_KEYGEN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC192_KEYGEN: usize = 65537;
// HQC-192 encaps: RV32 133500 B, RV64 134280 B
#[cfg(target_arch = "riscv64")]
pub const HQC192_ENCAPS: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC192_ENCAPS: usize = 65537;
// HQC-192 decaps: RV32 164076 B, RV64 164776 B
#[cfg(target_arch = "riscv64")]
pub const HQC192_DECAPS: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC192_DECAPS: usize = 65537;
// HQC-192 decaps (tampered): RV32 164076 B, RV64 164776 B
#[cfg(target_arch = "riscv64")]
pub const HQC192_DECAPS_TAMPERED: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC192_DECAPS_TAMPERED: usize = 65537;
// HQC-256 keygen: RV32 111836 B, RV64 112536 B
#[cfg(target_arch = "riscv64")]
pub const HQC256_KEYGEN: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC256_KEYGEN: usize = 65537;
// HQC-256 encaps: RV32 147116 B, RV64 147960 B
#[cfg(target_arch = "riscv64")]
pub const HQC256_ENCAPS: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC256_ENCAPS: usize = 65537;
// HQC-256 decaps: RV32 169516 B, RV64 170216 B
#[cfg(target_arch = "riscv64")]
pub const HQC256_DECAPS: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC256_DECAPS: usize = 65537;
// HQC-256 decaps (tampered): RV32 169516 B, RV64 170216 B
#[cfg(target_arch = "riscv64")]
pub const HQC256_DECAPS_TAMPERED: usize = 65537;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC256_DECAPS_TAMPERED: usize = 65537;
// LMS verify (h=5): RV32 11896 B, RV64 12384 B
#[cfg(target_arch = "riscv64")]
pub const LMS_VERIFY: usize = 12928;
#[cfg(not(target_arch = "riscv64"))]
pub const LMS_VERIFY: usize = 12416;
// LMS verify (tampered): RV32 11896 B, RV64 12384 B
#[cfg(target_arch = "riscv64")]
pub const LMS_VERIFY_TAMPERED: usize = 12928;
#[cfg(not(target_arch = "riscv64"))]
pub const LMS_VERIFY_TAMPERED: usize = 12416;
// HSS verify: RV32 17352 B, RV64 18016 B
#[cfg(target_arch = "riscv64")]
pub const HSS_VERIFY: usize = 18560;
#[cfg(not(target_arch = "riscv64"))]
pub const HSS_VERIFY: usize = 17920;
// HSS public key levels: RV32 0 B, RV64 0 B
#[cfg(target_arch = "riscv64")]
pub const HSS_LEVELS: usize = 512;
#[cfg(not(target_arch = "riscv64"))]
pub const HSS_LEVELS: usize = 512;
}

/// The stack pointer at the call site.
#[cfg(not(test))]
fn stack_pointer() -> usize {
    let sp: usize;
    // SAFETY: reading the stack pointer has no side effects.
    unsafe { core::arch::asm!("mv {}, sp", out(reg) sp) };
    sp
}

#[cfg(not(test))]
extern "C" {
    static _sstack: u8;
}

/// Bytes available below the caller, capped by the normative budget.
#[cfg(not(test))]
fn available() -> usize {
    let sp = stack_pointer();
    let base = core::ptr::addr_of!(_sstack) as usize;
    let left = sp.saturating_sub(base);
    if left > STACK_BUDGET_BYTES { STACK_BUDGET_BYTES } else { left }
}

/// Host tests do not model the device stack; they only need the always-refuse
/// rule to be observable.
#[cfg(test)]
fn available() -> usize {
    STACK_BUDGET_BYTES
}

/// Refuses when `need` cannot fit.
///
/// Returns [`PQCORE_UNSUPPORTED`] with [`DETAIL_STACK_BUDGET`]; the ABI
/// `detail` field carries `need` in bytes.
pub fn guard(need: usize) -> Result<(), PqcoreError> {
    if need > STACK_BUDGET_BYTES
        || need.saturating_add(STACK_MARGIN_BYTES) > available()
    {
        return Err(PqcoreError::new(PQCORE_UNSUPPORTED, DETAIL_STACK_BUDGET));
    }
    Ok(())
}
