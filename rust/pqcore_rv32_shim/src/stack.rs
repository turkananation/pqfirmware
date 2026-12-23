//! Stack-budget guard for every shim entry point.
//!
//! The stack budget is a per-platform property with a 64 KiB floor
//! (ADR 0008): the value below comes from the single table in
//! `config/stack_budgets.txt` through `build.rs`, so the guard uses exactly
//! the budget the linker script reserves for this image. A shim entry point
//! must refuse, with a typed error, before running an operation whose known
//! stack need could exceed either the budget or the stack actually left below
//! the caller.
//!
//! The per-operation needs are the measured high-water marks from the
//! `PQFW_STACK_MEASURE` images plus a fixed safety margin; see
//! `docs/ALGORITHM_DEMONSTRATION.md`. A need larger than the budget can never
//! be satisfied, so such an operation is always refused on device.

use crate::abi::{PqcoreError, DETAIL_STACK_BUDGET, PQCORE_UNSUPPORTED};

/// Declared stack budget for this build configuration (matches `_stack_budget`
/// or `_stack_size` in the platform linker script). Never below the floor.
pub const STACK_BUDGET_BYTES: usize = parse_decimal(env!("PQFW_STACK_BUDGET_BYTES"));

/// Normative floor (ADR 0008): no platform may declare less than 64 KiB.
pub const STACK_BUDGET_FLOOR_BYTES: usize = 65_536;

const _: () = assert!(STACK_BUDGET_BYTES >= STACK_BUDGET_FLOOR_BYTES);

/// Decimal parser for the build-script value (const context: no std).
const fn parse_decimal(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut value = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        value = value * 10 + (bytes[index] - b'0') as usize;
        index += 1;
    }
    value
}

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
// declared platform budget. See docs/ALGORITHM_DEMONSTRATION.md section 10.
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
// ML-DSA-44 keygen: RV32 120836 B, RV64 121160 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA44_KEYGEN: usize = 121728;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA44_KEYGEN: usize = 121408;
// ML-DSA-44 sign: RV32 190660 B, RV64 191048 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA44_SIGN: usize = 191616;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA44_SIGN: usize = 191232;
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
// ML-DSA-65 keygen: RV32 127188 B, RV64 127496 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA65_KEYGEN: usize = 128064;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA65_KEYGEN: usize = 127744;
// ML-DSA-65 sign: RV32 193924 B, RV64 194360 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA65_SIGN: usize = 194880;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA65_SIGN: usize = 194496;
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
// ML-DSA-87 keygen: RV32 131716 B, RV64 132056 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA87_KEYGEN: usize = 132608;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA87_KEYGEN: usize = 132288;
// ML-DSA-87 sign: RV32 197492 B, RV64 197976 B
#[cfg(target_arch = "riscv64")]
pub const MLDSA87_SIGN: usize = 198528;
#[cfg(not(target_arch = "riscv64"))]
pub const MLDSA87_SIGN: usize = 198016;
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
pub const SLHDSA128F_KEYGEN: usize = 8640;
#[cfg(not(target_arch = "riscv64"))]
pub const SLHDSA128F_KEYGEN: usize = 8000;
// SLH-DSA-128f sign: RV32 95016 B, RV64 95824 B
#[cfg(target_arch = "riscv64")]
pub const SLHDSA128F_SIGN: usize = 96384;
#[cfg(not(target_arch = "riscv64"))]
pub const SLHDSA128F_SIGN: usize = 95552;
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
// FN-DSA-512 keygen: RV32 294244 B, RV64 294816 B
#[cfg(target_arch = "riscv64")]
pub const FNDSA512_KEYGEN: usize = 295360;
#[cfg(not(target_arch = "riscv64"))]
pub const FNDSA512_KEYGEN: usize = 294784;
// FN-DSA-512 sign: RV32 179708 B, RV64 180248 B
#[cfg(target_arch = "riscv64")]
pub const FNDSA512_SIGN: usize = 180800;
#[cfg(not(target_arch = "riscv64"))]
pub const FNDSA512_SIGN: usize = 180224;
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
// FN-DSA-1024 keygen: RV32 302196 B, RV64 302768 B
#[cfg(target_arch = "riscv64")]
pub const FNDSA1024_KEYGEN: usize = 303296;
#[cfg(not(target_arch = "riscv64"))]
pub const FNDSA1024_KEYGEN: usize = 302720;
// FN-DSA-1024 sign: RV32 287868 B, RV64 288456 B
#[cfg(target_arch = "riscv64")]
pub const FNDSA1024_SIGN: usize = 289024;
#[cfg(not(target_arch = "riscv64"))]
pub const FNDSA1024_SIGN: usize = 288384;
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
pub const MLKEM512_KEYGEN: usize = 14528;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM512_KEYGEN: usize = 14016;
// ML-KEM-512 encaps: RV32 10276 B, RV64 10600 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM512_ENCAPS: usize = 11136;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM512_ENCAPS: usize = 10816;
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
pub const MLKEM768_KEYGEN: usize = 17600;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM768_KEYGEN: usize = 17088;
// ML-KEM-768 encaps: RV32 11300 B, RV64 11640 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM768_ENCAPS: usize = 12160;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM768_ENCAPS: usize = 11840;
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
pub const MLKEM1024_KEYGEN: usize = 20672;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM1024_KEYGEN: usize = 20160;
// ML-KEM-1024 encaps: RV32 12644 B, RV64 12984 B
#[cfg(target_arch = "riscv64")]
pub const MLKEM1024_ENCAPS: usize = 13504;
#[cfg(not(target_arch = "riscv64"))]
pub const MLKEM1024_ENCAPS: usize = 13184;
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
pub const HQC128_KEYGEN: usize = 102976;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC128_KEYGEN: usize = 102336;
// HQC-128 encaps: RV32 122060 B, RV64 122728 B
#[cfg(target_arch = "riscv64")]
pub const HQC128_ENCAPS: usize = 123264;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC128_ENCAPS: usize = 122624;
// HQC-128 decaps: RV32 159468 B, RV64 160120 B
#[cfg(target_arch = "riscv64")]
pub const HQC128_DECAPS: usize = 160640;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC128_DECAPS: usize = 160000;
// HQC-128 decaps (tampered): RV32 159468 B, RV64 160120 B
#[cfg(target_arch = "riscv64")]
pub const HQC128_DECAPS_TAMPERED: usize = 160640;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC128_DECAPS_TAMPERED: usize = 160000;
// HQC-192 keygen: RV32 106380 B, RV64 107080 B
#[cfg(target_arch = "riscv64")]
pub const HQC192_KEYGEN: usize = 107648;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC192_KEYGEN: usize = 106944;
// HQC-192 encaps: RV32 133500 B, RV64 134280 B
#[cfg(target_arch = "riscv64")]
pub const HQC192_ENCAPS: usize = 134848;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC192_ENCAPS: usize = 134016;
// HQC-192 decaps: RV32 164076 B, RV64 164776 B
#[cfg(target_arch = "riscv64")]
pub const HQC192_DECAPS: usize = 165312;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC192_DECAPS: usize = 164608;
// HQC-192 decaps (tampered): RV32 164076 B, RV64 164776 B
#[cfg(target_arch = "riscv64")]
pub const HQC192_DECAPS_TAMPERED: usize = 165312;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC192_DECAPS_TAMPERED: usize = 164608;
// HQC-256 keygen: RV32 111836 B, RV64 112536 B
#[cfg(target_arch = "riscv64")]
pub const HQC256_KEYGEN: usize = 113088;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC256_KEYGEN: usize = 112384;
// HQC-256 encaps: RV32 147116 B, RV64 147960 B
#[cfg(target_arch = "riscv64")]
pub const HQC256_ENCAPS: usize = 148480;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC256_ENCAPS: usize = 147648;
// HQC-256 decaps: RV32 169516 B, RV64 170216 B
#[cfg(target_arch = "riscv64")]
pub const HQC256_DECAPS: usize = 170752;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC256_DECAPS: usize = 170048;
// HQC-256 decaps (tampered): RV32 169516 B, RV64 170216 B
#[cfg(target_arch = "riscv64")]
pub const HQC256_DECAPS_TAMPERED: usize = 170752;
#[cfg(not(target_arch = "riscv64"))]
pub const HQC256_DECAPS_TAMPERED: usize = 170048;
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

/// Bytes available below the caller, capped by the declared platform budget.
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

// The largest measured operation (FN-DSA-1024 keygen) must be admitted by any
// platform that declares the qemu bring-up budget of ADR 0008 (320 KiB), with
// the guard's margin. This is compile-time evidence that the 320 KiB qemu
// images admit every measured operation, not just the ones the boot path calls.
const _: () = assert!(
    need::FNDSA1024_KEYGEN + STACK_MARGIN_BYTES <= 327_680,
    "the largest measured operation does not fit the 320 KiB qemu budget"
);
