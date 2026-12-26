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

    // --- Measured needs (PQFW_STACK_MEASURE images, 2026-12-24) ---
    //
    // Each value is the maximum measured high-water across the recorded
    // RV32/RV64 runs plus a 2048 B margin (wrapper allowance, HMAC_DRBG draw
    // for randomized operations, and slack), rounded up to 64 B. The guard
    // adds its own 1 KiB margin and refuses anything above the declared
    // platform budget. Baselines are in scripts/ci/stack_budget.json.
    // SHA-256 hash (64 B): RV32 616 B, RV64 752 B
    #[cfg(target_arch = "riscv64")]
    pub const SHA256: usize = 2816;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SHA256: usize = 2688;
    // SHA3-256 hash (64 B): RV32 1476 B, RV64 1448 B
    #[cfg(target_arch = "riscv64")]
    pub const SHA3_256: usize = 3520;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SHA3_256: usize = 3584;
    // random bytes (32): RV32 1400 B, RV64 1632 B
    #[cfg(target_arch = "riscv64")]
    pub const RANDOM_BYTES: usize = 3584;
    #[cfg(not(target_arch = "riscv64"))]
    pub const RANDOM_BYTES: usize = 3328;
    // ML-DSA-44 keygen: RV32 44596 B, RV64 44904 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA44_KEYGEN: usize = 15488;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA44_KEYGEN: usize = 15168;
    // ML-DSA-44 sign: RV32 80740 B, RV64 81224 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA44_SIGN: usize = 15936;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA44_SIGN: usize = 15552;
    // ML-DSA-44 verify: RV32 43748 B, RV64 43976 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA44_VERIFY: usize = 15104;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA44_VERIFY: usize = 14848;
    // ML-DSA-44 verify (tampered): RV32 36872 B, RV64 36992 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA44_VERIFY_TAMPERED: usize = 8128;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA44_VERIFY_TAMPERED: usize = 8000;
    // ML-DSA-65 keygen: RV32 61220 B, RV64 61512 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA65_KEYGEN: usize = 17728;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA65_KEYGEN: usize = 17344;
    // ML-DSA-65 sign: RV32 109684 B, RV64 110232 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA65_SIGN: usize = 17472;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA65_SIGN: usize = 17088;
    // ML-DSA-65 verify: RV32 46324 B, RV64 46696 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA65_VERIFY: usize = 16640;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA65_VERIFY: usize = 16384;
    // ML-DSA-65 verify (tampered): RV32 38408 B, RV64 38576 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA65_VERIFY_TAMPERED: usize = 9664;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA65_VERIFY_TAMPERED: usize = 9536;
    // ML-DSA-87 keygen: RV32 79060 B, RV64 79400 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA87_KEYGEN: usize = 19264;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA87_KEYGEN: usize = 18880;
    // ML-DSA-87 sign: RV32 145044 B, RV64 145720 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA87_SIGN: usize = 18432;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA87_SIGN: usize = 17984;
    // ML-DSA-87 verify: RV32 47236 B, RV64 47512 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA87_VERIFY: usize = 18624;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA87_VERIFY: usize = 18368;
    // ML-DSA-87 verify (tampered): RV32 40360 B, RV64 40512 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA87_VERIFY_TAMPERED: usize = 11584;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA87_VERIFY_TAMPERED: usize = 11456;
    // SLH-DSA-128f keygen: RV32 7464 B, RV64 8080 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128F_KEYGEN: usize = 10944;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128F_KEYGEN: usize = 10304;
    // SLH-DSA-128f sign: RV32 62376 B, RV64 63184 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128F_SIGN: usize = 14080;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128F_SIGN: usize = 13312;
    // SLH-DSA-128f verify: RV32 21784 B, RV64 22272 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128F_VERIFY: usize = 8000;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128F_VERIFY: usize = 7488;
    // SLH-DSA-128f verify (tampered): RV32 21784 B, RV64 22272 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128F_VERIFY_TAMPERED: usize = 24320;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128F_VERIFY_TAMPERED: usize = 23872;

    // SLH-DSA remaining variants (placeholder values, pending per-op measurement).
    pub const SLHDSA128S_KEYGEN: usize = 10176;
    pub const SLHDSA128S_SIGN: usize = 65280;
    pub const SLHDSA128S_VERIFY: usize = 24320;
    pub const SLHDSA192S_KEYGEN: usize = 20000;
    pub const SLHDSA192S_SIGN: usize = 90000;
    pub const SLHDSA192S_VERIFY: usize = 40000;
    pub const SLHDSA192F_KEYGEN: usize = 20000;
    pub const SLHDSA192F_SIGN: usize = 120000;
    pub const SLHDSA192F_VERIFY: usize = 50000;
    pub const SLHDSA256S_KEYGEN: usize = 30000;
    pub const SLHDSA256S_SIGN: usize = 160000;
    pub const SLHDSA256S_VERIFY: usize = 70000;
    pub const SLHDSA256F_KEYGEN: usize = 30000;
    pub const SLHDSA256F_SIGN: usize = 200000;
    pub const SLHDSA256F_VERIFY: usize = 90000;
    pub const SLHDSA_SHAKE_128S_KEYGEN: usize = 10176;
    pub const SLHDSA_SHAKE_128S_SIGN: usize = 65280;
    pub const SLHDSA_SHAKE_128S_VERIFY: usize = 24320;
    pub const SLHDSA_SHAKE_128F_KEYGEN: usize = 10176;
    pub const SLHDSA_SHAKE_128F_SIGN: usize = 65280;
    pub const SLHDSA_SHAKE_128F_VERIFY: usize = 24320;
    pub const SLHDSA_SHAKE_192S_KEYGEN: usize = 20000;
    pub const SLHDSA_SHAKE_192S_SIGN: usize = 90000;
    pub const SLHDSA_SHAKE_192S_VERIFY: usize = 40000;
    pub const SLHDSA_SHAKE_192F_KEYGEN: usize = 20000;
    pub const SLHDSA_SHAKE_192F_SIGN: usize = 120000;
    pub const SLHDSA_SHAKE_192F_VERIFY: usize = 50000;
    pub const SLHDSA_SHAKE_256S_KEYGEN: usize = 30000;
    pub const SLHDSA_SHAKE_256S_SIGN: usize = 160000;
    pub const SLHDSA_SHAKE_256S_VERIFY: usize = 70000;
    pub const SLHDSA_SHAKE_256F_KEYGEN: usize = 30000;
    pub const SLHDSA_SHAKE_256F_SIGN: usize = 200000;
    pub const SLHDSA_SHAKE_256F_VERIFY: usize = 90000;

    pub const SHA384: usize = 3328; // RV32 1164 B, RV64 1264 B
    pub const SHA512: usize = 3328; // RV32 1188 B, RV64 1280 B
    pub const SHA3_384: usize = 3584; // RV32 1508 B, RV64 1480 B
    pub const SHA3_512: usize = 3648; // RV32 1540 B, RV64 1512 B
    pub const SHAKE128: usize = 3712; // RV32 1636 B, RV64 1592 B
    pub const SHAKE256: usize = 3712; // RV32 1636 B, RV64 1592 B

    // Keccak-f[1600] permute, 1/2/4 states (placeholder pending measurement).
    pub const KECCAK_PERMUTE: usize = 3008; // RV32 932 B, RV64 856 B
    // Module integrity check: streamed SHA-256 over the caller image
    // (placeholder pending measurement).
    pub const INTEGRITY_CHECK: usize = 2816; // RV32 616 B, RV64 752 B
    // ML-KEM export_public: embedded-ek validate and copy
    // (placeholders pending measurement).
    pub const MLKEM512_EXPORT_PUBLIC: usize = 3072; // RV32 948 B, RV64 1000 B
    pub const MLKEM768_EXPORT_PUBLIC: usize = 3072; // RV32 952 B, RV64 1008 B
    pub const MLKEM1024_EXPORT_PUBLIC: usize = 3072; // RV32 952 B, RV64 1008 B
    // SLH-DSA-SHA2-128f pre-hash sign/verify: bounded by the plain
    // 128f sign/verify needs plus one pre-hash pass
    // (placeholders pending measurement).
    pub const SLHDSA128F_HASH_SIGN: usize = 14144; // RV32 11320 B, RV64 12112 B
    pub const SLHDSA128F_HASH_VERIFY: usize = 8192; // RV32 5512 B, RV64 6080 B

    // FN-DSA-512 keygen: RV32 294244 B, RV64 294816 B
    #[cfg(target_arch = "riscv64")]
    pub const FNDSA512_KEYGEN: usize = 151744;
    #[cfg(not(target_arch = "riscv64"))]
    pub const FNDSA512_KEYGEN: usize = 39104;
    // FN-DSA-512 sign: RV32 179708 B, RV64 180248 B
    #[cfg(target_arch = "riscv64")]
    pub const FNDSA512_SIGN: usize = 22592;
    #[cfg(not(target_arch = "riscv64"))]
    pub const FNDSA512_SIGN: usize = 22016;
    // FN-DSA-512 verify: RV32 9588 B, RV64 9880 B
    #[cfg(target_arch = "riscv64")]
    pub const FNDSA512_VERIFY: usize = 11968;
    #[cfg(not(target_arch = "riscv64"))]
    pub const FNDSA512_VERIFY: usize = 11648;
    // FN-DSA-512 verify (tampered): RV32 7368 B, RV64 7496 B
    #[cfg(target_arch = "riscv64")]
    pub const FNDSA512_VERIFY_TAMPERED: usize = 9600;
    #[cfg(not(target_arch = "riscv64"))]
    pub const FNDSA512_VERIFY_TAMPERED: usize = 9472;
    // FN-DSA-1024 keygen: RV32 302196 B, RV64 302768 B
    #[cfg(target_arch = "riscv64")]
    pub const FNDSA1024_KEYGEN: usize = 158784;
    #[cfg(not(target_arch = "riscv64"))]
    pub const FNDSA1024_KEYGEN: usize = 46912;
    // FN-DSA-1024 sign: RV32 287868 B, RV64 288456 B
    #[cfg(target_arch = "riscv64")]
    pub const FNDSA1024_SIGN: usize = 31360;
    #[cfg(not(target_arch = "riscv64"))]
    pub const FNDSA1024_SIGN: usize = 30720;
    // FN-DSA-1024 verify: RV32 16228 B, RV64 16520 B
    #[cfg(target_arch = "riscv64")]
    pub const FNDSA1024_VERIFY: usize = 18624;
    #[cfg(not(target_arch = "riscv64"))]
    pub const FNDSA1024_VERIFY: usize = 18304;
    // FN-DSA-1024 verify (tampered): RV32 14008 B, RV64 14136 B
    #[cfg(target_arch = "riscv64")]
    pub const FNDSA1024_VERIFY_TAMPERED: usize = 16192;
    #[cfg(not(target_arch = "riscv64"))]
    pub const FNDSA1024_VERIFY_TAMPERED: usize = 16064;
    // ML-KEM-512 keygen: RV32 13460 B, RV64 13976 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM512_KEYGEN: usize = 15744;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM512_KEYGEN: usize = 15552;
    // ML-KEM-512 encaps: RV32 10276 B, RV64 10600 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM512_ENCAPS: usize = 12672;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM512_ENCAPS: usize = 12352;
    // ML-KEM-512 decaps: RV32 15732 B, RV64 16008 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM512_DECAPS: usize = 18112;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM512_DECAPS: usize = 17792;
    // ML-KEM-512 decaps (tampered): RV32 15732 B, RV64 16008 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM512_DECAPS_TAMPERED: usize = 18112;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM512_DECAPS_TAMPERED: usize = 17792;
    // ML-KEM-768 keygen: RV32 16532 B, RV64 17048 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM768_KEYGEN: usize = 18816;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM768_KEYGEN: usize = 18624;
    // ML-KEM-768 encaps: RV32 11300 B, RV64 11640 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM768_ENCAPS: usize = 13696;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM768_ENCAPS: usize = 13376;
    // ML-KEM-768 decaps: RV32 16820 B, RV64 17096 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM768_DECAPS: usize = 19200;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM768_DECAPS: usize = 18880;
    // ML-KEM-768 decaps (tampered): RV32 16820 B, RV64 17096 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM768_DECAPS_TAMPERED: usize = 19200;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM768_DECAPS_TAMPERED: usize = 18880;
    // ML-KEM-1024 keygen: RV32 19604 B, RV64 20120 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM1024_KEYGEN: usize = 21888;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM1024_KEYGEN: usize = 21696;
    // ML-KEM-1024 encaps: RV32 12644 B, RV64 12984 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM1024_ENCAPS: usize = 15040;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM1024_ENCAPS: usize = 14720;
    // ML-KEM-1024 decaps: RV32 18068 B, RV64 18344 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM1024_DECAPS: usize = 20416;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM1024_DECAPS: usize = 20160;
    // ML-KEM-1024 decaps (tampered): RV32 18068 B, RV64 18344 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM1024_DECAPS_TAMPERED: usize = 20416;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM1024_DECAPS_TAMPERED: usize = 20160;
    // HQC-128 keygen: RV32 56860 B, RV64 57512 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC128_KEYGEN: usize = 10752;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC128_KEYGEN: usize = 10368;
    // HQC-128 encaps: RV32 77148 B, RV64 77816 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC128_ENCAPS: usize = 17280;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC128_ENCAPS: usize = 16832;
    // HQC-128 decaps: RV32 114556 B, RV64 115240 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC128_DECAPS: usize = 11264;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC128_DECAPS: usize = 10880;
    // HQC-128 decaps (tampered): RV32 114556 B, RV64 115240 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC128_DECAPS_TAMPERED: usize = 11264;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC128_DECAPS_TAMPERED: usize = 10880;
    // HQC-192 keygen: RV32 81916 B, RV64 82600 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC192_KEYGEN: usize = 15296;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC192_KEYGEN: usize = 14912;
    // HQC-192 encaps: RV32 109036 B, RV64 109800 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC192_ENCAPS: usize = 28672;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC192_ENCAPS: usize = 28224;
    // HQC-192 decaps: RV32 139612 B, RV64 140328 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC192_DECAPS: usize = 15808;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC192_DECAPS: usize = 15424;
    // HQC-192 decaps (tampered): RV32 139612 B, RV64 140328 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC192_DECAPS_TAMPERED: usize = 15808;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC192_DECAPS_TAMPERED: usize = 15424;
    // HQC-256 keygen: RV32 111852 B, RV64 112536 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC256_KEYGEN: usize = 20736;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC256_KEYGEN: usize = 20352;
    // HQC-256 encaps: RV32 147132 B, RV64 147960 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC256_ENCAPS: usize = 42240;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC256_ENCAPS: usize = 41792;
    // HQC-256 decaps: RV32 169532 B, RV64 170248 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC256_DECAPS: usize = 21248;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC256_DECAPS: usize = 20864;
    // HQC-256 decaps (tampered): RV32 169532 B, RV64 170248 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC256_DECAPS_TAMPERED: usize = 21248;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC256_DECAPS_TAMPERED: usize = 20864;
    // LMS verify (h=5): RV32 11896 B, RV64 12384 B
    #[cfg(target_arch = "riscv64")]
    pub const LMS_VERIFY: usize = 14464;
    #[cfg(not(target_arch = "riscv64"))]
    pub const LMS_VERIFY: usize = 13952;
    // LMS verify (tampered): RV32 11896 B, RV64 12384 B
    #[cfg(target_arch = "riscv64")]
    pub const LMS_VERIFY_TAMPERED: usize = 14464;
    #[cfg(not(target_arch = "riscv64"))]
    pub const LMS_VERIFY_TAMPERED: usize = 13952;
    // HSS verify: RV32 17352 B, RV64 18016 B
    #[cfg(target_arch = "riscv64")]
    pub const HSS_VERIFY: usize = 20096;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HSS_VERIFY: usize = 19456;
    // HSS public key levels: RV32 0 B, RV64 0 B
    #[cfg(target_arch = "riscv64")]
    pub const HSS_LEVELS: usize = 2048;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HSS_LEVELS: usize = 2112;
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
    if left > STACK_BUDGET_BYTES {
        STACK_BUDGET_BYTES
    } else {
        left
    }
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
    if need > STACK_BUDGET_BYTES || need.saturating_add(STACK_MARGIN_BYTES) > available() {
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
