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

    // --- Measured needs (PQFW_STACK_MEASURE images; baselines in
    // scripts/ci/stack_budget.json, refreshed 2026-12-27 and re-verified 2026-12-30) ---
    //
    // Each value is the maximum measured high-water across the recorded
    // RV32/RV64 runs plus a 2048 B margin (wrapper allowance, HMAC_DRBG draw
    // for randomized operations, and slack), rounded up to 64 B. The guard
    // adds its own 1 KiB margin and refuses anything above the declared
    // platform budget. The measured high-water is quoted in each comment.
    // --- Hash / XOF / utility ---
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
    // SHA-384 hash (64 B): RV32 1164 B, RV64 1264 B
    #[cfg(target_arch = "riscv64")]
    pub const SHA384: usize = 3328;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SHA384: usize = 3264;
    // SHA-512 hash (64 B): RV32 1180 B, RV64 1280 B
    #[cfg(target_arch = "riscv64")]
    pub const SHA512: usize = 3328;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SHA512: usize = 3264;
    // SHA3-384 hash (64 B): RV32 1508 B, RV64 1480 B
    pub const SHA3_384: usize = 3584;
    // SHA3-512 hash (64 B): RV32 1540 B, RV64 1512 B
    #[cfg(target_arch = "riscv64")]
    pub const SHA3_512: usize = 3584;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SHA3_512: usize = 3648;
    // SHAKE128 squeeze (64 B): RV32 1636 B, RV64 1592 B
    #[cfg(target_arch = "riscv64")]
    pub const SHAKE128: usize = 3648;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SHAKE128: usize = 3712;
    // SHAKE256 squeeze (64 B): RV32 1636 B, RV64 1592 B
    #[cfg(target_arch = "riscv64")]
    pub const SHAKE256: usize = 3648;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SHAKE256: usize = 3712;
    // random bytes (32): RV32 1272 B, RV64 1504 B
    #[cfg(target_arch = "riscv64")]
    pub const RANDOM_BYTES: usize = 3584;
    #[cfg(not(target_arch = "riscv64"))]
    pub const RANDOM_BYTES: usize = 3328;
    // Keccak permute (1 state): RV32 932 B, RV64 856 B
    #[cfg(target_arch = "riscv64")]
    pub const KECCAK_PERMUTE: usize = 2944;
    #[cfg(not(target_arch = "riscv64"))]
    pub const KECCAK_PERMUTE: usize = 3008;
    // integrity check (64 B image): RV32 616 B, RV64 752 B
    #[cfg(target_arch = "riscv64")]
    pub const INTEGRITY_CHECK: usize = 2816;
    #[cfg(not(target_arch = "riscv64"))]
    pub const INTEGRITY_CHECK: usize = 2688;

    // --- ML-DSA ---
    // ML-DSA-44 keygen: RV32 13092 B, RV64 13432 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA44_KEYGEN: usize = 15488;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA44_KEYGEN: usize = 15168;
    // ML-DSA-44 sign: RV32 13492 B, RV64 13848 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA44_SIGN: usize = 15936;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA44_SIGN: usize = 15552;
    // ML-DSA-44 verify: RV32 12804 B, RV64 13032 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA44_VERIFY: usize = 15104;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA44_VERIFY: usize = 14912;
    // ML-DSA-44 verify (tampered): RV32 5936 B, RV64 6040 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA44_VERIFY_TAMPERED: usize = 8128;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA44_VERIFY_TAMPERED: usize = 8000;
    // ML-DSA-65 keygen: RV32 15252 B, RV64 15624 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA65_KEYGEN: usize = 17728;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA65_KEYGEN: usize = 17344;
    // ML-DSA-65 sign: RV32 14996 B, RV64 15400 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA65_SIGN: usize = 17472;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA65_SIGN: usize = 17088;
    // ML-DSA-65 verify: RV32 15380 B, RV64 15704 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA65_VERIFY: usize = 17792;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA65_VERIFY: usize = 17472;
    // ML-DSA-65 verify (tampered): RV32 7456 B, RV64 7576 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA65_VERIFY_TAMPERED: usize = 9664;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA65_VERIFY_TAMPERED: usize = 9536;
    // ML-DSA-87 keygen: RV32 16772 B, RV64 17192 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA87_KEYGEN: usize = 19264;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA87_KEYGEN: usize = 18880;
    // ML-DSA-87 sign: RV32 15876 B, RV64 16312 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA87_SIGN: usize = 18368;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA87_SIGN: usize = 17984;
    // ML-DSA-87 verify: RV32 16276 B, RV64 16520 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA87_VERIFY: usize = 18624;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA87_VERIFY: usize = 18368;
    // ML-DSA-87 verify (tampered): RV32 9408 B, RV64 9528 B
    #[cfg(target_arch = "riscv64")]
    pub const MLDSA87_VERIFY_TAMPERED: usize = 11584;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLDSA87_VERIFY_TAMPERED: usize = 11456;

    // --- SLH-DSA-SHA2 ---
    // SLH-DSA-SHA2-128f keygen: RV32 8232 B, RV64 8848 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128F_KEYGEN: usize = 10944;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128F_KEYGEN: usize = 10304;
    // SLH-DSA-SHA2-128f sign: RV32 11224 B, RV64 12032 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128F_SIGN: usize = 14080;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128F_SIGN: usize = 13312;
    // SLH-DSA-SHA2-128f verify: RV32 5400 B, RV64 5936 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128F_VERIFY: usize = 8000;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128F_VERIFY: usize = 7488;
    // SLH-DSA-SHA2-128s keygen: RV32 9480 B, RV64 10288 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128S_KEYGEN: usize = 12352;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128S_KEYGEN: usize = 11584;
    // SLH-DSA-SHA2-128s sign: RV32 12456 B, RV64 13440 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128S_SIGN: usize = 15488;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128S_SIGN: usize = 14528;
    // SLH-DSA-SHA2-128s verify: RV32 5416 B, RV64 5968 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128S_VERIFY: usize = 8064;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128S_VERIFY: usize = 7488;
    // SLH-DSA-SHA2-192s keygen: RV32 10300 B, RV64 10960 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA192S_KEYGEN: usize = 13056;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA192S_KEYGEN: usize = 12352;
    // SLH-DSA-SHA2-192s sign: RV32 12824 B, RV64 13648 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA192S_SIGN: usize = 15744;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA192S_SIGN: usize = 14912;
    // SLH-DSA-SHA2-192s verify: RV32 5736 B, RV64 6160 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA192S_VERIFY: usize = 8256;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA192S_VERIFY: usize = 7808;
    // SLH-DSA-SHA2-192f keygen: RV32 9052 B, RV64 9520 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA192F_KEYGEN: usize = 11584;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA192F_KEYGEN: usize = 11136;
    // SLH-DSA-SHA2-192f sign: RV32 11592 B, RV64 12256 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA192F_SIGN: usize = 14336;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA192F_SIGN: usize = 13696;
    // SLH-DSA-SHA2-192f verify: RV32 5720 B, RV64 6144 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA192F_VERIFY: usize = 8192;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA192F_VERIFY: usize = 7808;
    // SLH-DSA-SHA2-256s keygen: RV32 10108 B, RV64 10608 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA256S_KEYGEN: usize = 12672;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA256S_KEYGEN: usize = 12160;
    // SLH-DSA-SHA2-256s sign: RV32 12680 B, RV64 13472 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA256S_SIGN: usize = 15552;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA256S_SIGN: usize = 14784;
    // SLH-DSA-SHA2-256s verify: RV32 5752 B, RV64 6192 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA256S_VERIFY: usize = 8256;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA256S_VERIFY: usize = 7808;
    // SLH-DSA-SHA2-256f keygen: RV32 9276 B, RV64 9648 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA256F_KEYGEN: usize = 11712;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA256F_KEYGEN: usize = 11328;
    // SLH-DSA-SHA2-256f sign: RV32 11848 B, RV64 12544 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA256F_SIGN: usize = 14592;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA256F_SIGN: usize = 13952;
    // SLH-DSA-SHA2-256f verify: RV32 5720 B, RV64 6160 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA256F_VERIFY: usize = 8256;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA256F_VERIFY: usize = 7808;
    // SLH-DSA-SHA2-128f verify (tampered): RV32 5400 B, RV64 5936 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128F_VERIFY_TAMPERED: usize = 8000;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128F_VERIFY_TAMPERED: usize = 7488;
    // SLH-DSA-SHA2-128f hash_sign: RV32 11320 B, RV64 12112 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128F_HASH_SIGN: usize = 14208;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128F_HASH_SIGN: usize = 13376;
    // SLH-DSA-SHA2-128f hash_verify: RV32 5512 B, RV64 6080 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA128F_HASH_VERIFY: usize = 8128;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA128F_HASH_VERIFY: usize = 7616;

    // --- SLH-DSA-SHAKE ---
    // SLH-DSA-SHAKE-128s keygen: RV32 10148 B, RV64 10728 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_128S_KEYGEN: usize = 12800;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_128S_KEYGEN: usize = 12224;
    // SLH-DSA-SHAKE-128s sign: RV32 13108 B, RV64 13864 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_128S_SIGN: usize = 15936;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_128S_SIGN: usize = 15168;
    // SLH-DSA-SHAKE-128s verify: RV32 6068 B, RV64 6392 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_128S_VERIFY: usize = 8448;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_128S_VERIFY: usize = 8128;
    // SLH-DSA-SHAKE-128f keygen: RV32 8900 B, RV64 9288 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_128F_KEYGEN: usize = 11392;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_128F_KEYGEN: usize = 11008;
    // SLH-DSA-SHAKE-128f sign: RV32 11876 B, RV64 12440 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_128F_SIGN: usize = 14528;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_128F_SIGN: usize = 13952;
    // SLH-DSA-SHAKE-128f verify: RV32 6068 B, RV64 6392 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_128F_VERIFY: usize = 8448;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_128F_VERIFY: usize = 8128;
    // SLH-DSA-SHAKE-192f keygen: RV32 9108 B, RV64 9544 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_192F_KEYGEN: usize = 11648;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_192F_KEYGEN: usize = 11200;
    // SLH-DSA-SHAKE-192f sign: RV32 11924 B, RV64 12472 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_192F_SIGN: usize = 14528;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_192F_SIGN: usize = 14016;
    // SLH-DSA-SHAKE-192f verify: RV32 6052 B, RV64 6360 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_192F_VERIFY: usize = 8448;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_192F_VERIFY: usize = 8128;
    // SLH-DSA-SHAKE-192s keygen: RV32 10356 B, RV64 10984 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_192S_KEYGEN: usize = 13056;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_192S_KEYGEN: usize = 12416;
    // SLH-DSA-SHAKE-192s sign: RV32 13156 B, RV64 13864 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_192S_SIGN: usize = 15936;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_192S_SIGN: usize = 15232;
    // SLH-DSA-SHAKE-192s verify: RV32 6068 B, RV64 6376 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_192S_VERIFY: usize = 8448;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_192S_VERIFY: usize = 8128;
    // SLH-DSA-SHAKE-256s keygen: RV32 10164 B, RV64 10632 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_256S_KEYGEN: usize = 12736;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_256S_KEYGEN: usize = 12224;
    // SLH-DSA-SHAKE-256s sign: RV32 13012 B, RV64 13688 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_256S_SIGN: usize = 15744;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_256S_SIGN: usize = 15104;
    // SLH-DSA-SHAKE-256s verify: RV32 6084 B, RV64 6408 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_256S_VERIFY: usize = 8512;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_256S_VERIFY: usize = 8192;
    // SLH-DSA-SHAKE-256f keygen: RV32 9332 B, RV64 9672 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_256F_KEYGEN: usize = 11776;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_256F_KEYGEN: usize = 11392;
    // SLH-DSA-SHAKE-256f sign: RV32 12180 B, RV64 12760 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_256F_SIGN: usize = 14848;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_256F_SIGN: usize = 14272;
    // SLH-DSA-SHAKE-256f verify: RV32 6052 B, RV64 6376 B
    #[cfg(target_arch = "riscv64")]
    pub const SLHDSA_SHAKE_256F_VERIFY: usize = 8448;
    #[cfg(not(target_arch = "riscv64"))]
    pub const SLHDSA_SHAKE_256F_VERIFY: usize = 8128;

    // --- FN-DSA ---
    // FN-DSA-512 keygen: RV32 20356 B, RV64 20928 B
    #[cfg(target_arch = "riscv64")]
    pub const FNDSA512_KEYGEN: usize = 22976;
    #[cfg(not(target_arch = "riscv64"))]
    pub const FNDSA512_KEYGEN: usize = 22464;
    // FN-DSA-512 sign: RV32 19964 B, RV64 18536 B
    #[cfg(target_arch = "riscv64")]
    pub const FNDSA512_SIGN: usize = 20608;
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
    // FN-DSA-1024 keygen: RV32 28148 B, RV64 28720 B
    #[cfg(target_arch = "riscv64")]
    pub const FNDSA1024_KEYGEN: usize = 30784;
    #[cfg(not(target_arch = "riscv64"))]
    pub const FNDSA1024_KEYGEN: usize = 30208;
    // FN-DSA-1024 sign: RV32 29180 B, RV64 26168 B
    #[cfg(target_arch = "riscv64")]
    pub const FNDSA1024_SIGN: usize = 28224;
    #[cfg(not(target_arch = "riscv64"))]
    pub const FNDSA1024_SIGN: usize = 31232;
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

    // --- ML-KEM ---
    // ML-KEM-512 keygen: RV32 8692 B, RV64 8920 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM512_KEYGEN: usize = 11008;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM512_KEYGEN: usize = 10752;
    // ML-KEM-512 encaps: RV32 5620 B, RV64 6040 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM512_ENCAPS: usize = 8128;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM512_ENCAPS: usize = 7680;
    // ML-KEM-512 decaps: RV32 5620 B, RV64 5912 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM512_DECAPS: usize = 8000;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM512_DECAPS: usize = 7680;
    // ML-KEM-512 decaps (tampered): RV32 5620 B, RV64 5912 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM512_DECAPS_TAMPERED: usize = 8000;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM512_DECAPS_TAMPERED: usize = 7680;
    // ML-KEM-512 export_public: RV32 948 B, RV64 1000 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM512_EXPORT_PUBLIC: usize = 3072;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM512_EXPORT_PUBLIC: usize = 3008;
    // ML-KEM-768 keygen: RV32 11764 B, RV64 11992 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM768_KEYGEN: usize = 14080;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM768_KEYGEN: usize = 13824;
    // ML-KEM-768 encaps: RV32 6644 B, RV64 7080 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM768_ENCAPS: usize = 9152;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM768_ENCAPS: usize = 8704;
    // ML-KEM-768 decaps: RV32 6708 B, RV64 7016 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM768_DECAPS: usize = 9088;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM768_DECAPS: usize = 8768;
    // ML-KEM-768 decaps (tampered): RV32 6708 B, RV64 7016 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM768_DECAPS_TAMPERED: usize = 9088;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM768_DECAPS_TAMPERED: usize = 8768;
    // ML-KEM-768 export_public: RV32 952 B, RV64 1008 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM768_EXPORT_PUBLIC: usize = 3072;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM768_EXPORT_PUBLIC: usize = 3008;
    // ML-KEM-1024 keygen: RV32 14836 B, RV64 15080 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM1024_KEYGEN: usize = 17152;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM1024_KEYGEN: usize = 16896;
    // ML-KEM-1024 encaps: RV32 7988 B, RV64 8424 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM1024_ENCAPS: usize = 10496;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM1024_ENCAPS: usize = 10048;
    // ML-KEM-1024 decaps: RV32 7956 B, RV64 8264 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM1024_DECAPS: usize = 10368;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM1024_DECAPS: usize = 10048;
    // ML-KEM-1024 decaps (tampered): RV32 7956 B, RV64 8264 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM1024_DECAPS_TAMPERED: usize = 10368;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM1024_DECAPS_TAMPERED: usize = 10048;
    // ML-KEM-1024 export_public: RV32 952 B, RV64 1008 B
    #[cfg(target_arch = "riscv64")]
    pub const MLKEM1024_EXPORT_PUBLIC: usize = 3072;
    #[cfg(not(target_arch = "riscv64"))]
    pub const MLKEM1024_EXPORT_PUBLIC: usize = 3008;

    // --- HQC ---
    // HQC-128 keygen: RV32 8340 B, RV64 8680 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC128_KEYGEN: usize = 10752;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC128_KEYGEN: usize = 10432;
    // HQC-128 encaps: RV32 14868 B, RV64 15336 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC128_ENCAPS: usize = 17408;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC128_ENCAPS: usize = 16960;
    // HQC-128 decaps: RV32 8900 B, RV64 9320 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC128_DECAPS: usize = 11392;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC128_DECAPS: usize = 11008;
    // HQC-128 decaps (tampered): RV32 8900 B, RV64 9320 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC128_DECAPS_TAMPERED: usize = 11392;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC128_DECAPS_TAMPERED: usize = 11008;
    // HQC-192 keygen: RV32 12884 B, RV64 13224 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC192_KEYGEN: usize = 15296;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC192_KEYGEN: usize = 14976;
    // HQC-192 encaps: RV32 26228 B, RV64 26712 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC192_ENCAPS: usize = 28800;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC192_ENCAPS: usize = 28288;
    // HQC-192 decaps: RV32 13444 B, RV64 13864 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC192_DECAPS: usize = 15936;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC192_DECAPS: usize = 15552;
    // HQC-192 decaps (tampered): RV32 13444 B, RV64 13864 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC192_DECAPS_TAMPERED: usize = 15936;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC192_DECAPS_TAMPERED: usize = 15552;
    // HQC-256 keygen: RV32 18324 B, RV64 18664 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC256_KEYGEN: usize = 20736;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC256_KEYGEN: usize = 20416;
    // HQC-256 encaps: RV32 39844 B, RV64 40312 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC256_ENCAPS: usize = 42368;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC256_ENCAPS: usize = 41920;
    // HQC-256 decaps: RV32 18900 B, RV64 19304 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC256_DECAPS: usize = 21376;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC256_DECAPS: usize = 20992;
    // HQC-256 decaps (tampered): RV32 18900 B, RV64 19304 B
    #[cfg(target_arch = "riscv64")]
    pub const HQC256_DECAPS_TAMPERED: usize = 21376;
    #[cfg(not(target_arch = "riscv64"))]
    pub const HQC256_DECAPS_TAMPERED: usize = 20992;

    // --- LMS / HSS ---
    // LMS verify (h=10 boot vector; guard also covers the h=5 bring-up set): RV32 17272 B, RV64 17872 B
    #[cfg(target_arch = "riscv64")]
    pub const LMS_VERIFY: usize = 19968;
    #[cfg(not(target_arch = "riscv64"))]
    pub const LMS_VERIFY: usize = 19328;
    // LMS verify (tampered, h=5 bring-up): RV32 11896 B, RV64 12384 B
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
    pub const HSS_LEVELS: usize = 2048;
}

/// The stack pointer at the call site.
#[cfg(not(test))]
fn stack_pointer() -> usize {
    let sp: usize;
    // SAFETY: reading the stack pointer has no side effects.
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    unsafe {
        core::arch::asm!("mv {}, sp", out(reg) sp)
    };
    #[cfg(target_arch = "arm")]
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp)
    };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp)
    };
    #[cfg(target_arch = "s390x")]
    unsafe {
        core::arch::asm!("lgr {}, %r15", out(reg) sp)
    };
    #[cfg(not(any(
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "s390x"
    )))]
    compile_error!("unsupported target arch for stack_pointer");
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

// The largest measured operation (HQC-256 encaps) must be admitted by the
// 64 KiB stack floor/budget (ADR 0008), with the guard's margin. This is
// compile-time evidence that every measured shim operation fits the locked
// 64 KiB budget on both RV32 and RV64.
const _: () = assert!(
    need::HQC256_ENCAPS + STACK_MARGIN_BYTES <= STACK_BUDGET_FLOOR_BYTES,
    "the largest measured operation does not fit the 64 KiB stack budget"
);
