//! Algorithm entry points and the PQCore C ABI exports bound by the firmware
//! engine table.
//!
//! Every export follows the same rules as the authoritative `pqcore-ffi`:
//!
//! - it refuses, with a typed `PQCORE_UNSUPPORTED` error, when the operation's
//!   known stack need cannot fit the declared platform budget (see [`crate::stack`]);
//! - buffer descriptors are validated exactly like `pqcore-ffi` (`reserved`
//!   must be zero, lengths must be exact, null pointers are rejected with
//!   `DETAIL_NULL_POINTER`) so probing errors cannot distinguish the shim
//!   from the real module;
//! - secret inputs are copied into `SecretBytes`, which zeroizes on drop, and
//!   every buffer holding seed material is zeroized on success and failure;
//! - outputs are written only after the service succeeds and are zeroized on
//!   every failure path;
//! - the service indicator is always "non-approved" because the shim performs
//!   no module lifecycle, self-tests or validation;
//! - error details are PQCore's numeric codes, never key material.
//!
//! FN-DSA and HQC are authoritative ABI exports (`pqcore_fndsa*`, `pqcore_hqc*`)
//! in pqcore v1; they are experimental algorithms and are never described as
//! approved. The extra SHA-384/512 and SHA3-384/512 hashes have no
//! authoritative ABI entry, so they are exported as `pqfw_shim_*` shim
//! extensions.

use pqcore_fndsa::{
    FnDsa1024, FnDsa1024PublicKey, FnDsa1024Signature, FnDsa512, FnDsa512PublicKey,
    FnDsa512Signature,
};
use pqcore_hash::{
    keccak_f1600, Sha256, Sha384, Sha3_256, Sha3_384, Sha3_512, Sha512, Shake128, Shake256,
};
use pqcore_hqc::{
    Hqc128, Hqc128Ciphertext, Hqc128EncapsulationKey, Hqc192, Hqc192Ciphertext,
    Hqc192EncapsulationKey, Hqc256, Hqc256Ciphertext, Hqc256EncapsulationKey,
};
use pqcore_lms::hss;
use pqcore_mldsa::{
    MlDsa44, MlDsa44PublicKey, MlDsa44Signature, MlDsa65, MlDsa65PublicKey, MlDsa65Signature,
    MlDsa87, MlDsa87PublicKey, MlDsa87Signature,
};
use pqcore_mlkem::{
    MlKem1024, MlKem1024Ciphertext, MlKem1024EncapsulationKey, MlKem512, MlKem512Ciphertext,
    MlKem512EncapsulationKey, MlKem768, MlKem768Ciphertext, MlKem768EncapsulationKey,
};
use pqcore_secret::{zeroize_volatile, SecretBytes};
use pqcore_slhdsa::{
    PortableSlhDsaKernel, PreHash, SignWorkspace, SlhDsaSha2_128f, SlhDsaSha2_128s,
    SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f, SlhDsaSha2_256s, SlhDsaShake128f,
    SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s,
};
use pqcore_types::traits::{Rbg, Signature};
use pqcore_types::ParameterSet;

use crate::abi::{
    input, input_buffer, input_buffer_any, map_error, output, output_buffer, set_service,
    write_out, PqcoreBuffer, PqcoreConstBuffer, PqcoreError, PqcoreServiceOutput,
    DETAIL_BUFFER_LENGTH, DETAIL_NULL_POINTER, DETAIL_PREHASH, PQCORE_INTEGRITY_FAILED,
    PQCORE_INTERNAL,
};
use crate::rng::{zeroize_state, DrbgRbg};
use crate::stack::{guard, need};
use crate::workspace::{lease_slh_sign, workspace_busy};

// ---------------------------------------------------------------------------
// Hashes.
// ---------------------------------------------------------------------------

pub fn sha256_impl(data: &[u8], out: &mut [u8]) -> Result<u32, PqcoreError> {
    let mut hasher = Sha256::new();
    hasher.update(data).map_err(map_error)?;
    let digest = hasher.digest().map_err(map_error)?;
    write_out(out, &digest)
}

pub fn sha3_256_impl(data: &[u8], out: &mut [u8]) -> Result<u32, PqcoreError> {
    let mut hasher = Sha3_256::new().map_err(map_error)?;
    hasher.update(data).map_err(map_error)?;
    let digest = hasher.digest().map_err(map_error)?;
    write_out(out, &digest)
}

pub fn sha384_impl(data: &[u8], out: &mut [u8]) -> Result<u32, PqcoreError> {
    let mut hasher = Sha384::new();
    hasher.update(data).map_err(map_error)?;
    let digest = hasher.digest().map_err(map_error)?;
    write_out(out, &digest)
}
pub fn sha512_impl(data: &[u8], out: &mut [u8]) -> Result<u32, PqcoreError> {
    let mut hasher = Sha512::new();
    hasher.update(data).map_err(map_error)?;
    let digest = hasher.digest().map_err(map_error)?;
    write_out(out, &digest)
}
pub fn sha3_384_impl(data: &[u8], out: &mut [u8]) -> Result<u32, PqcoreError> {
    let mut hasher = Sha3_384::new().map_err(map_error)?;
    hasher.update(data).map_err(map_error)?;
    let digest = hasher.digest().map_err(map_error)?;
    write_out(out, &digest)
}
pub fn sha3_512_impl(data: &[u8], out: &mut [u8]) -> Result<u32, PqcoreError> {
    let mut hasher = Sha3_512::new().map_err(map_error)?;
    hasher.update(data).map_err(map_error)?;
    let digest = hasher.digest().map_err(map_error)?;
    write_out(out, &digest)
}

/// Shared body of the fixed-length hash C entry points, mirroring the
/// authoritative `pqcore_module_sha256` / `pqcore_module_sha3_256`:
/// `digest_out` or `service_out` null is `INVALID_ARGUMENT`, the input helper
/// accepts a zero length only with a null pointer, and the digest is written
/// only after the hash succeeds.
///
/// # Safety
///
/// `data` must be valid for `len` reads and `digest_out` for `digest_len`
/// writes.
unsafe fn hash_export(
    data: *const u8,
    len: u32,
    digest_out: *mut u8,
    digest_len: usize,
    service_out: *mut PqcoreServiceOutput,
    stack_need: usize,
    hash: fn(&[u8], &mut [u8]) -> Result<u32, PqcoreError>,
) -> PqcoreError {
    if digest_out.is_null() || service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let length = match usize::try_from(len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    if let Err(error) = guard(stack_need) {
        return error;
    }
    // SAFETY: the caller guarantees `data` validity; the helper checks null.
    let message = match unsafe { input(data, length) } {
        Ok(message) => message,
        Err(error) => return error,
    };
    // SAFETY: `digest_out` is non-null and the contract guarantees
    // `digest_len` writable bytes.
    let digest = unsafe { core::slice::from_raw_parts_mut(digest_out, digest_len) };
    match hash(message, digest) {
        Ok(written) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { set_service(service_out, written) };
            PqcoreError::OK
        }
        Err(error) => error,
    }
}

/// `pqcore_module_sha256`.
///
/// # Safety
///
/// Standard C ABI pointer contract.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_sha256(
    _handle: u64,
    data: *const u8,
    len: u32,
    digest_out: *mut u8,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded contract.
    unsafe {
        hash_export(
            data,
            len,
            digest_out,
            32,
            service_out,
            need::SHA256,
            sha256_impl,
        )
    }
}

/// `pqcore_module_sha3_256`.
///
/// # Safety
///
/// Standard C ABI pointer contract.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_sha3_256(
    _handle: u64,
    data: *const u8,
    len: u32,
    digest_out: *mut u8,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded contract.
    unsafe {
        hash_export(
            data,
            len,
            digest_out,
            32,
            service_out,
            need::SHA3_256,
            sha3_256_impl,
        )
    }
}

/// `pqfw_shim_sha384`: shim-only extension (no authoritative ABI entry).
#[no_mangle]
pub unsafe extern "C" fn pqfw_shim_sha384(
    _handle: u64,
    data: *const u8,
    len: u32,
    digest_out: *mut u8,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded contract.
    unsafe {
        hash_export(
            data,
            len,
            digest_out,
            48,
            service_out,
            need::SHA384,
            sha384_impl,
        )
    }
}
/// `pqfw_shim_sha512`: shim-only extension (no authoritative ABI entry).
#[no_mangle]
pub unsafe extern "C" fn pqfw_shim_sha512(
    _handle: u64,
    data: *const u8,
    len: u32,
    digest_out: *mut u8,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded contract.
    unsafe {
        hash_export(
            data,
            len,
            digest_out,
            64,
            service_out,
            need::SHA512,
            sha512_impl,
        )
    }
}
/// `pqfw_shim_sha3_384`: shim-only extension (no authoritative ABI entry).
#[no_mangle]
pub unsafe extern "C" fn pqfw_shim_sha3_384(
    _handle: u64,
    data: *const u8,
    len: u32,
    digest_out: *mut u8,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded contract.
    unsafe {
        hash_export(
            data,
            len,
            digest_out,
            48,
            service_out,
            need::SHA3_384,
            sha3_384_impl,
        )
    }
}
/// `pqfw_shim_sha3_512`: shim-only extension (no authoritative ABI entry).
#[no_mangle]
pub unsafe extern "C" fn pqfw_shim_sha3_512(
    _handle: u64,
    data: *const u8,
    len: u32,
    digest_out: *mut u8,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded contract.
    unsafe {
        hash_export(
            data,
            len,
            digest_out,
            64,
            service_out,
            need::SHA3_512,
            sha3_512_impl,
        )
    }
}

pub fn shake128_impl(message: &[u8], out: &mut [u8]) -> Result<(), PqcoreError> {
    let mut xof = Shake128::new().map_err(map_error)?;
    xof.update(message)
        .map_err(|_| PqcoreError::new(PQCORE_INTERNAL, 1))?;
    xof.squeeze(out)
        .map_err(|_| PqcoreError::new(PQCORE_INTERNAL, 2))?;
    Ok(())
}

pub fn shake256_impl(message: &[u8], out: &mut [u8]) -> Result<(), PqcoreError> {
    let mut xof = Shake256::new().map_err(map_error)?;
    xof.update(message)
        .map_err(|_| PqcoreError::new(PQCORE_INTERNAL, 1))?;
    xof.squeeze(out)
        .map_err(|_| PqcoreError::new(PQCORE_INTERNAL, 2))?;
    Ok(())
}

/// Shared body of the SHAKE XOF entry points, mirroring the authoritative
/// `pqcore_module_shake128` / `pqcore_module_shake256`: a null output or
/// service pointer is `INVALID_ARGUMENT`, the output helper rejects a zero
/// length and a null pointer, update/squeeze failures are `PQCORE_INTERNAL`,
/// the output is zeroized on any post-validation failure, and success
/// reports `written = out_len`.
///
/// # Safety
///
/// `data` must be valid for `len` reads and `out` for `out_len` writes.
unsafe fn shake_export(
    data: *const u8,
    len: u32,
    out: *mut u8,
    out_len: u32,
    service_out: *mut PqcoreServiceOutput,
    stack_need: usize,
    squeeze: fn(&[u8], &mut [u8]) -> Result<(), PqcoreError>,
) -> PqcoreError {
    if out.is_null() || service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let in_len = match usize::try_from(len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    let out_len_usize = match usize::try_from(out_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    if let Err(error) = guard(stack_need) {
        return error;
    }
    // SAFETY: the caller guarantees `data` validity; the helper checks null.
    let message = match unsafe { input(data, in_len) } {
        Ok(message) => message,
        Err(error) => return error,
    };
    // SAFETY: the caller guarantees `out` validity; the helper rejects a
    // zero length and a null pointer.
    let out_slice = match unsafe { output(out, out_len_usize) } {
        Ok(out_slice) => out_slice,
        Err(error) => return error,
    };
    match squeeze(message, out_slice) {
        Ok(()) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { set_service(service_out, out_len) };
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(out_slice);
            error
        }
    }
}

/// `pqcore_module_shake128`.
///
/// # Safety
///
/// Standard C ABI pointer contract.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_shake128(
    _handle: u64,
    data: *const u8,
    len: u32,
    out: *mut u8,
    out_len: u32,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded contract.
    unsafe {
        shake_export(
            data,
            len,
            out,
            out_len,
            service_out,
            need::SHAKE128,
            shake128_impl,
        )
    }
}

/// `pqcore_module_shake256`.
///
/// # Safety
///
/// Standard C ABI pointer contract.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_shake256(
    _handle: u64,
    data: *const u8,
    len: u32,
    out: *mut u8,
    out_len: u32,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded contract.
    unsafe {
        shake_export(
            data,
            len,
            out,
            out_len,
            service_out,
            need::SHAKE256,
            shake256_impl,
        )
    }
}

/// `pqcore_module_keccak_permute`: applies Keccak-f[1600] to 1, 2 or 4
/// 25-word states in place, mirroring the authoritative entry point.
///
/// # Safety
///
/// `states` must point to `state_count * 25` contiguous `u64` values, be
/// 8-byte aligned, and be valid for reads and writes for the duration of the
/// call; `service_out` must be valid for one write.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_keccak_permute(
    _handle: u64,
    states: *mut u64,
    state_count: u32,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let count = match state_count {
        1 => 1_usize,
        2 => 2_usize,
        4 => 4_usize,
        _ => return PqcoreError::invalid_argument(DETAIL_BUFFER_LENGTH),
    };
    if states.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    if states.align_offset(core::mem::align_of::<u64>()) != 0 {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    if let Err(error) = guard(need::KECCAK_PERMUTE) {
        return error;
    }
    let words = match count.checked_mul(25) {
        Some(words) => words,
        None => return PqcoreError::invalid_argument(DETAIL_BUFFER_LENGTH),
    };
    // SAFETY: the caller guarantees `states` points to `count * 25` u64
    // values, valid for the duration of the call.
    let slice = unsafe { core::slice::from_raw_parts_mut(states, words) };
    // The states are permuted through a local copy, exactly like the
    // authoritative wrapper: the caller buffer is touched twice (in, out)
    // and never held across the permutation.
    let mut local: [[u64; 25]; 4] = [[0_u64; 25]; 4];
    for (index, state) in local.iter_mut().take(count).enumerate() {
        if let Some(source) = slice.get(index * 25..index * 25 + 25) {
            state.copy_from_slice(source);
        } else {
            return PqcoreError::invalid_argument(DETAIL_BUFFER_LENGTH);
        }
    }
    for state in local.iter_mut().take(count) {
        keccak_f1600(state);
    }
    for (index, state) in local.iter().take(count).enumerate() {
        if let Some(target) = slice.get_mut(index * 25..index * 25 + 25) {
            target.copy_from_slice(state);
        } else {
            return PqcoreError::invalid_argument(DETAIL_BUFFER_LENGTH);
        }
    }
    // SAFETY: `service_out` is non-null and valid for one write.
    unsafe { set_service(service_out, 0) };
    PqcoreError::OK
}

// ---------------------------------------------------------------------------
// Module lifecycle (minimal, bring-up only).
// ---------------------------------------------------------------------------

/// `pqcore_abi_version`.
#[no_mangle]
pub extern "C" fn pqcore_abi_version() -> u32 {
    1
}

/// `pqcore_module_create`: one fixed handle; the shim has no per-module state.
///
/// # Safety
///
/// `out` must be valid for one write.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_create(out: *mut u64) -> PqcoreError {
    if out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: `out` is non-null and valid for one write.
    unsafe { *out = 1 };
    PqcoreError::OK
}

/// `pqcore_module_destroy`.
#[no_mangle]
pub extern "C" fn pqcore_module_destroy(_handle: u64) -> PqcoreError {
    PqcoreError::OK
}

/// `pqcore_module_state`: reports operational (2); the shim has no lifecycle.
///
/// # Safety
///
/// `out` must be valid for one write.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_state(_handle: u64, out: *mut u8) -> PqcoreError {
    if out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: `out` is non-null and valid for one write.
    unsafe { *out = 2 };
    PqcoreError::OK
}

/// `pqcore_module_integrity_check`: SHA-256 over the caller image, compared
/// against the caller's 32-byte expected digest, mirroring the authoritative
/// `SliceIntegrityRegion` behavior. The comparison is constant-time.
///
/// # Safety
///
/// `image` must be valid for `image_len` reads and `expected_digest` for 32
/// reads; no pointer is retained.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_integrity_check(
    _handle: u64,
    image: *const u8,
    image_len: u32,
    expected_digest: *const u8,
) -> PqcoreError {
    if expected_digest.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let length = match usize::try_from(image_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    // SAFETY: the caller guarantees `image` validity; the helper checks null.
    let image = match unsafe { input(image, length) } {
        Ok(image) => image,
        Err(error) => return error,
    };
    if let Err(error) = guard(need::INTEGRITY_CHECK) {
        return error;
    }
    // SAFETY: `expected_digest` is non-null and valid for 32 reads per the
    // caller contract; `[u8; 32]` has alignment one.
    let expected: &[u8; 32] = unsafe { &*expected_digest.cast::<[u8; 32]>() };
    let mut hasher = Sha256::new();
    if let Err(error) = hasher.update(image) {
        return map_error(error);
    }
    let digest = match hasher.digest() {
        Ok(digest) => digest,
        Err(error) => return map_error(error),
    };
    // Constant-time compare: the mismatch bit is accumulated over all 32
    // bytes before it influences control flow.
    let mut difference = 0_u8;
    for (measured, wanted) in digest.iter().zip(expected.iter()) {
        difference |= measured ^ wanted;
    }
    if difference != 0 {
        return PqcoreError::new(PQCORE_INTEGRITY_FAILED, 1);
    }
    PqcoreError::OK
}

/// `pqcore_module_integrity_check_embedded`: fails closed.
///
/// The authoritative module measures its own ELF image against a digest
/// embedded at build time and fails closed when no digest was provisioned.
/// The shim is a static library linked into a firmware image and provisions
/// no embedded digest, so it fails closed the same way instead of pretending
/// to pass.
#[no_mangle]
pub extern "C" fn pqcore_module_integrity_check_embedded(_handle: u64) -> PqcoreError {
    PqcoreError::new(PQCORE_INTEGRITY_FAILED, 1)
}

/// `pqcore_module_self_test`: no self-tests are implemented.
#[no_mangle]
pub extern "C" fn pqcore_module_self_test(_handle: u64) -> PqcoreError {
    PqcoreError::OK
}

/// `pqcore_module_finalize`.
#[no_mangle]
pub extern "C" fn pqcore_module_finalize(_handle: u64) -> PqcoreError {
    PqcoreError::OK
}

/// `pqcore_module_zeroize`: wipes the DRBG state.
#[no_mangle]
pub extern "C" fn pqcore_module_zeroize(_handle: u64) -> PqcoreError {
    zeroize_state();
    PqcoreError::OK
}

/// `pqcore_module_last_error`.
///
/// # Safety
///
/// `out` must be valid for one write.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_last_error(
    _handle: u64,
    out: *mut PqcoreError,
) -> PqcoreError {
    if out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: `out` is non-null and valid for one write.
    unsafe { *out = PqcoreError::OK };
    PqcoreError::OK
}

// ---------------------------------------------------------------------------
// Signature parameter sets (ML-DSA and SLH-DSA: context-carrying ABI).
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// ML-DSA parameter sets: sign runs through a caller-owned workspace so the
// expanded secret key and per-attempt intermediates live in static BSS (the
// shim lease for C ABI exports, per-test local workspace on host) instead of
// the 64KiB stack. Keygen/verify keep the trait/engine paths for now; verify
// already fits the 64KiB floor by measurement.
// ---------------------------------------------------------------------------

macro_rules! mldsa_set {
    (
        $module:ident, $set:ty,
        $pk_ty:ty, $sk_ty:ty, $sig_ty:ty,
        $pk_n:expr, $sk_n:expr, $sig_n:expr,
        $kk:expr, $ll:expr,
        $need_keygen:expr, $need_sign:expr, $need_verify:expr,
        $export_keygen:ident, $export_sign:ident, $export_verify:ident,
        $lease_keygen_fn:path, $lease_sign_fn:path, $lease_verify_fn:path
    ) => {
        pub mod $module {
            use super::*;

            pub const PUBLIC_KEY_BYTES: usize = $pk_n;
            pub const SECRET_KEY_BYTES: usize = $sk_n;
            pub const SIGNATURE_BYTES: usize = $sig_n;

            pub fn keygen_with_workspace(
                rbg: &mut impl Rbg,
                pk_out: &mut [u8],
                sk_out: &mut [u8],
                workspace: &mut pqcore_mldsa::engine::KeygenWorkspace<$kk, $ll>,
            ) -> Result<u32, PqcoreError> {
                if pk_out.len() != $pk_n || sk_out.len() != $sk_n {
                    return Err(PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH));
                }
                let mut xi = [0_u8; 32];
                rbg.fill(&mut xi).map_err(map_error)?;
                let mut pk_arr = [0_u8; $pk_n];
                let mut sk_arr = [0_u8; $sk_n];
                let result = <$set>::keygen_with_kernel_workspace(
                    &pqcore_mldsa::PortableMlDsaKernel::new(),
                    &xi,
                    &mut pk_arr,
                    &mut sk_arr,
                    workspace,
                )
                .map_err(map_error);
                zeroize_volatile(&mut xi);
                match result {
                    Ok(()) => {
                        pk_out.copy_from_slice(&pk_arr);
                        sk_out.copy_from_slice(&sk_arr);
                        zeroize_volatile(&mut sk_arr);
                        Ok(($pk_n + $sk_n) as u32)
                    }
                    Err(error) => {
                        zeroize_volatile(&mut pk_arr);
                        zeroize_volatile(&mut sk_arr);
                        Err(error)
                    }
                }
            }

            pub fn keygen(
                rbg: &mut impl Rbg,
                pk_out: &mut [u8],
                sk_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                let mut lease = match $lease_keygen_fn() {
                    Some(lease) => lease,
                    None => return Err(workspace_busy()),
                };
                keygen_with_workspace(rbg, pk_out, sk_out, lease.workspace())
            }

            pub fn sign_with_workspace(
                rbg: &mut impl Rbg,
                sk_in: &[u8],
                message: &[u8],
                context: &[u8],
                sig_out: &mut [u8],
                workspace: &mut pqcore_mldsa::engine::SignWorkspace<$kk, $ll>,
            ) -> Result<u32, PqcoreError> {
                if sk_in.len() != $sk_n {
                    return Err(PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH));
                }
                let mut sk = <$sk_ty>::zeroed();
                sk.as_mut_secret_slice().copy_from_slice(sk_in);
                let mut rnd = [0_u8; 32];
                let result = match rbg.fill(&mut rnd) {
                    Ok(()) => <$set>::sign_with_kernel_workspace(
                        &pqcore_mldsa::PortableMlDsaKernel::new(),
                        &sk,
                        message,
                        context,
                        &rnd,
                        sig_out,
                        workspace,
                    )
                    .map_err(map_error),
                    Err(error) => Err(map_error(error)),
                };
                zeroize_volatile(&mut rnd);
                // `sk` zeroizes when it drops here.
                result?;
                Ok(SIGNATURE_BYTES as u32)
            }

            pub fn sign(
                rbg: &mut impl Rbg,
                sk_in: &[u8],
                message: &[u8],
                context: &[u8],
                sig_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                let mut lease = match $lease_sign_fn() {
                    Some(lease) => lease,
                    None => return Err(workspace_busy()),
                };
                sign_with_workspace(rbg, sk_in, message, context, sig_out, lease.workspace())
            }

            pub fn verify_with_workspace(
                pk_in: &[u8],
                message: &[u8],
                context: &[u8],
                sig_in: &[u8],
                workspace: &mut pqcore_mldsa::engine::VerifyWorkspace<$kk, $ll>,
            ) -> Result<(), PqcoreError> {
                let pk = <$pk_ty>::from_bytes(pk_in).map_err(map_error)?;
                let signature = <$sig_ty>::from_bytes(sig_in).map_err(map_error)?;
                <$set>::verify_with_kernel_workspace(
                    &pqcore_mldsa::PortableMlDsaKernel::new(),
                    &pk,
                    message,
                    context,
                    &signature,
                    workspace,
                )
                .map_err(map_error)
            }

            pub fn verify(
                pk_in: &[u8],
                message: &[u8],
                context: &[u8],
                sig_in: &[u8],
            ) -> Result<(), PqcoreError> {
                let mut lease = match $lease_verify_fn() {
                    Some(lease) => lease,
                    None => return Err(workspace_busy()),
                };
                verify_with_workspace(pk_in, message, context, sig_in, lease.workspace())
            }

            #[no_mangle]
            pub unsafe extern "C" fn $export_keygen(
                _handle: u64,
                public_key_out: PqcoreBuffer,
                secret_key_out: PqcoreBuffer,
                service_out: *mut PqcoreServiceOutput,
            ) -> PqcoreError {
                if service_out.is_null() {
                    return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
                }
                if let Err(error) = guard($need_keygen) {
                    return error;
                }
                let public_key = match unsafe { output_buffer(public_key_out, $pk_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                let secret_key = match unsafe { output_buffer(secret_key_out, $sk_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match keygen(&mut DrbgRbg, public_key, secret_key) {
                    Ok(written) => {
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => {
                        zeroize_volatile(public_key);
                        zeroize_volatile(secret_key);
                        error
                    }
                }
            }

            #[no_mangle]
            pub unsafe extern "C" fn $export_sign(
                _handle: u64,
                secret_key: PqcoreConstBuffer,
                message: PqcoreConstBuffer,
                context: PqcoreConstBuffer,
                signature_out: PqcoreBuffer,
                service_out: *mut PqcoreServiceOutput,
            ) -> PqcoreError {
                if service_out.is_null() {
                    return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
                }
                if let Err(error) = guard($need_sign) {
                    return error;
                }
                let sk = match unsafe { input_buffer(secret_key, $sk_n) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                let msg = match unsafe { input_buffer_any(message) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                let ctx = match unsafe { input_buffer_any(context) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                let sig = match unsafe { output_buffer(signature_out, $sig_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match sign(&mut DrbgRbg, sk, msg, ctx, sig) {
                    Ok(written) => {
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => {
                        zeroize_volatile(sig);
                        error
                    }
                }
            }

            #[no_mangle]
            pub unsafe extern "C" fn $export_verify(
                _handle: u64,
                public_key: PqcoreConstBuffer,
                message: PqcoreConstBuffer,
                context: PqcoreConstBuffer,
                signature: PqcoreConstBuffer,
                service_out: *mut PqcoreServiceOutput,
            ) -> PqcoreError {
                if service_out.is_null() {
                    return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
                }
                if let Err(error) = guard($need_verify) {
                    return error;
                }
                let pk = match unsafe { input_buffer(public_key, $pk_n) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                let msg = match unsafe { input_buffer_any(message) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                let ctx = match unsafe { input_buffer_any(context) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                let sig = match unsafe { input_buffer(signature, $sig_n) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                match verify(pk, msg, ctx, sig) {
                    Ok(()) => {
                        unsafe { set_service(service_out, 0) };
                        PqcoreError::OK
                    }
                    Err(error) => error,
                }
            }
        }
    };
}

// ---------------------------------------------------------------------------
// SLH-DSA parameter sets: sign/verify run through the zero-copy slice APIs
// with the redundant fault-check encoding in a caller-owned `SignWorkspace`
// (the shim's static BSS lease for the C ABI exports, a per-test local
// workspace on the host), so no `SignatureBytes` copy is created on the stack.
// ---------------------------------------------------------------------------

macro_rules! slhdsa_set {
    (
        $module:ident, $set:ty,
        $pk_n:expr, $sk_n:expr, $rand_n:expr, $sig_n:expr,
        $need_keygen:expr, $need_sign:expr, $need_verify:expr,
        $export_keygen:ident, $export_sign:ident, $export_verify:ident
    ) => {
        pub mod $module {
            use super::*;

            pub const PUBLIC_KEY_BYTES: usize = $pk_n;
            pub const SECRET_KEY_BYTES: usize = $sk_n;
            pub const SIGNATURE_BYTES: usize = $sig_n;

            pub fn keygen(
                rbg: &mut impl Rbg,
                pk_out: &mut [u8],
                sk_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                let (pk, sk) = <$set as Signature>::keygen(rbg).map_err(map_error)?;
                let mut written = write_out(pk_out, pk.as_ref())?;
                written += write_out(sk_out, sk.as_secret_slice())?;
                Ok(written)
            }

            /// Signs through a caller-owned workspace: the exact code path the
            /// C ABI export runs (static BSS workspace) and the host tests run
            /// (per-test local workspace).
            pub fn sign_with_workspace(
                rbg: &mut impl Rbg,
                sk_in: &[u8],
                message: &[u8],
                context: &[u8],
                sig_out: &mut [u8],
                workspace: &mut SignWorkspace,
            ) -> Result<u32, PqcoreError> {
                if sk_in.len() != $sk_n {
                    return Err(PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH));
                }
                let mut sk = SecretBytes::<$sk_n>::zeroed();
                for (dst, src) in sk.as_mut_secret_slice().iter_mut().zip(sk_in.iter()) {
                    *dst = *src;
                }
                let mut opt_rand = [0_u8; $rand_n];
                let result = match rbg.fill(&mut opt_rand) {
                    Ok(()) => <$set>::sign_slice_with_kernel_workspace(
                        &PortableSlhDsaKernel::new(),
                        &sk,
                        message,
                        context,
                        &opt_rand,
                        sig_out,
                        workspace,
                    )
                    .map_err(map_error),
                    Err(error) => Err(map_error(error)),
                };
                zeroize_volatile(&mut opt_rand);
                // `sk` zeroizes when it drops here.
                result?;
                Ok(SIGNATURE_BYTES as u32)
            }

            /// Signs through the shim's static BSS workspace lease.
            ///
            /// Fails closed with `PQCORE_INTERNAL` (detail
            /// `DETAIL_WORKSPACE_BUSY`) when the scratch is already in use;
            /// the workspace is zeroized on every exit path.
            pub fn sign(
                rbg: &mut impl Rbg,
                sk_in: &[u8],
                message: &[u8],
                context: &[u8],
                sig_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                let mut lease = match lease_slh_sign() {
                    Some(lease) => lease,
                    None => return Err(workspace_busy()),
                };
                sign_with_workspace(rbg, sk_in, message, context, sig_out, lease.workspace())
            }

            pub fn verify(
                pk_in: &[u8],
                message: &[u8],
                context: &[u8],
                sig_in: &[u8],
            ) -> Result<(), PqcoreError> {
                <$set>::verify_slice_with_kernel(
                    &PortableSlhDsaKernel::new(),
                    pk_in,
                    message,
                    context,
                    sig_in,
                )
                .map_err(map_error)
            }

            /// Key generation export: `(pk, sk)` to caller buffers.
            ///
            /// # Safety
            ///
            /// Standard C ABI buffer contract.
            #[no_mangle]
            pub unsafe extern "C" fn $export_keygen(
                _handle: u64,
                public_key_out: PqcoreBuffer,
                secret_key_out: PqcoreBuffer,
                service_out: *mut PqcoreServiceOutput,
            ) -> PqcoreError {
                if service_out.is_null() {
                    return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
                }
                if let Err(error) = guard($need_keygen) {
                    return error;
                }
                // SAFETY: forwarded contract; exact lengths validated here.
                let public_key = match unsafe { output_buffer(public_key_out, $pk_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                // SAFETY: forwarded contract; the buffers must not alias.
                let secret_key = match unsafe { output_buffer(secret_key_out, $sk_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match keygen(&mut DrbgRbg, public_key, secret_key) {
                    Ok(written) => {
                        // SAFETY: `service_out` is non-null and valid for one write.
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => {
                        zeroize_volatile(public_key);
                        zeroize_volatile(secret_key);
                        error
                    }
                }
            }

            /// Signature export: signs with the static BSS workspace.
            ///
            /// # Safety
            ///
            /// Standard C ABI buffer contract.
            #[no_mangle]
            pub unsafe extern "C" fn $export_sign(
                _handle: u64,
                secret_key: PqcoreConstBuffer,
                message: PqcoreConstBuffer,
                context: PqcoreConstBuffer,
                signature_out: PqcoreBuffer,
                service_out: *mut PqcoreServiceOutput,
            ) -> PqcoreError {
                if service_out.is_null() {
                    return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
                }
                if let Err(error) = guard($need_sign) {
                    return error;
                }
                // SAFETY: forwarded contract; exact length validated here.
                let sk = match unsafe { input_buffer(secret_key, $sk_n) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let msg = match unsafe { input_buffer_any(message) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let ctx = match unsafe { input_buffer_any(context) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract; exact length validated here.
                let sig = match unsafe { output_buffer(signature_out, $sig_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match sign(&mut DrbgRbg, sk, msg, ctx, sig) {
                    Ok(written) => {
                        // SAFETY: `service_out` is non-null and valid for one write.
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => {
                        zeroize_volatile(sig);
                        error
                    }
                }
            }

            /// Verification export: verifies the signature in place.
            ///
            /// # Safety
            ///
            /// Standard C ABI buffer contract.
            #[no_mangle]
            pub unsafe extern "C" fn $export_verify(
                _handle: u64,
                public_key: PqcoreConstBuffer,
                message: PqcoreConstBuffer,
                context: PqcoreConstBuffer,
                signature: PqcoreConstBuffer,
                service_out: *mut PqcoreServiceOutput,
            ) -> PqcoreError {
                if service_out.is_null() {
                    return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
                }
                if let Err(error) = guard($need_verify) {
                    return error;
                }
                // SAFETY: forwarded contract; exact length validated here.
                let pk = match unsafe { input_buffer(public_key, $pk_n) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let msg = match unsafe { input_buffer_any(message) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let ctx = match unsafe { input_buffer_any(context) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract; exact length validated here.
                let sig = match unsafe { input_buffer(signature, $sig_n) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                match verify(pk, msg, ctx, sig) {
                    Ok(()) => {
                        // SAFETY: `service_out` is non-null and valid for one write.
                        unsafe { set_service(service_out, 0) };
                        PqcoreError::OK
                    }
                    Err(error) => error,
                }
            }
        }
    };
}

mldsa_set!(
    mldsa44,
    MlDsa44,
    MlDsa44PublicKey,
    SecretBytes<2560>,
    MlDsa44Signature,
    1312,
    2560,
    2420,
    4,
    4,
    need::MLDSA44_KEYGEN,
    need::MLDSA44_SIGN,
    need::MLDSA44_VERIFY,
    pqcore_mldsa44_keygen,
    pqcore_mldsa44_sign,
    pqcore_mldsa44_verify,
    crate::workspace::lease_mldsa44_keygen,
    crate::workspace::lease_mldsa44_sign,
    crate::workspace::lease_mldsa44_verify
);

mldsa_set!(
    mldsa65,
    MlDsa65,
    MlDsa65PublicKey,
    SecretBytes<4032>,
    MlDsa65Signature,
    1952,
    4032,
    3309,
    6,
    5,
    need::MLDSA65_KEYGEN,
    need::MLDSA65_SIGN,
    need::MLDSA65_VERIFY,
    pqcore_mldsa65_keygen,
    pqcore_mldsa65_sign,
    pqcore_mldsa65_verify,
    crate::workspace::lease_mldsa65_keygen,
    crate::workspace::lease_mldsa65_sign,
    crate::workspace::lease_mldsa65_verify
);

mldsa_set!(
    mldsa87,
    MlDsa87,
    MlDsa87PublicKey,
    SecretBytes<4896>,
    MlDsa87Signature,
    2592,
    4896,
    4627,
    8,
    7,
    need::MLDSA87_KEYGEN,
    need::MLDSA87_SIGN,
    need::MLDSA87_VERIFY,
    pqcore_mldsa87_keygen,
    pqcore_mldsa87_sign,
    pqcore_mldsa87_verify,
    crate::workspace::lease_mldsa87_keygen,
    crate::workspace::lease_mldsa87_sign,
    crate::workspace::lease_mldsa87_verify
);

slhdsa_set!(
    slhdsa128s,
    SlhDsaSha2_128s,
    32,
    64,
    16,
    7856,
    need::SLHDSA128S_KEYGEN,
    need::SLHDSA128S_SIGN,
    need::SLHDSA128S_VERIFY,
    pqcore_slhdsa128s_keygen,
    pqcore_slhdsa128s_sign,
    pqcore_slhdsa128s_verify
);
slhdsa_set!(
    slhdsa128f,
    SlhDsaSha2_128f,
    32,
    64,
    16,
    17088,
    need::SLHDSA128F_KEYGEN,
    need::SLHDSA128F_SIGN,
    need::SLHDSA128F_VERIFY,
    pqcore_slhdsa128f_keygen,
    pqcore_slhdsa128f_sign,
    pqcore_slhdsa128f_verify
);
slhdsa_set!(
    slhdsa192s,
    SlhDsaSha2_192s,
    48,
    96,
    24,
    16224,
    need::SLHDSA192S_KEYGEN,
    need::SLHDSA192S_SIGN,
    need::SLHDSA192S_VERIFY,
    pqcore_slhdsa192s_keygen,
    pqcore_slhdsa192s_sign,
    pqcore_slhdsa192s_verify
);
slhdsa_set!(
    slhdsa192f,
    SlhDsaSha2_192f,
    48,
    96,
    24,
    35664,
    need::SLHDSA192F_KEYGEN,
    need::SLHDSA192F_SIGN,
    need::SLHDSA192F_VERIFY,
    pqcore_slhdsa192f_keygen,
    pqcore_slhdsa192f_sign,
    pqcore_slhdsa192f_verify
);
slhdsa_set!(
    slhdsa256s,
    SlhDsaSha2_256s,
    64,
    128,
    32,
    29792,
    need::SLHDSA256S_KEYGEN,
    need::SLHDSA256S_SIGN,
    need::SLHDSA256S_VERIFY,
    pqcore_slhdsa256s_keygen,
    pqcore_slhdsa256s_sign,
    pqcore_slhdsa256s_verify
);
slhdsa_set!(
    slhdsa256f,
    SlhDsaSha2_256f,
    64,
    128,
    32,
    49856,
    need::SLHDSA256F_KEYGEN,
    need::SLHDSA256F_SIGN,
    need::SLHDSA256F_VERIFY,
    pqcore_slhdsa256f_keygen,
    pqcore_slhdsa256f_sign,
    pqcore_slhdsa256f_verify
);
slhdsa_set!(
    slhdsa_shake128s,
    SlhDsaShake128s,
    32,
    64,
    16,
    7856,
    need::SLHDSA_SHAKE_128S_KEYGEN,
    need::SLHDSA_SHAKE_128S_SIGN,
    need::SLHDSA_SHAKE_128S_VERIFY,
    pqcore_slhdsa_shake128s_keygen,
    pqcore_slhdsa_shake128s_sign,
    pqcore_slhdsa_shake128s_verify
);
slhdsa_set!(
    slhdsa_shake128f,
    SlhDsaShake128f,
    32,
    64,
    16,
    17088,
    need::SLHDSA_SHAKE_128F_KEYGEN,
    need::SLHDSA_SHAKE_128F_SIGN,
    need::SLHDSA_SHAKE_128F_VERIFY,
    pqcore_slhdsa_shake128f_keygen,
    pqcore_slhdsa_shake128f_sign,
    pqcore_slhdsa_shake128f_verify
);
slhdsa_set!(
    slhdsa_shake192s,
    SlhDsaShake192s,
    48,
    96,
    24,
    16224,
    need::SLHDSA_SHAKE_192S_KEYGEN,
    need::SLHDSA_SHAKE_192S_SIGN,
    need::SLHDSA_SHAKE_192S_VERIFY,
    pqcore_slhdsa_shake192s_keygen,
    pqcore_slhdsa_shake192s_sign,
    pqcore_slhdsa_shake192s_verify
);
slhdsa_set!(
    slhdsa_shake192f,
    SlhDsaShake192f,
    48,
    96,
    24,
    35664,
    need::SLHDSA_SHAKE_192F_KEYGEN,
    need::SLHDSA_SHAKE_192F_SIGN,
    need::SLHDSA_SHAKE_192F_VERIFY,
    pqcore_slhdsa_shake192f_keygen,
    pqcore_slhdsa_shake192f_sign,
    pqcore_slhdsa_shake192f_verify
);
slhdsa_set!(
    slhdsa_shake256s,
    SlhDsaShake256s,
    64,
    128,
    32,
    29792,
    need::SLHDSA_SHAKE_256S_KEYGEN,
    need::SLHDSA_SHAKE_256S_SIGN,
    need::SLHDSA_SHAKE_256S_VERIFY,
    pqcore_slhdsa_shake256s_keygen,
    pqcore_slhdsa_shake256s_sign,
    pqcore_slhdsa_shake256s_verify
);
slhdsa_set!(
    slhdsa_shake256f,
    SlhDsaShake256f,
    64,
    128,
    32,
    49856,
    need::SLHDSA_SHAKE_256F_KEYGEN,
    need::SLHDSA_SHAKE_256F_SIGN,
    need::SLHDSA_SHAKE_256F_VERIFY,
    pqcore_slhdsa_shake256f_keygen,
    pqcore_slhdsa_shake256f_sign,
    pqcore_slhdsa_shake256f_verify
);

// ---------------------------------------------------------------------------
// SLH-DSA-SHA2-128f pre-hash entry points (HashSLH-DSA).
// ---------------------------------------------------------------------------

/// Resolves and enforces the pre-hash exactly like the module boundary: an
/// unknown OID byte is refused, and so is a pre-hash weaker than the
/// parameter set's category (FIPS 205 Section 10.2).
fn resolve_prehash(prehash_oid_last: u8) -> Result<PreHash, PqcoreError> {
    let Some(prehash) = PreHash::from_oid_last(prehash_oid_last) else {
        return Err(PqcoreError::invalid_argument(DETAIL_PREHASH));
    };
    if !prehash.is_allowed_for(<SlhDsaSha2_128f as ParameterSet>::SECURITY_CATEGORY) {
        return Err(PqcoreError::invalid_argument(DETAIL_PREHASH));
    }
    Ok(prehash)
}

/// HashSLH-DSA (pre-hash) sign/verify for SHA2-128f: the only parameter set
/// with authoritative ABI hash exports. Sign runs through the zero-copy
/// slice API with the redundant fault-check encoding in a caller-owned
/// `SignWorkspace` (the static BSS lease for the C ABI export), verify
/// verifies in place without a `SignatureBytes` copy.
pub mod slhdsa128f_hash {
    use super::*;

    pub const SIGNATURE_BYTES: usize = 17088;

    /// HashSLH-DSA sign through a caller-owned workspace.
    pub fn hash_sign_with_workspace(
        rbg: &mut impl Rbg,
        sk_in: &[u8],
        message: &[u8],
        context: &[u8],
        prehash_oid_last: u8,
        sig_out: &mut [u8],
        workspace: &mut SignWorkspace,
    ) -> Result<u32, PqcoreError> {
        let prehash = resolve_prehash(prehash_oid_last)?;
        if sk_in.len() != 64 {
            return Err(PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH));
        }
        let mut key = SecretBytes::<64>::zeroed();
        key.as_mut_secret_slice().copy_from_slice(sk_in);
        // `key` zeroizes when it drops at the end of this function.
        let mut opt_rand = [0_u8; 16];
        let result = match rbg.fill(&mut opt_rand) {
            Ok(()) => SlhDsaSha2_128f::hash_sign_slice_with_kernel_workspace(
                &PortableSlhDsaKernel::new(),
                &key,
                message,
                context,
                prehash,
                &opt_rand,
                sig_out,
                workspace,
            )
            .map_err(map_error),
            Err(error) => Err(map_error(error)),
        };
        zeroize_volatile(&mut opt_rand);
        result?;
        Ok(SIGNATURE_BYTES as u32)
    }

    /// HashSLH-DSA sign through the shim's static BSS workspace lease.
    ///
    /// Fails closed with `PQCORE_INTERNAL` (detail `DETAIL_WORKSPACE_BUSY`)
    /// when the scratch is already in use.
    pub fn hash_sign(
        rbg: &mut impl Rbg,
        sk_in: &[u8],
        message: &[u8],
        context: &[u8],
        prehash_oid_last: u8,
        sig_out: &mut [u8],
    ) -> Result<u32, PqcoreError> {
        let mut lease = match lease_slh_sign() {
            Some(lease) => lease,
            None => return Err(workspace_busy()),
        };
        hash_sign_with_workspace(
            rbg,
            sk_in,
            message,
            context,
            prehash_oid_last,
            sig_out,
            lease.workspace(),
        )
    }

    /// HashSLH-DSA verify of the signature in place.
    pub fn hash_verify(
        pk_in: &[u8],
        message: &[u8],
        context: &[u8],
        prehash_oid_last: u8,
        sig_in: &[u8],
    ) -> Result<(), PqcoreError> {
        let prehash = resolve_prehash(prehash_oid_last)?;
        SlhDsaSha2_128f::hash_verify_slice_with_kernel(
            &PortableSlhDsaKernel::new(),
            pk_in,
            message,
            context,
            prehash,
            sig_in,
        )
        .map_err(map_error)
    }
}

/// `pqcore_slhdsa128f_hash_sign`: signs a pre-hashed message.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[no_mangle]
pub unsafe extern "C" fn pqcore_slhdsa128f_hash_sign(
    _handle: u64,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    prehash_oid_last: u8,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    if let Err(error) = guard(need::SLHDSA128F_HASH_SIGN) {
        return error;
    }
    // SAFETY: forwarded contract; exact length validated here.
    let sk = match unsafe { input_buffer(secret_key, 64) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract.
    let msg = match unsafe { input_buffer_any(message) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract.
    let ctx = match unsafe { input_buffer_any(context) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract; exact length validated here.
    let sig = match unsafe { output_buffer(signature_out, 17088) } {
        Ok(bytes) => bytes,
        Err(error) => return error,
    };
    // `slhdsa128f_hash::hash_sign` resolves and enforces the pre-hash with
    // the same ordering the module boundary uses: after the buffer
    // validation above, before any key material is copied.
    match slhdsa128f_hash::hash_sign(&mut DrbgRbg, sk, msg, ctx, prehash_oid_last, sig) {
        Ok(written) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { set_service(service_out, written) };
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(sig);
            error
        }
    }
}

/// `pqcore_slhdsa128f_hash_verify`: verifies a pre-hashed signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[no_mangle]
pub unsafe extern "C" fn pqcore_slhdsa128f_hash_verify(
    _handle: u64,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    prehash_oid_last: u8,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    if let Err(error) = guard(need::SLHDSA128F_HASH_VERIFY) {
        return error;
    }
    // SAFETY: forwarded contract; exact length validated here.
    let pk = match unsafe { input_buffer(public_key, 32) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract.
    let msg = match unsafe { input_buffer_any(message) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract.
    let ctx = match unsafe { input_buffer_any(context) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract; exact length validated here.
    let sig = match unsafe { input_buffer(signature, 17088) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    match slhdsa128f_hash::hash_verify(pk, msg, ctx, prehash_oid_last, sig) {
        Ok(()) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { set_service(service_out, 0) };
            PqcoreError::OK
        }
        Err(error) => error,
    }
}

// ---------------------------------------------------------------------------
// FN-DSA parameter sets (no context in the ABI; derand keygen, 40-byte
// nonce from the DRBG, exactly like the authoritative wrappers).
// ---------------------------------------------------------------------------

macro_rules! fndsa_set {
    (
        $module:ident, $set:ty,
        $pk_ty:ty, $sk_ty:ty, $sig_ty:ty,
        $pk_n:expr, $sk_n:expr, $sig_n:expr,
        $need_keygen:expr, $need_sign:expr, $need_verify:expr,
        $export_keygen:ident, $export_sign:ident, $export_verify:ident
    ) => {
        pub mod $module {
            use super::*;

            pub const PUBLIC_KEY_BYTES: usize = $pk_n;
            pub const SECRET_KEY_BYTES: usize = $sk_n;
            pub const SIGNATURE_BYTES: usize = $sig_n;

            pub fn keygen_with_workspace(
                rbg: &mut impl Rbg,
                pk_out: &mut [u8],
                sk_out: &mut [u8],
                workspace: &mut pqcore_fndsa::KeygenWorkspace,
            ) -> Result<u32, PqcoreError> {
                let mut seed = [0_u8; 48];
                rbg.fill(&mut seed).map_err(map_error)?;
                let result = <$set>::keygen_derand_with_workspace(&seed, workspace);
                zeroize_volatile(&mut seed);
                let (pk, sk) = result.map_err(map_error)?;
                let sk: $sk_ty = sk;
                let mut written = write_out(pk_out, pk.as_bytes())?;
                written += write_out(sk_out, sk.as_secret_slice())?;
                Ok(written)
            }

            /// Key generation from a 48-byte DRBG seed, using a caller-owned
            /// workspace (static BSS lease in the C ABI path).
            pub fn keygen(
                rbg: &mut impl Rbg,
                pk_out: &mut [u8],
                sk_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                let mut lease = match crate::workspace::lease_fndsa_keygen() {
                    Some(lease) => lease,
                    None => return Err(crate::workspace::workspace_busy()),
                };
                keygen_with_workspace(rbg, pk_out, sk_out, lease.workspace())
            }

            pub fn sign_with_workspace(
                rbg: &mut impl Rbg,
                sk_in: &[u8],
                message: &[u8],
                sig_out: &mut [u8],
                workspace: &mut pqcore_fndsa::SignWorkspace,
            ) -> Result<u32, PqcoreError> {
                if sk_in.len() != $sk_n {
                    return Err(PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH));
                }
                let mut sk = <$sk_ty>::zeroed();
                for (dst, src) in sk.as_mut_secret_slice().iter_mut().zip(sk_in.iter()) {
                    *dst = *src;
                }
                let mut nonce = [0_u8; 40];
                let mut seed = [0_u8; 48];
                if let Err(error) = rbg.fill(&mut nonce) {
                    zeroize_volatile(&mut nonce);
                    zeroize_volatile(&mut seed);
                    return Err(map_error(error));
                }
                if let Err(error) = rbg.fill(&mut seed) {
                    zeroize_volatile(&mut nonce);
                    zeroize_volatile(&mut seed);
                    return Err(map_error(error));
                }
                let mut sig = <$sig_ty>::from_bytes(&[0_u8; $sig_n]).map_err(|e| {
                    zeroize_volatile(&mut nonce);
                    zeroize_volatile(&mut seed);
                    map_error(e)
                })?;
                let result = <$set>::sign_with_seed_with_workspace(
                    &sk, message, &nonce, &seed, &mut sig, workspace,
                );
                zeroize_volatile(&mut nonce);
                zeroize_volatile(&mut seed);
                // `sk` zeroizes when it drops here.
                result.map_err(map_error)?;
                write_out(sig_out, sig.as_ref())
            }

            /// Signing with a 40-byte nonce and 48-byte sampler seed drawn from
            /// the DRBG, using a caller-owned workspace (static BSS lease) so
            /// the fixed-point signing arrays stay off the 64KiB stack.
            pub fn sign(
                rbg: &mut impl Rbg,
                sk_in: &[u8],
                message: &[u8],
                sig_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                let mut lease = match crate::workspace::lease_fndsa_sign() {
                    Some(lease) => lease,
                    None => return Err(crate::workspace::workspace_busy()),
                };
                sign_with_workspace(rbg, sk_in, message, sig_out, lease.workspace())
            }

            pub fn verify(pk_in: &[u8], message: &[u8], sig_in: &[u8]) -> Result<(), PqcoreError> {
                let pk = <$pk_ty>::from_bytes(pk_in).map_err(map_error)?;
                let sig = <$sig_ty>::from_bytes(sig_in).map_err(map_error)?;
                <$set>::verify(&pk, message, &sig).map_err(map_error)
            }

            /// Key generation export: `(pk, sk)` to caller buffers.
            ///
            /// # Safety
            ///
            /// Standard C ABI buffer contract.
            #[no_mangle]
            pub unsafe extern "C" fn $export_keygen(
                _handle: u64,
                public_key_out: PqcoreBuffer,
                secret_key_out: PqcoreBuffer,
                service_out: *mut PqcoreServiceOutput,
            ) -> PqcoreError {
                if service_out.is_null() {
                    return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
                }
                if let Err(error) = guard($need_keygen) {
                    return error;
                }
                // SAFETY: forwarded contract; exact lengths validated here.
                let public_key = match unsafe { output_buffer(public_key_out, $pk_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                // SAFETY: forwarded contract; the buffers must not alias.
                let secret_key = match unsafe { output_buffer(secret_key_out, $sk_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match keygen(&mut DrbgRbg, public_key, secret_key) {
                    Ok(written) => {
                        // SAFETY: `service_out` is non-null and valid for one write.
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => {
                        zeroize_volatile(public_key);
                        zeroize_volatile(secret_key);
                        error
                    }
                }
            }

            /// Signature export (no context argument in the FN-DSA ABI).
            ///
            /// # Safety
            ///
            /// Standard C ABI buffer contract.
            #[no_mangle]
            pub unsafe extern "C" fn $export_sign(
                _handle: u64,
                secret_key: PqcoreConstBuffer,
                message: PqcoreConstBuffer,
                signature_out: PqcoreBuffer,
                service_out: *mut PqcoreServiceOutput,
            ) -> PqcoreError {
                if service_out.is_null() {
                    return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
                }
                if let Err(error) = guard($need_sign) {
                    return error;
                }
                // SAFETY: forwarded contract; exact length validated here.
                let sk = match unsafe { input_buffer(secret_key, $sk_n) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let msg = match unsafe { input_buffer_any(message) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract; exact length validated here.
                let sig = match unsafe { output_buffer(signature_out, $sig_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match sign(&mut DrbgRbg, sk, msg, sig) {
                    Ok(written) => {
                        // SAFETY: `service_out` is non-null and valid for one write.
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => {
                        zeroize_volatile(sig);
                        error
                    }
                }
            }

            /// Verification export (no context argument in the FN-DSA ABI).
            ///
            /// # Safety
            ///
            /// Standard C ABI buffer contract.
            #[no_mangle]
            pub unsafe extern "C" fn $export_verify(
                _handle: u64,
                public_key: PqcoreConstBuffer,
                message: PqcoreConstBuffer,
                signature: PqcoreConstBuffer,
                service_out: *mut PqcoreServiceOutput,
            ) -> PqcoreError {
                if service_out.is_null() {
                    return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
                }
                if let Err(error) = guard($need_verify) {
                    return error;
                }
                // SAFETY: forwarded contract; exact length validated here.
                let pk = match unsafe { input_buffer(public_key, $pk_n) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let msg = match unsafe { input_buffer_any(message) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract; exact length validated here.
                let sig = match unsafe { input_buffer(signature, $sig_n) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                match verify(pk, msg, sig) {
                    Ok(()) => {
                        // SAFETY: `service_out` is non-null and valid for one write.
                        unsafe { set_service(service_out, 0) };
                        PqcoreError::OK
                    }
                    Err(error) => error,
                }
            }
        }
    };
}

fndsa_set!(
    fndsa512,
    FnDsa512,
    FnDsa512PublicKey,
    SecretBytes<1281>,
    FnDsa512Signature,
    897,
    1281,
    666,
    need::FNDSA512_KEYGEN,
    need::FNDSA512_SIGN,
    need::FNDSA512_VERIFY,
    pqcore_fndsa512_keygen,
    pqcore_fndsa512_sign,
    pqcore_fndsa512_verify
);

fndsa_set!(
    fndsa1024,
    FnDsa1024,
    FnDsa1024PublicKey,
    SecretBytes<2305>,
    FnDsa1024Signature,
    1793,
    2305,
    1280,
    need::FNDSA1024_KEYGEN,
    need::FNDSA1024_SIGN,
    need::FNDSA1024_VERIFY,
    pqcore_fndsa1024_keygen,
    pqcore_fndsa1024_sign,
    pqcore_fndsa1024_verify
);

// ---------------------------------------------------------------------------
// KEM parameter sets (ML-KEM: authoritative ABI with 32-byte shared
// secrets).
// ---------------------------------------------------------------------------

pub mod mlkem512 {
    use super::*;
    use crate::workspace::{lease_mlkem_decaps, lease_mlkem_encaps, lease_mlkem_keygen};

    pub const ENCAPSULATION_KEY_BYTES: usize = 800;
    pub const DECAPSULATION_KEY_BYTES: usize = 1632;
    pub const CIPHERTEXT_BYTES: usize = 768;
    pub const SHARED_SECRET_BYTES: usize = 32;

    pub fn keygen(
        rbg: &mut impl Rbg,
        ek_out: &mut [u8],
        dk_out: &mut [u8],
    ) -> Result<u32, PqcoreError> {
        let mut d = [0_u8; 32];
        let mut z = [0_u8; 32];
        rbg.fill(&mut d).map_err(map_error)?;
        rbg.fill(&mut z).map_err(map_error)?;
        let mut lease = lease_mlkem_keygen()?;
        let result =
            MlKem512::keygen_derand_with_workspace(&d, &z, lease.workspace()).map_err(map_error);
        zeroize_volatile(&mut d);
        zeroize_volatile(&mut z);
        let (ek, dk) = result?;
        let mut written = write_out(ek_out, ek.as_ref())?;
        written += write_out(dk_out, dk.as_secret_slice())?;
        Ok(written)
    }

    pub fn encaps(
        rbg: &mut impl Rbg,
        ek_in: &[u8],
        ct_out: &mut [u8],
        ss_out: &mut [u8],
    ) -> Result<u32, PqcoreError> {
        let ek = <MlKem512EncapsulationKey>::from_bytes(ek_in).map_err(map_error)?;
        let mut message = [0_u8; 32];
        rbg.fill(&mut message).map_err(map_error)?;
        let mut lease = lease_mlkem_encaps()?;
        let result = MlKem512::encaps_derand_with_workspace(&ek, &message, lease.workspace())
            .map_err(map_error);
        zeroize_volatile(&mut message);
        let (ct, ss) = result?;
        let mut written = write_out(ct_out, ct.as_ref())?;
        written += write_out(ss_out, ss.as_secret_slice())?;
        Ok(written)
    }

    pub fn decaps(dk_in: &[u8], ct_in: &[u8], ss_out: &mut [u8]) -> Result<u32, PqcoreError> {
        if dk_in.len() != 1632 {
            return Err(PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH));
        }
        let mut dk = <SecretBytes<1632>>::zeroed();
        for (dst, src) in dk.as_mut_secret_slice().iter_mut().zip(dk_in.iter()) {
            *dst = *src;
        }
        let ct = <MlKem512Ciphertext>::from_bytes(ct_in).map_err(map_error)?;
        let mut lease = lease_mlkem_decaps()?;
        let ss = MlKem512::decaps_with_workspace(&dk, &ct, lease.workspace()).map_err(map_error)?;
        write_out(ss_out, ss.as_secret_slice())
    }

    /// # Safety
    /// Standard C ABI buffer contract.
    #[no_mangle]
    pub unsafe extern "C" fn pqcore_mlkem512_keygen(
        _handle: u64,
        encapsulation_key_out: PqcoreBuffer,
        decapsulation_key_out: PqcoreBuffer,
        service_out: *mut PqcoreServiceOutput,
    ) -> PqcoreError {
        if service_out.is_null() {
            return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
        }
        if let Err(error) = guard(need::MLKEM512_KEYGEN) {
            return error;
        }
        let ek = match unsafe { output_buffer(encapsulation_key_out, 800) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        let dk = match unsafe { output_buffer(decapsulation_key_out, 1632) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        match keygen(&mut DrbgRbg, ek, dk) {
            Ok(written) => {
                unsafe { set_service(service_out, written) };
                PqcoreError::OK
            }
            Err(error) => {
                zeroize_volatile(ek);
                zeroize_volatile(dk);
                error
            }
        }
    }

    /// # Safety
    /// Standard C ABI buffer contract.
    #[no_mangle]
    pub unsafe extern "C" fn pqcore_mlkem512_encaps(
        _handle: u64,
        encapsulation_key: PqcoreConstBuffer,
        ciphertext_out: PqcoreBuffer,
        shared_secret_out: PqcoreBuffer,
        service_out: *mut PqcoreServiceOutput,
    ) -> PqcoreError {
        if service_out.is_null() {
            return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
        }
        if let Err(error) = guard(need::MLKEM512_ENCAPS) {
            return error;
        }
        let ek = match unsafe { input_buffer(encapsulation_key, 800) } {
            Ok(b) => b,
            Err(e) => return e,
        };
        let ct = match unsafe { output_buffer(ciphertext_out, 768) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        let ss = match unsafe { output_buffer(shared_secret_out, 32) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        match encaps(&mut DrbgRbg, ek, ct, ss) {
            Ok(written) => {
                unsafe { set_service(service_out, written) };
                PqcoreError::OK
            }
            Err(error) => {
                zeroize_volatile(ct);
                zeroize_volatile(ss);
                error
            }
        }
    }

    /// # Safety
    /// Standard C ABI buffer contract.
    #[no_mangle]
    pub unsafe extern "C" fn pqcore_mlkem512_decaps(
        _handle: u64,
        decapsulation_key: PqcoreConstBuffer,
        ciphertext: PqcoreConstBuffer,
        shared_secret_out: PqcoreBuffer,
        service_out: *mut PqcoreServiceOutput,
    ) -> PqcoreError {
        if service_out.is_null() {
            return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
        }
        if let Err(error) = guard(need::MLKEM512_DECAPS) {
            return error;
        }
        let dk = match unsafe { input_buffer(decapsulation_key, 1632) } {
            Ok(b) => b,
            Err(e) => return e,
        };
        let ct = match unsafe { input_buffer(ciphertext, 768) } {
            Ok(b) => b,
            Err(e) => return e,
        };
        let ss = match unsafe { output_buffer(shared_secret_out, 32) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        match decaps(dk, ct, ss) {
            Ok(written) => {
                unsafe { set_service(service_out, written) };
                PqcoreError::OK
            }
            Err(error) => {
                zeroize_volatile(ss);
                error
            }
        }
    }
}

pub mod mlkem768 {
    use super::*;
    use crate::workspace::{lease_mlkem_decaps, lease_mlkem_encaps, lease_mlkem_keygen};

    pub const ENCAPSULATION_KEY_BYTES: usize = 1184;
    pub const DECAPSULATION_KEY_BYTES: usize = 2400;
    pub const CIPHERTEXT_BYTES: usize = 1088;
    pub const SHARED_SECRET_BYTES: usize = 32;

    pub fn keygen(
        rbg: &mut impl Rbg,
        ek_out: &mut [u8],
        dk_out: &mut [u8],
    ) -> Result<u32, PqcoreError> {
        let mut d = [0_u8; 32];
        let mut z = [0_u8; 32];
        rbg.fill(&mut d).map_err(map_error)?;
        rbg.fill(&mut z).map_err(map_error)?;
        let mut lease = lease_mlkem_keygen()?;
        let result =
            MlKem768::keygen_derand_with_workspace(&d, &z, lease.workspace()).map_err(map_error);
        zeroize_volatile(&mut d);
        zeroize_volatile(&mut z);
        let (ek, dk) = result?;
        let mut written = write_out(ek_out, ek.as_ref())?;
        written += write_out(dk_out, dk.as_secret_slice())?;
        Ok(written)
    }

    pub fn encaps(
        rbg: &mut impl Rbg,
        ek_in: &[u8],
        ct_out: &mut [u8],
        ss_out: &mut [u8],
    ) -> Result<u32, PqcoreError> {
        let ek = <MlKem768EncapsulationKey>::from_bytes(ek_in).map_err(map_error)?;
        let mut message = [0_u8; 32];
        rbg.fill(&mut message).map_err(map_error)?;
        let mut lease = lease_mlkem_encaps()?;
        let result = MlKem768::encaps_derand_with_workspace(&ek, &message, lease.workspace())
            .map_err(map_error);
        zeroize_volatile(&mut message);
        let (ct, ss) = result?;
        let mut written = write_out(ct_out, ct.as_ref())?;
        written += write_out(ss_out, ss.as_secret_slice())?;
        Ok(written)
    }

    pub fn decaps(dk_in: &[u8], ct_in: &[u8], ss_out: &mut [u8]) -> Result<u32, PqcoreError> {
        if dk_in.len() != 2400 {
            return Err(PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH));
        }
        let mut dk = <SecretBytes<2400>>::zeroed();
        for (dst, src) in dk.as_mut_secret_slice().iter_mut().zip(dk_in.iter()) {
            *dst = *src;
        }
        let ct = <MlKem768Ciphertext>::from_bytes(ct_in).map_err(map_error)?;
        let mut lease = lease_mlkem_decaps()?;
        let ss = MlKem768::decaps_with_workspace(&dk, &ct, lease.workspace()).map_err(map_error)?;
        write_out(ss_out, ss.as_secret_slice())
    }

    /// # Safety
    /// Standard C ABI buffer contract.
    #[no_mangle]
    pub unsafe extern "C" fn pqcore_mlkem768_keygen(
        _handle: u64,
        encapsulation_key_out: PqcoreBuffer,
        decapsulation_key_out: PqcoreBuffer,
        service_out: *mut PqcoreServiceOutput,
    ) -> PqcoreError {
        if service_out.is_null() {
            return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
        }
        if let Err(error) = guard(need::MLKEM768_KEYGEN) {
            return error;
        }
        let ek = match unsafe { output_buffer(encapsulation_key_out, 1184) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        let dk = match unsafe { output_buffer(decapsulation_key_out, 2400) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        match keygen(&mut DrbgRbg, ek, dk) {
            Ok(written) => {
                unsafe { set_service(service_out, written) };
                PqcoreError::OK
            }
            Err(error) => {
                zeroize_volatile(ek);
                zeroize_volatile(dk);
                error
            }
        }
    }

    /// # Safety
    /// Standard C ABI buffer contract.
    #[no_mangle]
    pub unsafe extern "C" fn pqcore_mlkem768_encaps(
        _handle: u64,
        encapsulation_key: PqcoreConstBuffer,
        ciphertext_out: PqcoreBuffer,
        shared_secret_out: PqcoreBuffer,
        service_out: *mut PqcoreServiceOutput,
    ) -> PqcoreError {
        if service_out.is_null() {
            return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
        }
        if let Err(error) = guard(need::MLKEM768_ENCAPS) {
            return error;
        }
        let ek = match unsafe { input_buffer(encapsulation_key, 1184) } {
            Ok(b) => b,
            Err(e) => return e,
        };
        let ct = match unsafe { output_buffer(ciphertext_out, 1088) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        let ss = match unsafe { output_buffer(shared_secret_out, 32) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        match encaps(&mut DrbgRbg, ek, ct, ss) {
            Ok(written) => {
                unsafe { set_service(service_out, written) };
                PqcoreError::OK
            }
            Err(error) => {
                zeroize_volatile(ct);
                zeroize_volatile(ss);
                error
            }
        }
    }

    /// # Safety
    /// Standard C ABI buffer contract.
    #[no_mangle]
    pub unsafe extern "C" fn pqcore_mlkem768_decaps(
        _handle: u64,
        decapsulation_key: PqcoreConstBuffer,
        ciphertext: PqcoreConstBuffer,
        shared_secret_out: PqcoreBuffer,
        service_out: *mut PqcoreServiceOutput,
    ) -> PqcoreError {
        if service_out.is_null() {
            return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
        }
        if let Err(error) = guard(need::MLKEM768_DECAPS) {
            return error;
        }
        let dk = match unsafe { input_buffer(decapsulation_key, 2400) } {
            Ok(b) => b,
            Err(e) => return e,
        };
        let ct = match unsafe { input_buffer(ciphertext, 1088) } {
            Ok(b) => b,
            Err(e) => return e,
        };
        let ss = match unsafe { output_buffer(shared_secret_out, 32) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        match decaps(dk, ct, ss) {
            Ok(written) => {
                unsafe { set_service(service_out, written) };
                PqcoreError::OK
            }
            Err(error) => {
                zeroize_volatile(ss);
                error
            }
        }
    }
}

pub mod mlkem1024 {
    use super::*;
    use crate::workspace::{lease_mlkem_decaps, lease_mlkem_encaps, lease_mlkem_keygen};

    pub const ENCAPSULATION_KEY_BYTES: usize = 1568;
    pub const DECAPSULATION_KEY_BYTES: usize = 3168;
    pub const CIPHERTEXT_BYTES: usize = 1568;
    pub const SHARED_SECRET_BYTES: usize = 32;

    pub fn keygen(
        rbg: &mut impl Rbg,
        ek_out: &mut [u8],
        dk_out: &mut [u8],
    ) -> Result<u32, PqcoreError> {
        let mut d = [0_u8; 32];
        let mut z = [0_u8; 32];
        rbg.fill(&mut d).map_err(map_error)?;
        rbg.fill(&mut z).map_err(map_error)?;
        let mut lease = lease_mlkem_keygen()?;
        let result =
            MlKem1024::keygen_derand_with_workspace(&d, &z, lease.workspace()).map_err(map_error);
        zeroize_volatile(&mut d);
        zeroize_volatile(&mut z);
        let (ek, dk) = result?;
        let mut written = write_out(ek_out, ek.as_ref())?;
        written += write_out(dk_out, dk.as_secret_slice())?;
        Ok(written)
    }

    pub fn encaps(
        rbg: &mut impl Rbg,
        ek_in: &[u8],
        ct_out: &mut [u8],
        ss_out: &mut [u8],
    ) -> Result<u32, PqcoreError> {
        let ek = <MlKem1024EncapsulationKey>::from_bytes(ek_in).map_err(map_error)?;
        let mut message = [0_u8; 32];
        rbg.fill(&mut message).map_err(map_error)?;
        let mut lease = lease_mlkem_encaps()?;
        let result = MlKem1024::encaps_derand_with_workspace(&ek, &message, lease.workspace())
            .map_err(map_error);
        zeroize_volatile(&mut message);
        let (ct, ss) = result?;
        let mut written = write_out(ct_out, ct.as_ref())?;
        written += write_out(ss_out, ss.as_secret_slice())?;
        Ok(written)
    }

    pub fn decaps(dk_in: &[u8], ct_in: &[u8], ss_out: &mut [u8]) -> Result<u32, PqcoreError> {
        if dk_in.len() != 3168 {
            return Err(PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH));
        }
        let mut dk = <SecretBytes<3168>>::zeroed();
        for (dst, src) in dk.as_mut_secret_slice().iter_mut().zip(dk_in.iter()) {
            *dst = *src;
        }
        let ct = <MlKem1024Ciphertext>::from_bytes(ct_in).map_err(map_error)?;
        let mut lease = lease_mlkem_decaps()?;
        let ss =
            MlKem1024::decaps_with_workspace(&dk, &ct, lease.workspace()).map_err(map_error)?;
        write_out(ss_out, ss.as_secret_slice())
    }

    /// # Safety
    /// Standard C ABI buffer contract.
    #[no_mangle]
    pub unsafe extern "C" fn pqcore_mlkem1024_keygen(
        _handle: u64,
        encapsulation_key_out: PqcoreBuffer,
        decapsulation_key_out: PqcoreBuffer,
        service_out: *mut PqcoreServiceOutput,
    ) -> PqcoreError {
        if service_out.is_null() {
            return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
        }
        if let Err(error) = guard(need::MLKEM1024_KEYGEN) {
            return error;
        }
        let ek = match unsafe { output_buffer(encapsulation_key_out, 1568) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        let dk = match unsafe { output_buffer(decapsulation_key_out, 3168) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        match keygen(&mut DrbgRbg, ek, dk) {
            Ok(written) => {
                unsafe { set_service(service_out, written) };
                PqcoreError::OK
            }
            Err(error) => {
                zeroize_volatile(ek);
                zeroize_volatile(dk);
                error
            }
        }
    }

    /// # Safety
    /// Standard C ABI buffer contract.
    #[no_mangle]
    pub unsafe extern "C" fn pqcore_mlkem1024_encaps(
        _handle: u64,
        encapsulation_key: PqcoreConstBuffer,
        ciphertext_out: PqcoreBuffer,
        shared_secret_out: PqcoreBuffer,
        service_out: *mut PqcoreServiceOutput,
    ) -> PqcoreError {
        if service_out.is_null() {
            return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
        }
        if let Err(error) = guard(need::MLKEM1024_ENCAPS) {
            return error;
        }
        let ek = match unsafe { input_buffer(encapsulation_key, 1568) } {
            Ok(b) => b,
            Err(e) => return e,
        };
        let ct = match unsafe { output_buffer(ciphertext_out, 1568) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        let ss = match unsafe { output_buffer(shared_secret_out, 32) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        match encaps(&mut DrbgRbg, ek, ct, ss) {
            Ok(written) => {
                unsafe { set_service(service_out, written) };
                PqcoreError::OK
            }
            Err(error) => {
                zeroize_volatile(ct);
                zeroize_volatile(ss);
                error
            }
        }
    }

    /// # Safety
    /// Standard C ABI buffer contract.
    #[no_mangle]
    pub unsafe extern "C" fn pqcore_mlkem1024_decaps(
        _handle: u64,
        decapsulation_key: PqcoreConstBuffer,
        ciphertext: PqcoreConstBuffer,
        shared_secret_out: PqcoreBuffer,
        service_out: *mut PqcoreServiceOutput,
    ) -> PqcoreError {
        if service_out.is_null() {
            return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
        }
        if let Err(error) = guard(need::MLKEM1024_DECAPS) {
            return error;
        }
        let dk = match unsafe { input_buffer(decapsulation_key, 3168) } {
            Ok(b) => b,
            Err(e) => return e,
        };
        let ct = match unsafe { input_buffer(ciphertext, 1568) } {
            Ok(b) => b,
            Err(e) => return e,
        };
        let ss = match unsafe { output_buffer(shared_secret_out, 32) } {
            Ok(bytes) => bytes,
            Err(error) => return error,
        };
        match decaps(dk, ct, ss) {
            Ok(written) => {
                unsafe { set_service(service_out, written) };
                PqcoreError::OK
            }
            Err(error) => {
                zeroize_volatile(ss);
                error
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ML-KEM encapsulation-key export (the ek is embedded in the dk).
// ---------------------------------------------------------------------------

/// Shared body of the `pqcore_mlkem*_export_public` entry points, mirroring
/// the authoritative wrapper: exact-length descriptors, the embedded
/// encapsulation key is sliced out of the decapsulation key, validated with
/// the parameter set's `validate_encapsulation_key`, and written only after
/// validation succeeds.
///
/// # Safety
///
/// Forwarded from the caller; exact lengths are validated here.
unsafe fn mlkem_export_public(
    dk_bytes: usize,
    ek_bytes: usize,
    decapsulation_key: PqcoreConstBuffer,
    encapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
    stack_need: usize,
    validate: fn(&[u8]) -> pqcore_types::Result<()>,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    if let Err(error) = guard(stack_need) {
        return error;
    }
    // SAFETY: forwarded contract; exact length validated here.
    let dk_in = match unsafe { input_buffer(decapsulation_key, dk_bytes) } {
        Ok(buffer) => buffer,
        Err(error) => return error,
    };
    // SAFETY: forwarded contract; exact length validated here.
    let ek_out = match unsafe { output_buffer(encapsulation_key_out, ek_bytes) } {
        Ok(buffer) => buffer,
        Err(error) => return error,
    };
    let dk_pke_len = match ek_bytes.checked_sub(32) {
        Some(value) => value,
        None => {
            zeroize_volatile(ek_out);
            return PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH);
        }
    };
    let end = match dk_pke_len.checked_add(ek_bytes) {
        Some(value) => value,
        None => {
            zeroize_volatile(ek_out);
            return PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH);
        }
    };
    let ek = match dk_in.get(dk_pke_len..end) {
        Some(value) => value,
        None => {
            zeroize_volatile(ek_out);
            return PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH);
        }
    };
    if let Err(error) = validate(ek) {
        zeroize_volatile(ek_out);
        return map_error(error);
    }
    ek_out.copy_from_slice(ek);
    // SAFETY: `service_out` is non-null and valid for one write.
    unsafe { set_service(service_out, ek_bytes as u32) };
    PqcoreError::OK
}

/// `pqcore_mlkem512_export_public`.
///
/// # Safety
///
/// Standard C ABI buffer contract.
#[no_mangle]
pub unsafe extern "C" fn pqcore_mlkem512_export_public(
    _handle: u64,
    decapsulation_key: PqcoreConstBuffer,
    encapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded contract.
    unsafe {
        mlkem_export_public(
            1632,
            800,
            decapsulation_key,
            encapsulation_key_out,
            service_out,
            need::MLKEM512_EXPORT_PUBLIC,
            MlKem512::validate_encapsulation_key,
        )
    }
}

/// `pqcore_mlkem768_export_public`.
///
/// # Safety
///
/// Standard C ABI buffer contract.
#[no_mangle]
pub unsafe extern "C" fn pqcore_mlkem768_export_public(
    _handle: u64,
    decapsulation_key: PqcoreConstBuffer,
    encapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded contract.
    unsafe {
        mlkem_export_public(
            2400,
            1184,
            decapsulation_key,
            encapsulation_key_out,
            service_out,
            need::MLKEM768_EXPORT_PUBLIC,
            MlKem768::validate_encapsulation_key,
        )
    }
}

/// `pqcore_mlkem1024_export_public`.
///
/// # Safety
///
/// Standard C ABI buffer contract.
#[no_mangle]
pub unsafe extern "C" fn pqcore_mlkem1024_export_public(
    _handle: u64,
    decapsulation_key: PqcoreConstBuffer,
    encapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded contract.
    unsafe {
        mlkem_export_public(
            3168,
            1568,
            decapsulation_key,
            encapsulation_key_out,
            service_out,
            need::MLKEM1024_EXPORT_PUBLIC,
            MlKem1024::validate_encapsulation_key,
        )
    }
}

// ---------------------------------------------------------------------------
// HQC parameter sets (derand keygen/encaps, per-set message lengths).
//
// The HQC v5.1 KEM derives a 32-byte shared secret for every parameter set
// (K is the first 32 bytes of SHAKE256(h(ek) || m || salt)); the official
// KATs carry 32-byte ss values for HQC-1/3/5 as well. The message length
// differs per set (k/8 = 16/24/32), while the shared secret is always 32
// bytes, matching the authoritative wrapper's exact-length output buffers.
// ---------------------------------------------------------------------------

macro_rules! hqc_set {
    (
        $module:ident, $set:ty,
        $ek_ty:ty, $ct_ty:ty,
        $ek_n:expr, $ct_n:expr, $ss_n:expr, $msg_n:expr,
        $need_keygen:expr, $need_encaps:expr, $need_decaps:expr,
        $export_keygen:ident, $export_encaps:ident, $export_decaps:ident
    ) => {
        pub mod $module {
            use super::*;

            pub const ENCAPSULATION_KEY_BYTES: usize = $ek_n;
            pub const DECAPSULATION_KEY_BYTES: usize = 32;
            pub const CIPHERTEXT_BYTES: usize = $ct_n;
            pub const SHARED_SECRET_BYTES: usize = $ss_n;

            /// Key generation from a 32-byte DRBG seed (one draw), then
            /// `keygen_derand`.
            pub fn keygen(
                rbg: &mut impl Rbg,
                ek_out: &mut [u8],
                dk_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                let mut seed = [0_u8; 32];
                rbg.fill(&mut seed).map_err(|error| {
                    zeroize_volatile(&mut seed);
                    map_error(error)
                })?;
                let mut lease = match crate::workspace::lease_hqc_keygen() {
                    Some(lease) => lease,
                    None => {
                        zeroize_volatile(&mut seed);
                        return Err(crate::workspace::workspace_busy());
                    }
                };
                let result = <$set>::keygen_derand_with_workspace(&seed, lease.workspace());
                zeroize_volatile(&mut seed);
                let (ek, dk) = result.map_err(map_error)?;
                let mut written = write_out(ek_out, ek.as_bytes())?;
                written += write_out(dk_out, dk.as_secret_slice())?;
                Ok(written)
            }

            /// Encapsulation from a DRBG message and salt (one draw each),
            /// then workspace-backed `encapsulate_derand`. The shared secret is
            /// 32 bytes for every parameter set.
            pub fn encaps(
                rbg: &mut impl Rbg,
                ek_in: &[u8],
                ct_out: &mut [u8],
                ss_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                let ek = <$ek_ty>::from_bytes(ek_in).map_err(map_error)?;
                let mut message = [0_u8; $msg_n];
                let mut salt = [0_u8; 16];
                rbg.fill(&mut message)
                    .and_then(|()| rbg.fill(&mut salt))
                    .map_err(|error| {
                        zeroize_volatile(&mut message);
                        zeroize_volatile(&mut salt);
                        map_error(error)
                    })?;
                let mut lease = match crate::workspace::lease_hqc_encaps() {
                    Some(lease) => lease,
                    None => {
                        zeroize_volatile(&mut message);
                        zeroize_volatile(&mut salt);
                        return Err(crate::workspace::workspace_busy());
                    }
                };
                let result = <$set>::encapsulate_derand_with_workspace(
                    &ek,
                    &message,
                    &salt,
                    lease.workspace(),
                );
                zeroize_volatile(&mut message);
                zeroize_volatile(&mut salt);
                let (ct, ss) = result.map_err(map_error)?;
                let mut written = write_out(ct_out, ct.as_bytes())?;
                written += write_out(ss_out, ss.as_secret_slice())?;
                Ok(written)
            }

            pub fn decaps(
                dk_in: &[u8],
                ct_in: &[u8],
                ss_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                if dk_in.len() != 32 {
                    return Err(PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH));
                }
                let mut dk = SecretBytes::<32>::zeroed();
                for (dst, src) in dk.as_mut_secret_slice().iter_mut().zip(dk_in.iter()) {
                    *dst = *src;
                }
                let ct = <$ct_ty>::from_bytes(ct_in).map_err(map_error)?;
                let mut lease = match crate::workspace::lease_hqc_decaps() {
                    Some(lease) => lease,
                    None => return Err(crate::workspace::workspace_busy()),
                };
                let ss = <$set>::decapsulate_with_workspace(&dk, &ct, lease.workspace())
                    .map_err(map_error)?;
                // `dk` zeroizes when it drops here.
                write_out(ss_out, ss.as_secret_slice())
            }

            /// KEM key generation export.
            ///
            /// # Safety
            ///
            /// Standard C ABI buffer contract.
            #[no_mangle]
            pub unsafe extern "C" fn $export_keygen(
                _handle: u64,
                encapsulation_key_out: PqcoreBuffer,
                decapsulation_key_out: PqcoreBuffer,
                service_out: *mut PqcoreServiceOutput,
            ) -> PqcoreError {
                if service_out.is_null() {
                    return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
                }
                if let Err(error) = guard($need_keygen) {
                    return error;
                }
                // SAFETY: forwarded contract; exact lengths validated here.
                let ek = match unsafe { output_buffer(encapsulation_key_out, $ek_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                // SAFETY: forwarded contract; the buffers must not alias.
                let dk = match unsafe { output_buffer(decapsulation_key_out, 32) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match keygen(&mut DrbgRbg, ek, dk) {
                    Ok(written) => {
                        // SAFETY: `service_out` is non-null and valid for one write.
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => {
                        zeroize_volatile(ek);
                        zeroize_volatile(dk);
                        error
                    }
                }
            }

            /// Encapsulation export.
            ///
            /// # Safety
            ///
            /// Standard C ABI buffer contract.
            #[no_mangle]
            pub unsafe extern "C" fn $export_encaps(
                _handle: u64,
                encapsulation_key: PqcoreConstBuffer,
                ciphertext_out: PqcoreBuffer,
                shared_secret_out: PqcoreBuffer,
                service_out: *mut PqcoreServiceOutput,
            ) -> PqcoreError {
                if service_out.is_null() {
                    return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
                }
                if let Err(error) = guard($need_encaps) {
                    return error;
                }
                // SAFETY: forwarded contract; exact length validated here.
                let ek = match unsafe { input_buffer(encapsulation_key, $ek_n) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract; exact length validated here.
                let ct = match unsafe { output_buffer(ciphertext_out, $ct_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                // SAFETY: forwarded contract; exact length validated here.
                let ss = match unsafe { output_buffer(shared_secret_out, $ss_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match encaps(&mut DrbgRbg, ek, ct, ss) {
                    Ok(written) => {
                        // SAFETY: `service_out` is non-null and valid for one write.
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => {
                        zeroize_volatile(ct);
                        zeroize_volatile(ss);
                        error
                    }
                }
            }

            /// Decapsulation export.
            ///
            /// # Safety
            ///
            /// Standard C ABI buffer contract.
            #[no_mangle]
            pub unsafe extern "C" fn $export_decaps(
                _handle: u64,
                decapsulation_key: PqcoreConstBuffer,
                ciphertext: PqcoreConstBuffer,
                shared_secret_out: PqcoreBuffer,
                service_out: *mut PqcoreServiceOutput,
            ) -> PqcoreError {
                if service_out.is_null() {
                    return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
                }
                if let Err(error) = guard($need_decaps) {
                    return error;
                }
                // SAFETY: forwarded contract; exact length validated here.
                let dk = match unsafe { input_buffer(decapsulation_key, 32) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract; exact length validated here.
                let ct = match unsafe { input_buffer(ciphertext, $ct_n) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract; exact length validated here.
                let ss = match unsafe { output_buffer(shared_secret_out, $ss_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match decaps(dk, ct, ss) {
                    Ok(written) => {
                        // SAFETY: `service_out` is non-null and valid for one write.
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => {
                        zeroize_volatile(ss);
                        error
                    }
                }
            }
        }
    };
}

hqc_set!(
    hqc128,
    Hqc128,
    Hqc128EncapsulationKey,
    Hqc128Ciphertext,
    2241,
    4433,
    32,
    16,
    need::HQC128_KEYGEN,
    need::HQC128_ENCAPS,
    need::HQC128_DECAPS,
    pqcore_hqc128_keygen,
    pqcore_hqc128_encaps,
    pqcore_hqc128_decaps
);

hqc_set!(
    hqc192,
    Hqc192,
    Hqc192EncapsulationKey,
    Hqc192Ciphertext,
    4514,
    8978,
    32,
    24,
    need::HQC192_KEYGEN,
    need::HQC192_ENCAPS,
    need::HQC192_DECAPS,
    pqcore_hqc192_keygen,
    pqcore_hqc192_encaps,
    pqcore_hqc192_decaps
);

hqc_set!(
    hqc256,
    Hqc256,
    Hqc256EncapsulationKey,
    Hqc256Ciphertext,
    7237,
    14421,
    32,
    32,
    need::HQC256_KEYGEN,
    need::HQC256_ENCAPS,
    need::HQC256_DECAPS,
    pqcore_hqc256_keygen,
    pqcore_hqc256_encaps,
    pqcore_hqc256_decaps
);

// ---------------------------------------------------------------------------
// Hash-based signature verification (LMS/HSS).
// ---------------------------------------------------------------------------

/// `pqcore_lms_verify`.
///
/// # Safety
///
/// Standard C ABI buffer contract.
#[no_mangle]
pub unsafe extern "C" fn pqcore_lms_verify(
    _handle: u64,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    if let Err(error) = guard(need::LMS_VERIFY) {
        return error;
    }
    // SAFETY: forwarded contract.
    let pk = match unsafe { input_buffer_any(public_key) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract.
    let msg = match unsafe { input_buffer_any(message) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract.
    let sig = match unsafe { input_buffer_any(signature) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    match pqcore_lms::verify(pk, msg, sig) {
        Ok(()) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { set_service(service_out, 0) };
            PqcoreError::OK
        }
        Err(error) => map_error(error),
    }
}

/// `pqcore_hss_verify`.
///
/// # Safety
///
/// Standard C ABI buffer contract.
#[no_mangle]
pub unsafe extern "C" fn pqcore_hss_verify(
    _handle: u64,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    if let Err(error) = guard(need::HSS_VERIFY) {
        return error;
    }
    // SAFETY: forwarded contract.
    let pk = match unsafe { input_buffer_any(public_key) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract.
    let msg = match unsafe { input_buffer_any(message) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract.
    let sig = match unsafe { input_buffer_any(signature) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    match pqcore_lms::hss_verify(pk, msg, sig) {
        Ok(()) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { set_service(service_out, 0) };
            PqcoreError::OK
        }
        Err(error) => map_error(error),
    }
}

/// `pqcore_hss_public_key_levels`.
///
/// # Safety
///
/// Standard C ABI buffer contract.
#[no_mangle]
pub unsafe extern "C" fn pqcore_hss_public_key_levels(
    public_key: *const u8,
    public_key_len: u32,
    levels_out: *mut u32,
) -> PqcoreError {
    if public_key.is_null() || levels_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    if let Err(error) = guard(need::HSS_LEVELS) {
        return error;
    }
    let length = match usize::try_from(public_key_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    // SAFETY: the caller guarantees the pointer extents.
    let key = unsafe { core::slice::from_raw_parts(public_key, length) };
    match hss::levels(key) {
        Ok(levels) => {
            // SAFETY: `levels_out` is non-null and valid for one write.
            unsafe { *levels_out = levels as u32 };
            PqcoreError::OK
        }
        Err(error) => map_error(error),
    }
}
