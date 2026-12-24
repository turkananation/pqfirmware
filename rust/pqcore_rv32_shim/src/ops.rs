//! Algorithm entry points and the PQCore C ABI exports bound by the firmware
//! engine table.
//!
//! Every export follows the same rules:
//!
//! - it refuses, with a typed `PQCORE_UNSUPPORTED` error, when the operation's
//!   known stack need cannot fit the declared platform budget (see [`crate::stack`]);
//! - secret inputs are copied into `SecretBytes`, which zeroizes on drop;
//! - secret outputs are written to caller-provided buffers only, and the
//!   service indicator is always "non-approved" because the shim performs no
//!   module lifecycle, self-tests or validation;
//! - error details are PQCore's numeric codes, never key material.
//!
//! FN-DSA and HQC have no PQCore C ABI entry. They are exported under
//! `pqfw_shim_*` names, are marked non-approved in their service output, and
//! are never described as approved algorithms.

use pqcore_fndsa::{
    FnDsa1024, FnDsa1024PublicKey, FnDsa1024Signature, FnDsa512, FnDsa512PublicKey,
    FnDsa512Signature,
};
use pqcore_hash::{Sha256, Sha3_256};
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
use pqcore_secret::SecretBytes;
use pqcore_slhdsa::{SlhDsaSha2_128f, SlhDsaSha2_128fPublicKey, SlhDsaSha2_128fSignature};
use pqcore_types::traits::{Kem, Rbg, Signature};

use crate::abi::{
    input, map_error, output, set_service, write_out, PqcoreBuffer, PqcoreConstBuffer, PqcoreError,
    PqcoreServiceOutput, PQCORE_INVALID_ARGUMENT, PQCORE_INVALID_LENGTH,
};
use crate::rng::{zeroize_state, DrbgRbg};
use crate::stack::{guard, need};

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

/// Shared body of the hash C entry points.
///
/// # Safety
///
/// `data` must be valid for `len` reads and `digest_out` for 32 writes.
unsafe fn hash_export(
    data: *const u8,
    len: u32,
    digest_out: *mut u8,
    service_out: *mut PqcoreServiceOutput,
    stack_need: usize,
    hash: fn(&[u8], &mut [u8]) -> Result<u32, PqcoreError>,
) -> PqcoreError {
    // SAFETY: the caller guarantees the pointer extents.
    unsafe { set_service(service_out, 0) };
    if let Err(error) = guard(stack_need) {
        return error;
    }
    if digest_out.is_null() || (data.is_null() && len != 0) {
        return PqcoreError::new(PQCORE_INVALID_ARGUMENT, 1);
    }
    let message: &[u8] = if len == 0 {
        &[]
    } else {
        // SAFETY: non-null and valid for `len` reads per the contract.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    // SAFETY: `digest_out` is non-null and the ABI requires 32 writable bytes.
    let digest = unsafe { core::slice::from_raw_parts_mut(digest_out, 32) };
    match hash(message, digest) {
        Ok(written) => {
            // SAFETY: `service_out` is null or valid for one write.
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
            service_out,
            need::SHA3_256,
            sha3_256_impl,
        )
    }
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
        return PqcoreError::new(PQCORE_INVALID_ARGUMENT, 1);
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
        return PqcoreError::new(PQCORE_INVALID_ARGUMENT, 1);
    }
    // SAFETY: `out` is non-null and valid for one write.
    unsafe { *out = 2 };
    PqcoreError::OK
}

/// `pqcore_module_integrity_check`: the shim has no image to check.
///
/// # Safety
///
/// Standard C ABI pointer contract; no pointer is retained.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_integrity_check(
    _handle: u64,
    _image: *const u8,
    _image_len: u32,
    _expected_digest: *const u8,
) -> PqcoreError {
    PqcoreError::OK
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
        return PqcoreError::new(PQCORE_INVALID_ARGUMENT, 1);
    }
    // SAFETY: `out` is non-null and valid for one write.
    unsafe { *out = PqcoreError::OK };
    PqcoreError::OK
}

// ---------------------------------------------------------------------------
// Signature parameter sets.
// ---------------------------------------------------------------------------

macro_rules! signature_set {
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

            pub fn keygen(
                rbg: &mut impl Rbg,
                pk_out: &mut [u8],
                sk_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                let (pk, sk) = <$set as Signature>::keygen(rbg).map_err(map_error)?;
                let sk: $sk_ty = sk;
                let mut written = write_out(pk_out, pk.as_ref())?;
                written += write_out(sk_out, sk.as_secret_slice())?;
                Ok(written)
            }

            pub fn sign(
                rbg: &mut impl Rbg,
                sk_in: &[u8],
                message: &[u8],
                context: &[u8],
                sig_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                if sk_in.len() != $sk_n {
                    return Err(PqcoreError::new(PQCORE_INVALID_LENGTH, 1));
                }
                let mut sk = <$sk_ty>::zeroed();
                for (dst, src) in sk.as_mut_secret_slice().iter_mut().zip(sk_in.iter()) {
                    *dst = *src;
                }
                let signature =
                    <$set as Signature>::sign(&sk, message, context, rbg).map_err(map_error)?;
                // `sk` zeroizes when it drops here.
                write_out(sig_out, signature.as_ref())
            }

            pub fn verify(
                pk_in: &[u8],
                message: &[u8],
                context: &[u8],
                sig_in: &[u8],
            ) -> Result<(), PqcoreError> {
                let pk = <$pk_ty>::from_bytes(pk_in).map_err(map_error)?;
                let signature = <$sig_ty>::from_bytes(sig_in).map_err(map_error)?;
                <$set as Signature>::verify(&pk, message, context, &signature).map_err(map_error)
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
                // SAFETY: the caller guarantees the pointer extents.
                unsafe { set_service(service_out, 0) };
                if let Err(error) = guard($need_keygen) {
                    return error;
                }
                // SAFETY: forwarded contract.
                let public_key = match unsafe { output(public_key_out, $pk_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                // SAFETY: forwarded contract.
                let secret_key = match unsafe { output(secret_key_out, $sk_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match keygen(&mut DrbgRbg, public_key, secret_key) {
                    Ok(written) => {
                        // SAFETY: `service_out` is null or valid for one write.
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => error,
                }
            }

            /// Signature export.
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
                // SAFETY: the caller guarantees the pointer extents.
                unsafe { set_service(service_out, 0) };
                if let Err(error) = guard($need_sign) {
                    return error;
                }
                // SAFETY: forwarded contract.
                let sk = match unsafe { input(secret_key) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let msg = match unsafe { input(message) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let ctx = match unsafe { input(context) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let sig = match unsafe { output(signature_out, $sig_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match sign(&mut DrbgRbg, sk, msg, ctx, sig) {
                    Ok(written) => {
                        // SAFETY: `service_out` is null or valid for one write.
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => error,
                }
            }

            /// Verification export.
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
                // SAFETY: the caller guarantees the pointer extents.
                unsafe { set_service(service_out, 0) };
                if let Err(error) = guard($need_verify) {
                    return error;
                }
                // SAFETY: forwarded contract.
                let pk = match unsafe { input(public_key) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let msg = match unsafe { input(message) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let ctx = match unsafe { input(context) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let sig = match unsafe { input(signature) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                match verify(pk, msg, ctx, sig) {
                    Ok(()) => PqcoreError::OK,
                    Err(error) => error,
                }
            }
        }
    };
}

signature_set!(
    mldsa44,
    MlDsa44,
    MlDsa44PublicKey,
    SecretBytes<2560>,
    MlDsa44Signature,
    1312,
    2560,
    2420,
    need::MLDSA44_KEYGEN,
    need::MLDSA44_SIGN,
    need::MLDSA44_VERIFY,
    pqcore_mldsa44_keygen,
    pqcore_mldsa44_sign,
    pqcore_mldsa44_verify
);

signature_set!(
    mldsa65,
    MlDsa65,
    MlDsa65PublicKey,
    SecretBytes<4032>,
    MlDsa65Signature,
    1952,
    4032,
    3309,
    need::MLDSA65_KEYGEN,
    need::MLDSA65_SIGN,
    need::MLDSA65_VERIFY,
    pqcore_mldsa65_keygen,
    pqcore_mldsa65_sign,
    pqcore_mldsa65_verify
);

signature_set!(
    mldsa87,
    MlDsa87,
    MlDsa87PublicKey,
    SecretBytes<4896>,
    MlDsa87Signature,
    2592,
    4896,
    4627,
    need::MLDSA87_KEYGEN,
    need::MLDSA87_SIGN,
    need::MLDSA87_VERIFY,
    pqcore_mldsa87_keygen,
    pqcore_mldsa87_sign,
    pqcore_mldsa87_verify
);

signature_set!(
    slhdsa128f,
    SlhDsaSha2_128f,
    SlhDsaSha2_128fPublicKey,
    SecretBytes<64>,
    SlhDsaSha2_128fSignature,
    32,
    64,
    17088,
    need::SLHDSA128F_KEYGEN,
    need::SLHDSA128F_SIGN,
    need::SLHDSA128F_VERIFY,
    pqcore_slhdsa128f_keygen,
    pqcore_slhdsa128f_sign,
    pqcore_slhdsa128f_verify
);

// Experimental sets: no PQCore C ABI entry exists, so the exports use a
// `pqfw_shim_` prefix. Their service output is non-approved.
signature_set!(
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
    pqfw_shim_fndsa512_keygen,
    pqfw_shim_fndsa512_sign,
    pqfw_shim_fndsa512_verify
);

signature_set!(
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
    pqfw_shim_fndsa1024_keygen,
    pqfw_shim_fndsa1024_sign,
    pqfw_shim_fndsa1024_verify
);

// ---------------------------------------------------------------------------
// KEM parameter sets.
// ---------------------------------------------------------------------------

macro_rules! kem_set {
    (
        $module:ident, $set:ty,
        $ek_ty:ty, $dk_ty:ty, $ct_ty:ty,
        $ek_n:expr, $dk_n:expr, $ct_n:expr,
        $need_keygen:expr, $need_encaps:expr, $need_decaps:expr,
        $export_keygen:ident, $export_encaps:ident, $export_decaps:ident
    ) => {
        pub mod $module {
            use super::*;

            pub const ENCAPSULATION_KEY_BYTES: usize = $ek_n;
            pub const DECAPSULATION_KEY_BYTES: usize = $dk_n;
            pub const CIPHERTEXT_BYTES: usize = $ct_n;
            pub const SHARED_SECRET_BYTES: usize = 32;

            pub fn keygen(
                rbg: &mut impl Rbg,
                ek_out: &mut [u8],
                dk_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                let (ek, dk) = <$set as Kem>::keygen(rbg).map_err(map_error)?;
                let dk: $dk_ty = dk;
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
                let ek = <$ek_ty>::from_bytes(ek_in).map_err(map_error)?;
                let (ct, ss) = <$set as Kem>::encaps(&ek, rbg).map_err(map_error)?;
                let mut written = write_out(ct_out, ct.as_ref())?;
                written += write_out(ss_out, ss.as_secret_slice())?;
                Ok(written)
            }

            pub fn decaps(
                dk_in: &[u8],
                ct_in: &[u8],
                ss_out: &mut [u8],
            ) -> Result<u32, PqcoreError> {
                if dk_in.len() != $dk_n {
                    return Err(PqcoreError::new(PQCORE_INVALID_LENGTH, 1));
                }
                let mut dk = <$dk_ty>::zeroed();
                for (dst, src) in dk.as_mut_secret_slice().iter_mut().zip(dk_in.iter()) {
                    *dst = *src;
                }
                let ct = <$ct_ty>::from_bytes(ct_in).map_err(map_error)?;
                let ss = <$set as Kem>::decaps(&dk, &ct).map_err(map_error)?;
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
                // SAFETY: the caller guarantees the pointer extents.
                unsafe { set_service(service_out, 0) };
                if let Err(error) = guard($need_keygen) {
                    return error;
                }
                // SAFETY: forwarded contract.
                let ek = match unsafe { output(encapsulation_key_out, $ek_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                // SAFETY: forwarded contract.
                let dk = match unsafe { output(decapsulation_key_out, $dk_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match keygen(&mut DrbgRbg, ek, dk) {
                    Ok(written) => {
                        // SAFETY: `service_out` is null or valid for one write.
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => error,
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
                // SAFETY: the caller guarantees the pointer extents.
                unsafe { set_service(service_out, 0) };
                if let Err(error) = guard($need_encaps) {
                    return error;
                }
                // SAFETY: forwarded contract.
                let ek = match unsafe { input(encapsulation_key) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let ct = match unsafe { output(ciphertext_out, $ct_n) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                // SAFETY: forwarded contract.
                let ss = match unsafe { output(shared_secret_out, 32) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match encaps(&mut DrbgRbg, ek, ct, ss) {
                    Ok(written) => {
                        // SAFETY: `service_out` is null or valid for one write.
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => error,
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
                // SAFETY: the caller guarantees the pointer extents.
                unsafe { set_service(service_out, 0) };
                if let Err(error) = guard($need_decaps) {
                    return error;
                }
                // SAFETY: forwarded contract.
                let dk = match unsafe { input(decapsulation_key) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let ct = match unsafe { input(ciphertext) } {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                // SAFETY: forwarded contract.
                let ss = match unsafe { output(shared_secret_out, 32) } {
                    Ok(bytes) => bytes,
                    Err(error) => return error,
                };
                match decaps(dk, ct, ss) {
                    Ok(written) => {
                        // SAFETY: `service_out` is null or valid for one write.
                        unsafe { set_service(service_out, written) };
                        PqcoreError::OK
                    }
                    Err(error) => error,
                }
            }
        }
    };
}

kem_set!(
    mlkem512,
    MlKem512,
    MlKem512EncapsulationKey,
    SecretBytes<1632>,
    MlKem512Ciphertext,
    800,
    1632,
    768,
    need::MLKEM512_KEYGEN,
    need::MLKEM512_ENCAPS,
    need::MLKEM512_DECAPS,
    pqcore_mlkem512_keygen,
    pqcore_mlkem512_encaps,
    pqcore_mlkem512_decaps
);

kem_set!(
    mlkem768,
    MlKem768,
    MlKem768EncapsulationKey,
    SecretBytes<2400>,
    MlKem768Ciphertext,
    1184,
    2400,
    1088,
    need::MLKEM768_KEYGEN,
    need::MLKEM768_ENCAPS,
    need::MLKEM768_DECAPS,
    pqcore_mlkem768_keygen,
    pqcore_mlkem768_encaps,
    pqcore_mlkem768_decaps
);

kem_set!(
    mlkem1024,
    MlKem1024,
    MlKem1024EncapsulationKey,
    SecretBytes<3168>,
    MlKem1024Ciphertext,
    1568,
    3168,
    1568,
    need::MLKEM1024_KEYGEN,
    need::MLKEM1024_ENCAPS,
    need::MLKEM1024_DECAPS,
    pqcore_mlkem1024_keygen,
    pqcore_mlkem1024_encaps,
    pqcore_mlkem1024_decaps
);

kem_set!(
    hqc128,
    Hqc128,
    Hqc128EncapsulationKey,
    SecretBytes<32>,
    Hqc128Ciphertext,
    2241,
    32,
    4433,
    need::HQC128_KEYGEN,
    need::HQC128_ENCAPS,
    need::HQC128_DECAPS,
    pqfw_shim_hqc128_keygen,
    pqfw_shim_hqc128_encaps,
    pqfw_shim_hqc128_decaps
);

kem_set!(
    hqc192,
    Hqc192,
    Hqc192EncapsulationKey,
    SecretBytes<32>,
    Hqc192Ciphertext,
    4514,
    32,
    8978,
    need::HQC192_KEYGEN,
    need::HQC192_ENCAPS,
    need::HQC192_DECAPS,
    pqfw_shim_hqc192_keygen,
    pqfw_shim_hqc192_encaps,
    pqfw_shim_hqc192_decaps
);

kem_set!(
    hqc256,
    Hqc256,
    Hqc256EncapsulationKey,
    SecretBytes<32>,
    Hqc256Ciphertext,
    7237,
    32,
    14421,
    need::HQC256_KEYGEN,
    need::HQC256_ENCAPS,
    need::HQC256_DECAPS,
    pqfw_shim_hqc256_keygen,
    pqfw_shim_hqc256_encaps,
    pqfw_shim_hqc256_decaps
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
    // SAFETY: the caller guarantees the pointer extents.
    unsafe { set_service(service_out, 0) };
    if let Err(error) = guard(need::LMS_VERIFY) {
        return error;
    }
    // SAFETY: forwarded contract.
    let pk = match unsafe { input(public_key) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract.
    let msg = match unsafe { input(message) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract.
    let sig = match unsafe { input(signature) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    match pqcore_lms::verify(pk, msg, sig) {
        Ok(()) => PqcoreError::OK,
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
    // SAFETY: the caller guarantees the pointer extents.
    unsafe { set_service(service_out, 0) };
    if let Err(error) = guard(need::HSS_VERIFY) {
        return error;
    }
    // SAFETY: forwarded contract.
    let pk = match unsafe { input(public_key) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract.
    let msg = match unsafe { input(message) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    // SAFETY: forwarded contract.
    let sig = match unsafe { input(signature) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    match pqcore_lms::hss_verify(pk, msg, sig) {
        Ok(()) => PqcoreError::OK,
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
    if let Err(error) = guard(need::HSS_LEVELS) {
        return error;
    }
    if public_key.is_null() || levels_out.is_null() {
        return PqcoreError::new(PQCORE_INVALID_ARGUMENT, 1);
    }
    // SAFETY: the caller guarantees the pointer extents.
    let key = unsafe { core::slice::from_raw_parts(public_key, public_key_len as usize) };
    match hss::levels(key) {
        Ok(levels) => {
            // SAFETY: `levels_out` is non-null and valid for one write.
            unsafe { *levels_out = levels as u32 };
            PqcoreError::OK
        }
        Err(error) => map_error(error),
    }
}
