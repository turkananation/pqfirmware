//! no_std HMAC_DRBG (SP 800-90A, SHA-256) behind the PQCore entropy ABI.
//!
//! The shim's DRBG is seeded exactly the way the authoritative `pqcore-ffi`
//! seeds the module DRBG, so the firmware cannot tell the two apart by
//! behavior:
//!
//! - `pqcore_module_instantiate_drbg` derives the generator solely from the
//!   caller's seed material (at least 48 bytes: 32 entropy bytes followed by
//!   a 16-byte nonce). It never draws fresh platform entropy and it never
//!   adds its own personalization string.
//! - `pqcore_module_set_entropy_callback` copies the caller's
//!   `{context, fill}` descriptor and instantiates the generator from the
//!   callback (32 entropy bytes + 16-byte nonce).
//! - `pqcore_module_reseed` reseeds from at least 32 caller bytes.
//!
//! There is no lazy instantiation: an operation that needs randomness before
//! one of those entry points ran fails closed. The firmware owns the entropy
//! source and passes its bytes through the C ABI; the shim never invents
//! randomness. Every buffer holding seed material is zeroized on success and
//! on every failure path.
//!
//! The generator is `pqcore-drbg::HmacDrbg` (no_std, allocation-free). It is
//! held in one process-wide cell because the firmware is single-threaded; no
//! reference to it escapes a call, so there can be no reentrancy.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use pqcore_drbg::HmacDrbg;
use pqcore_types::{traits::Rbg, Error, Result};

use crate::abi::{
    input, output, set_service, PqcoreEntropyCallbackDescriptor, PqcoreError,
    PqcoreServiceOutput, DETAIL_ENTROPY_CLASS, DETAIL_ENTROPY_DESCRIPTOR, DETAIL_NULL_POINTER,
    PQCORE_ENTROPY_FAILURE, PQCORE_NOT_INITIALIZED,
};

/// Entropy bytes drawn per instantiation: 32 entropy + 16-byte nonce, the
/// HMAC_DRBG SHA-256 minimum (SP 800-90A).
const ENTROPY_BYTES: usize = 32;
const NONCE_BYTES: usize = 16;
const SEED_REQUEST_BYTES: usize = ENTROPY_BYTES + NONCE_BYTES;

/// Minimum caller seed material for `instantiate_drbg`.
pub const INSTANTIATE_SEED_MIN: usize = SEED_REQUEST_BYTES;

/// Minimum caller seed material for `reseed`.
pub const RESEED_SEED_MIN: usize = ENTROPY_BYTES;

struct DrbgCell(UnsafeCell<HmacDrbg>);

// SAFETY: the firmware is single-threaded and `with_drbg` never leaks a
// reference; every access is confined to one call.
unsafe impl Sync for DrbgCell {}

static DRBG: DrbgCell = DrbgCell(UnsafeCell::new(HmacDrbg::new()));
static READY: AtomicBool = AtomicBool::new(false);

fn zeroize(bytes: &mut [u8]) {
    pqcore_secret::zeroize_volatile(bytes);
}

fn with_drbg<R>(f: impl FnOnce(&mut HmacDrbg) -> R) -> R {
    // SAFETY: single-threaded, non-reentrant access (see `DrbgCell`).
    f(unsafe { &mut *DRBG.0.get() })
}

fn entropy_error() -> PqcoreError {
    PqcoreError::new(PQCORE_ENTROPY_FAILURE, 1)
}

/// Instantiates the generator from caller seed material.
///
/// The first 48 bytes are used (32 entropy, 16 nonce); anything beyond that
/// is ignored, exactly like the authoritative `SliceEntropy` path. The seed
/// bytes are zeroized before returning on every path.
pub fn instantiate_from_seed(seed: &[u8]) -> core::result::Result<(), PqcoreError> {
    let material = match seed.get(..SEED_REQUEST_BYTES) {
        Some(material) => material,
        None => return Err(PqcoreError::invalid_argument(DETAIL_NULL_POINTER)),
    };
    let (entropy, nonce) = material.split_at(ENTROPY_BYTES);
    let mut entropy_copy = [0_u8; ENTROPY_BYTES];
    let mut nonce_copy = [0_u8; NONCE_BYTES];
    entropy_copy.copy_from_slice(entropy);
    nonce_copy.copy_from_slice(nonce);
    let result = with_drbg(|drbg| drbg.instantiate(&entropy_copy, &nonce_copy, &[]));
    zeroize(&mut entropy_copy);
    zeroize(&mut nonce_copy);
    match result {
        Ok(()) => {
            READY.store(true, Ordering::Release);
            Ok(())
        }
        Err(_) => Err(entropy_error()),
    }
}

/// Instantiates the generator from a caller entropy callback descriptor.
///
/// The descriptor is copied first so the callback cannot be changed under
/// the generator, and the drawn seed buffer is zeroized on every path.
pub fn instantiate_from_callback(
    descriptor: PqcoreEntropyCallbackDescriptor,
) -> core::result::Result<(), PqcoreError> {
    let Some(fill) = descriptor.fill else {
        return Err(PqcoreError::invalid_argument(DETAIL_ENTROPY_DESCRIPTOR));
    };
    let mut seed = [0_u8; SEED_REQUEST_BYTES];
    // SAFETY: the caller guarantees `fill` follows the entropy callback
    // contract for `descriptor.context` and `seed` is a live 48-byte buffer.
    let status = unsafe { fill(descriptor.context, seed.as_mut_ptr(), seed.len()) };
    if status != 0 {
        zeroize(&mut seed);
        return Err(entropy_error());
    }
    let result = instantiate_from_seed(&seed);
    zeroize(&mut seed);
    result
}

/// Reseeds the generator from at least 32 caller bytes.
pub fn reseed_from_seed(seed: &[u8]) -> core::result::Result<(), PqcoreError> {
    let entropy = match seed.get(..ENTROPY_BYTES) {
        Some(entropy) => entropy,
        None => return Err(PqcoreError::invalid_argument(DETAIL_NULL_POINTER)),
    };
    let mut entropy_copy = [0_u8; ENTROPY_BYTES];
    entropy_copy.copy_from_slice(entropy);
    let result = with_drbg(|drbg| drbg.reseed(&entropy_copy, &[]));
    zeroize(&mut entropy_copy);
    match result {
        Ok(()) => {
            READY.store(true, Ordering::Release);
            Ok(())
        }
        Err(_) => Err(entropy_error()),
    }
}

/// Fills `out` from the DRBG.
///
/// Fails closed when the generator was never instantiated through the ABI.
pub fn generate(out: &mut [u8]) -> core::result::Result<(), PqcoreError> {
    if !READY.load(Ordering::Acquire) {
        return Err(PqcoreError::new(PQCORE_NOT_INITIALIZED, 1));
    }
    with_drbg(|drbg| drbg.generate(out, &[])).map_err(|_| entropy_error())
}

/// Zeroizes the DRBG state and forgets the instantiation.
pub fn zeroize_state() {
    with_drbg(|drbg| *drbg = HmacDrbg::new());
    READY.store(false, Ordering::Release);
}

/// `Rbg` adapter over the process DRBG used by the algorithm entry points.
pub struct DrbgRbg;

impl Rbg for DrbgRbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        generate(out).map_err(|error| match error.code {
            PQCORE_NOT_INITIALIZED => Error::not_initialized(error.detail),
            _ => Error::entropy_failure(error.detail),
        })
    }
}

// ---------------------------------------------------------------------------
// Module-like DRBG entry points bound through the engine table.
// ---------------------------------------------------------------------------

/// `pqcore_module_declare_entropy_source`: validates the class.
///
/// The declaration is an integrator attestation; the shim has no entropy
/// policy of its own, so it only checks the class is one of the documented
/// values and records nothing.
///
/// # Safety
///
/// No pointer is dereferenced; the ABI has no hidden state here.
#[no_mangle]
pub extern "C" fn pqcore_module_declare_entropy_source(
    _handle: u64,
    source_class: u8,
    _assessed_min_entropy_bits: u16,
) -> PqcoreError {
    // Classes 0..=4 are the ABI's documented set (OS CSPRNG, HW TRNG, QRNG,
    // hybrid, test mock). Anything else is refused.
    if source_class > 4 {
        return PqcoreError::invalid_argument(DETAIL_ENTROPY_CLASS);
    }
    PqcoreError::OK
}

/// `pqcore_module_instantiate_drbg`: seeds the shim DRBG from caller seed
/// material only.
///
/// # Safety
///
/// `seed_material` must be valid for `seed_len` reads.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_instantiate_drbg(
    _handle: u64,
    seed_material: *const u8,
    seed_len: u32,
) -> PqcoreError {
    let length = match usize::try_from(seed_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    if length < INSTANTIATE_SEED_MIN {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: the caller guarantees `seed_material` is valid for `length`
    // reads; the helper rejects a null pointer with a non-zero length.
    let material = match unsafe { input(seed_material, length) } {
        Ok(material) => material,
        Err(error) => return error,
    };
    match instantiate_from_seed(material) {
        Ok(()) => PqcoreError::OK,
        Err(error) => error,
    }
}

/// `pqcore_module_reseed`: reseeds (or re-instantiates) the DRBG from at
/// least 32 caller bytes.
///
/// # Safety
///
/// `seed_material` must be valid for `seed_len` reads and `service_out` must
/// be valid for one write.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_reseed(
    _handle: u64,
    seed_material: *const u8,
    seed_len: u32,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let length = match usize::try_from(seed_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    if length < RESEED_SEED_MIN {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: the caller guarantees `seed_material` validity for `length`
    // reads; the helper rejects a null pointer with a non-zero length.
    let material = match unsafe { input(seed_material, length) } {
        Ok(material) => material,
        Err(error) => return error,
    };
    match reseed_from_seed(material) {
        Ok(()) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { set_service(service_out, 0) };
            PqcoreError::OK
        }
        Err(error) => error,
    }
}

/// `pqcore_module_set_entropy_callback`: installs a caller entropy callback
/// and instantiates the DRBG from it.
///
/// # Safety
///
/// `descriptor` must be valid for one read and its callback must follow the
/// pqcore-abi entropy contract for the lifetime of this call.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_set_entropy_callback(
    _handle: u64,
    descriptor: *const PqcoreEntropyCallbackDescriptor,
) -> PqcoreError {
    if descriptor.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: the caller guarantees `descriptor` is valid for one read.
    let descriptor = unsafe { *descriptor };
    match instantiate_from_callback(descriptor) {
        Ok(()) => PqcoreError::OK,
        Err(error) => error,
    }
}

/// `pqcore_module_random_bytes`: fills a caller buffer from the DRBG.
///
/// # Safety
///
/// `out` must be valid for `out_len` writes and `service_out` must be valid
/// for one write.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_random_bytes(
    _handle: u64,
    out: *mut u8,
    out_len: u32,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let length = match usize::try_from(out_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    // SAFETY: the caller guarantees `out` validity for `length` writes; the
    // helper rejects a zero length and a null pointer.
    let target = match unsafe { output(out, length) } {
        Ok(target) => target,
        Err(error) => return error,
    };
    if let Err(error) = crate::stack::guard(crate::stack::need::RANDOM_BYTES) {
        return error;
    }
    match generate(target) {
        Ok(()) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { set_service(service_out, out_len) };
            PqcoreError::OK
        }
        Err(error) => error,
    }
}
