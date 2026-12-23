//! no_std HMAC_DRBG (SP 800-90A, SHA-256) and the firmware entropy callback.
//!
//! The C++ firmware owns the entropy source and supplies it through
//! [`pqfw_entropy_fill`] (declared for C in
//! `include/pqfw/abi/pqcore_shim.h`). The shim never invents randomness: if
//! the callback fails, the DRBG is not instantiated and every dependent
//! operation fails closed with `PQCORE_ENTROPY_FAILURE`.
//!
//! The generator is `pqcore-drbg::HmacDrbg` (no_std, allocation-free). It is
//! held in one process-wide cell because the firmware is single-threaded; no
//! reference to it escapes a call, so there can be no reentrancy.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use pqcore_drbg::HmacDrbg;
use pqcore_types::{traits::Rbg, Error, Result};

use crate::abi::{PqcoreError, PQCORE_ENTROPY_FAILURE, PQCORE_INVALID_ARGUMENT};

/// Entropy bytes requested per instantiate/reseed: 32 bytes entropy plus a
/// 16-byte nonce, the HMAC_DRBG SHA-256 minimum.
const ENTROPY_BYTES: usize = 32;
const NONCE_BYTES: usize = 16;
const SEED_REQUEST_BYTES: usize = ENTROPY_BYTES + NONCE_BYTES;

/// Personalization string bound into every instantiation.
const PERSONALIZATION: &[u8] = b"PQFirmware RISC-V PQCore shim";

// Entropy callback supplied by the C++ firmware.
//
// Contract: fills `out[..len]` with `len` bytes from the platform entropy
// source (on qemu, the firmware's existing test entropy path), returns 0 on
// success and a non-zero value on failure. It must never return success
// without filling the whole buffer. The shim zeroizes the buffer on every
// path after use.
#[cfg(not(test))]
extern "C" {
    fn pqfw_entropy_fill(out: *mut u8, len: u32) -> i32;
}

/// Host-test stand-in: deterministic bytes, clearly not random.
#[cfg(test)]
unsafe fn pqfw_entropy_fill(out: *mut u8, len: u32) -> i32 {
    let mut state = 0x1234_5678_u32;
    for index in 0..len as usize {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        // SAFETY: the caller provides a valid buffer of `len` bytes.
        unsafe { *out.add(index) = (state & 0xFF) as u8 };
    }
    0
}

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

/// Instantiates (or reseeds) the DRBG from the firmware entropy callback.
///
/// `personalization` is optional additional input bound into the seed.
pub fn instantiate(personalization: &[u8]) -> core::result::Result<(), PqcoreError> {
    let mut seed = [0_u8; SEED_REQUEST_BYTES];
    // SAFETY: `seed` is a local array valid for the requested length.
    let status = unsafe { pqfw_entropy_fill(seed.as_mut_ptr(), seed.len() as u32) };
    if status != 0 {
        zeroize(&mut seed);
        return Err(entropy_error());
    }
    let (entropy, nonce) = seed.split_at(ENTROPY_BYTES);
    let result = with_drbg(|drbg| drbg.instantiate(entropy, nonce, personalization));
    zeroize(&mut seed);
    match result {
        Ok(()) => {
            READY.store(true, Ordering::Release);
            Ok(())
        }
        Err(_) => Err(entropy_error()),
    }
}

/// Fills `out` from the DRBG, instantiating it lazily if needed.
pub fn generate(out: &mut [u8]) -> core::result::Result<(), PqcoreError> {
    if !READY.load(Ordering::Acquire) {
        instantiate(PERSONALIZATION)?;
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
        generate(out).map_err(|_| Error::entropy_failure(1))
    }
}

// ---------------------------------------------------------------------------
// Module-like DRBG entry points bound through the engine table.
// ---------------------------------------------------------------------------

/// `pqcore_module_declare_entropy_source`: validates the class.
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
        return PqcoreError::new(PQCORE_INVALID_ARGUMENT, 1);
    }
    PqcoreError::OK
}

/// `pqcore_module_instantiate_drbg`: seeds the shim DRBG.
///
/// The firmware's seed material is bound as personalization input on top of
/// fresh entropy from [`pqfw_entropy_fill`]; it never replaces the entropy
/// source.
///
/// # Safety
///
/// `seed` must be valid for `seed_len` reads.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_instantiate_drbg(
    _handle: u64,
    seed: *const u8,
    seed_len: u32,
) -> PqcoreError {
    if seed.is_null() && seed_len != 0 {
        return PqcoreError::new(PQCORE_INVALID_ARGUMENT, 1);
    }
    let personalization: &[u8] = if seed_len == 0 {
        &[]
    } else {
        // SAFETY: the caller guarantees `seed` is valid for `seed_len` reads.
        unsafe { core::slice::from_raw_parts(seed, seed_len as usize) }
    };
    match instantiate(personalization) {
        Ok(()) => PqcoreError::OK,
        Err(error) => error,
    }
}

/// `pqcore_module_random_bytes`: fills a caller buffer from the DRBG.
///
/// # Safety
///
/// `out` must be valid for `out_len` writes when non-null, and `service_out`
/// must be null or valid for one write.
#[no_mangle]
pub unsafe extern "C" fn pqcore_module_random_bytes(
    _handle: u64,
    out: *mut u8,
    out_len: u32,
    service_out: *mut crate::abi::PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: the caller guarantees the pointer extents; the service record is
    // always written first so a refusal is reported.
    unsafe { crate::abi::set_service(service_out, 0) };
    if let Err(error) = crate::stack::guard(crate::stack::need::RANDOM_BYTES) {
        return error;
    }
    if out.is_null() && out_len != 0 {
        return PqcoreError::new(PQCORE_INVALID_ARGUMENT, 1);
    }
    if out_len == 0 {
        return PqcoreError::OK;
    }
    // SAFETY: the caller guarantees `out` is valid for `out_len` writes.
    let target = unsafe { core::slice::from_raw_parts_mut(out, out_len as usize) };
    match generate(target) {
        Ok(()) => {
            // SAFETY: as above; the length is now known.
            unsafe { crate::abi::set_service(service_out, out_len) };
            PqcoreError::OK
        }
        Err(error) => error,
    }
}
