//! Minimal `no_std` PQCore binding for the freestanding RV32 boot image.
//!
//! The full PQCore C ABI (`pqcore-ffi`) pulls in the std platform and cannot
//! be linked into a `-nostdlib` RV32 image. This crate links only the portable
//! `pqcore-hash` and `pqcore-mldsa` crates and exports two C functions:
//!
//! - [`pqfw_rv32_sha3_256`]  - SHA3-256 over one contiguous buffer.
//! - [`pqfw_rv32_mldsa65_verify`] - ML-DSA-65 verify with a context string.
//!
//! Return value: 0 on success, a negative value on failure. This is a test
//! bring-up binding, not a validated module: no lifecycle, self-tests or
//! service indicator are implemented here. The C++ side keeps the fail-closed
//! engine-table contract.

#![no_std]

use core::panic::PanicInfo;

use pqcore_hash::Sha3_256;
use pqcore_mldsa::{MlDsa65, MlDsa65PublicKey, MlDsa65Signature};

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    // A panic in the RV32 image has no unwinder and no console: park forever.
    // The trap is reported by the watchdog / qemu timeout, never silently
    // continued.
    loop {
        core::hint::spin_loop();
    }
}

/// SHA3-256 of `data[..len]` into `out[..32]`.
///
/// # Safety
///
/// `data` must be valid for `len` reads and `out` for 32 writes.
#[no_mangle]
pub unsafe extern "C" fn pqfw_rv32_sha3_256(data: *const u8, len: u32, out: *mut u8) -> i32 {
    if out.is_null() || (data.is_null() && len != 0) {
        return -1;
    }
    // SAFETY: the caller guarantees the pointer extents documented above.
    let input = unsafe { core::slice::from_raw_parts(data, len as usize) };
    let mut hasher = match Sha3_256::new() {
        Ok(hasher) => hasher,
        Err(_) => return -2,
    };
    if hasher.update(input).is_err() {
        return -3;
    }
    let digest = match hasher.digest() {
        Ok(digest) => digest,
        Err(_) => return -4,
    };
    // SAFETY: the caller guarantees 32 writable bytes at `out`.
    unsafe { core::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len()) };
    0
}

/// ML-DSA-65 verify of `signature` over `context || message`.
///
/// # Safety
///
/// Every pointer must be valid for its corresponding length; the public key
/// must be 1952 bytes and the signature 3309 bytes.
#[no_mangle]
pub unsafe extern "C" fn pqfw_rv32_mldsa65_verify(
    public_key: *const u8,
    public_key_len: u32,
    message: *const u8,
    message_len: u32,
    context: *const u8,
    context_len: u32,
    signature: *const u8,
    signature_len: u32,
) -> i32 {
    if public_key.is_null()
        || signature.is_null()
        || (message.is_null() && message_len != 0)
        || (context.is_null() && context_len != 0)
    {
        return -1;
    }
    // SAFETY: the caller guarantees each pointer is valid for its length.
    let public_key_bytes = unsafe { core::slice::from_raw_parts(public_key, public_key_len as usize) };
    // SAFETY: as above.
    let message_bytes = unsafe { core::slice::from_raw_parts(message, message_len as usize) };
    // SAFETY: as above.
    let context_bytes = unsafe { core::slice::from_raw_parts(context, context_len as usize) };
    // SAFETY: as above.
    let signature_bytes = unsafe { core::slice::from_raw_parts(signature, signature_len as usize) };

    let key = match MlDsa65PublicKey::from_bytes(public_key_bytes) {
        Ok(key) => key,
        Err(_) => return -2,
    };
    let sig = match MlDsa65Signature::from_bytes(signature_bytes) {
        Ok(sig) => sig,
        Err(_) => return -3,
    };
    match MlDsa65::verify(&key, message_bytes, context_bytes, &sig) {
        Ok(()) => 0,
        Err(_) => -4,
    }
}
