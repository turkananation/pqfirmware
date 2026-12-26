//! no_std PQCore binding for the freestanding RISC-V boot images (RV32 and
//! RV64).
//!
//! The full PQCore C ABI (`pqcore-ffi`) pulls in the std platform and cannot
//! be linked into a `-nostdlib` image. This crate links the portable no_std
//! PQCore algorithm crates directly and exports the authoritative PQCore C
//! ABI surface the firmware engine table binds:
//!
//! - module lifecycle stubs, SHA-256 / SHA3-256, SHAKE128 / SHAKE256,
//!   Keccak-f[1600] permute, random bytes (HMAC_DRBG SP 800-90A seeded
//!   solely through the C ABI: `instantiate_drbg` / `reseed` /
//!   `set_entropy_callback` caller seed material);
//! - ML-DSA 44/65/87 keygen/sign/verify, ML-KEM 512/768/1024
//!   keygen/encaps/decaps/export_public;
//! - SLH-DSA: all 12 SHA2/SHAKE variants keygen/sign/verify, plus
//!   SHA2-128f pre-hash sign/verify (HashSLH-DSA);
//! - FN-DSA-512/1024 keygen/sign/verify and HQC-128/192/256
//!   keygen/encaps/decaps (experimental, authoritative ABI names);
//! - LMS/HSS verification and the HSS level count.
//!
//! The extra SHA-384/512 and SHA3-384/512 hashes have no authoritative ABI
//! entry; they are exported as `pqfw_shim_*` shim extensions, marked
//! non-approved in their service output, and are never claimed approved.
//!
//! Every export refuses with a typed error when its known stack need cannot
//! fit the declared platform budget (64 KiB floor). Operations with large
//! working sets run through caller-owned workspace types backed by a static
//! BSS scratch behind a fail-closed lease (see [`workspace`]), so the stack
//! frame of every operation stays inside the budget while the RAM cost of
//! the scratch stays visible in the image's BSS. This is a bring-up binding, not a validated
//! module: the service indicator is always non-approved. The C++ side keeps
//! the fail-closed engine-table contract.

#![cfg_attr(not(test), no_std)]
// The real interface of this crate is the C ABI: exports are called from C++
// and several ABI mirror constants exist only for documentation, so rustc's
// dead-code analysis cannot see their uses.
#![allow(dead_code)]

mod abi;
mod measure;
mod ops;
mod rng;
mod stack;
mod workspace;

#[cfg(not(test))]
use core::panic::PanicInfo;

#[cfg(test)]
mod tests;

use pqcore_hash::Sha3_256;
use pqcore_lms::kernel::PortableLmsKernel;
use pqcore_lms::lms;
use pqcore_lms::params::{LmOtsParams, LmsHash, LmsSpec};
use pqcore_mldsa::{MlDsa65, MlDsa65PublicKey, MlDsa65Signature};

/// Parameter set used by the test-only LMS signing export below.
///
/// SHA-256, LM-OTS w=8 (typecode 4), LMS h=5 (typecode 5). A small tree keeps
/// the signer's treehash cheap on qemu; it is a bring-up parameter set, not a
/// product choice.
const TEST_LMS_SPEC: LmsSpec = LmsSpec {
    ots: LmOtsParams::new(LmsHash::Sha256, 8),
    ots_typecode: 4,
    lms_typecode: 5,
    height: 5,
};

/// LMS public-key length for [`TEST_LMS_SPEC`] (24 + n = 56 bytes).
pub const TEST_LMS_PUBLIC_KEY_BYTES: u32 = 56;

/// LMS signature length for [`TEST_LMS_SPEC`] (4 + 1124 + 4 + 160 = 1292).
pub const TEST_LMS_SIGNATURE_BYTES: u32 = 1292;

#[cfg(not(test))]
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
    let public_key_bytes =
        unsafe { core::slice::from_raw_parts(public_key, public_key_len as usize) };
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

/// Shared LMS/HSS verification body.
///
/// # Safety
///
/// Every pointer must be valid for its corresponding length.
unsafe fn lms_family_verify(
    hss: bool,
    public_key: *const u8,
    public_key_len: u32,
    message: *const u8,
    message_len: u32,
    signature: *const u8,
    signature_len: u32,
) -> i32 {
    if public_key.is_null() || signature.is_null() || (message.is_null() && message_len != 0) {
        return -1;
    }
    // SAFETY: the caller guarantees each pointer is valid for its length.
    let public_key_bytes =
        unsafe { core::slice::from_raw_parts(public_key, public_key_len as usize) };
    // SAFETY: as above.
    let message_bytes = unsafe { core::slice::from_raw_parts(message, message_len as usize) };
    // SAFETY: as above.
    let signature_bytes = unsafe { core::slice::from_raw_parts(signature, signature_len as usize) };

    let result = if hss {
        pqcore_lms::hss_verify(public_key_bytes, message_bytes, signature_bytes)
    } else {
        pqcore_lms::verify(public_key_bytes, message_bytes, signature_bytes)
    };
    match result {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// LMS verify of `signature` over `message`.
///
/// # Safety
///
/// Every pointer must be valid for its corresponding length.
#[no_mangle]
pub unsafe extern "C" fn pqfw_rv32_lms_verify(
    public_key: *const u8,
    public_key_len: u32,
    message: *const u8,
    message_len: u32,
    signature: *const u8,
    signature_len: u32,
) -> i32 {
    // SAFETY: forwarded unchanged from this function's contract.
    unsafe {
        lms_family_verify(
            false,
            public_key,
            public_key_len,
            message,
            message_len,
            signature,
            signature_len,
        )
    }
}

/// HSS verify of `signature` over `message`.
///
/// # Safety
///
/// Every pointer must be valid for its corresponding length.
#[no_mangle]
pub unsafe extern "C" fn pqfw_rv32_hss_verify(
    public_key: *const u8,
    public_key_len: u32,
    message: *const u8,
    message_len: u32,
    signature: *const u8,
    signature_len: u32,
) -> i32 {
    // SAFETY: forwarded unchanged from this function's contract.
    unsafe {
        lms_family_verify(
            true,
            public_key,
            public_key_len,
            message,
            message_len,
            signature,
            signature_len,
        )
    }
}

/// Encodes the LMS public key for [`TEST_LMS_SPEC`].
///
/// This is a test-only key path: the seed is caller-provided test material,
/// never a production key. It exists so the RV32 image can exercise real LMS
/// signing and verification on target.
///
/// # Safety
///
/// `id` must be valid for 16 reads, `seed` for 32 reads, and `out` for
/// `TEST_LMS_PUBLIC_KEY_BYTES` writes.
#[no_mangle]
pub unsafe extern "C" fn pqfw_rv32_lms_test_public_key(
    id: *const u8,
    seed: *const u8,
    out: *mut u8,
    out_len: u32,
) -> i32 {
    if id.is_null() || seed.is_null() || out.is_null() {
        return -1;
    }
    if out_len != TEST_LMS_PUBLIC_KEY_BYTES {
        return -2;
    }
    // SAFETY: the caller guarantees the pointer extents documented above.
    let id_bytes: &[u8; 16] = unsafe { &*(id as *const [u8; 16]) };
    // SAFETY: as above.
    let seed_bytes = unsafe { core::slice::from_raw_parts(seed, 32) };
    // SAFETY: as above.
    let out_bytes = unsafe { core::slice::from_raw_parts_mut(out, out_len as usize) };
    match lms::encode_public_key(
        &PortableLmsKernel::new(),
        TEST_LMS_SPEC,
        id_bytes,
        seed_bytes,
        out_bytes,
    ) {
        Ok(()) => 0,
        Err(_) => -3,
    }
}

/// Signs `message` at leaf `q` with the test LMS spec and writes the signature.
///
/// Test-only: the caller owns the test seed and the leaf index. Production
/// signing must go through the stateful-signature journal so a leaf is never
/// reused.
///
/// # Safety
///
/// `id` must be valid for 16 reads, `seed` for 32 reads, `randomizer` for 32
/// reads, `message` for `message_len` reads, and `out` for
/// `TEST_LMS_SIGNATURE_BYTES` writes.
#[no_mangle]
pub unsafe extern "C" fn pqfw_rv32_lms_test_sign(
    id: *const u8,
    seed: *const u8,
    q: u32,
    randomizer: *const u8,
    message: *const u8,
    message_len: u32,
    out: *mut u8,
    out_len: u32,
) -> i32 {
    if id.is_null()
        || seed.is_null()
        || randomizer.is_null()
        || out.is_null()
        || (message.is_null() && message_len != 0)
    {
        return -1;
    }
    if out_len != TEST_LMS_SIGNATURE_BYTES {
        return -2;
    }
    // SAFETY: the caller guarantees the pointer extents documented above.
    let id_bytes: &[u8; 16] = unsafe { &*(id as *const [u8; 16]) };
    // SAFETY: as above.
    let seed_bytes = unsafe { core::slice::from_raw_parts(seed, 32) };
    // SAFETY: as above.
    let randomizer_bytes = unsafe { core::slice::from_raw_parts(randomizer, 32) };
    // SAFETY: as above.
    let message_bytes = unsafe { core::slice::from_raw_parts(message, message_len as usize) };
    // SAFETY: as above.
    let out_bytes = unsafe { core::slice::from_raw_parts_mut(out, out_len as usize) };
    match lms::sign(
        &PortableLmsKernel::new(),
        TEST_LMS_SPEC,
        id_bytes,
        seed_bytes,
        q,
        randomizer_bytes,
        message_bytes,
        out_bytes,
    ) {
        Ok(()) => 0,
        Err(_) => -3,
    }
}

/// Parses an HSS public key and writes its level count to `levels_out`.
///
/// # Safety
///
/// `public_key` must be valid for `public_key_len` reads and `levels_out` for
/// one write.
#[no_mangle]
pub unsafe extern "C" fn pqfw_rv32_hss_levels(
    public_key: *const u8,
    public_key_len: u32,
    levels_out: *mut u32,
) -> i32 {
    if public_key.is_null() || levels_out.is_null() {
        return -1;
    }
    // SAFETY: the caller guarantees the pointer extents documented above.
    let key = unsafe { core::slice::from_raw_parts(public_key, public_key_len as usize) };
    match pqcore_lms::hss::levels(key) {
        Ok(levels) => {
            // SAFETY: `levels_out` is non-null and valid for one write.
            unsafe { *levels_out = levels as u32 };
            0
        }
        Err(_) => -2,
    }
}
