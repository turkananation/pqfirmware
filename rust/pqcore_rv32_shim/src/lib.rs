//! Minimal `no_std` PQCore binding for the freestanding RV32 boot image.
//!
//! The full PQCore C ABI (`pqcore-ffi`) pulls in the std platform and cannot
//! be linked into a `-nostdlib` RV32 image. This crate links only the portable
//! `pqcore-hash`, `pqcore-mldsa` and `pqcore-lms` crates and exports C
//! functions:
//!
//! - [`pqfw_rv32_sha3_256`]  - SHA3-256 over one contiguous buffer.
//! - [`pqfw_rv32_mldsa65_verify`] - ML-DSA-65 verify with a context string.
//! - [`pqfw_rv32_lms_verify`] / [`pqfw_rv32_hss_verify`] - LMS/HSS verify.
//! - [`pqfw_rv32_hss_levels`] - parse an HSS public key's level count.
//!
//! LMS/HSS and ML-DSA-65 are both available for the RV32 secure boot. LMS/HSS
//! is hash-based and its verification stack is a small fraction of the 64 KiB
//! budget; ML-DSA-65 verify fits too since PQCore reduced its RV32 stack
//! high-water from 116,484 to 46,228 bytes. The image format selects the
//! algorithm, so both remain supported.
//!
//! Return value: 0 on success, a negative value on failure. This is a test
//! bring-up binding, not a validated module: no lifecycle, self-tests or
//! service indicator are implemented here. The C++ side keeps the fail-closed
//! engine-table contract.

#![no_std]

use core::panic::PanicInfo;

use pqcore_hash::Sha3_256;
use pqcore_lms::kernel::PortableLmsKernel;
use pqcore_lms::params::{LmOtsParams, LmsHash, LmsSpec};
use pqcore_lms::lms;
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
    if public_key.is_null()
        || signature.is_null()
        || (message.is_null() && message_len != 0)
    {
        return -1;
    }
    // SAFETY: the caller guarantees each pointer is valid for its length.
    let public_key_bytes =
        unsafe { core::slice::from_raw_parts(public_key, public_key_len as usize) };
    // SAFETY: as above.
    let message_bytes = unsafe { core::slice::from_raw_parts(message, message_len as usize) };
    // SAFETY: as above.
    let signature_bytes =
        unsafe { core::slice::from_raw_parts(signature, signature_len as usize) };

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

/// Parses an HSS public key and writes its level count to `levels_out`.
///
/// # Safety
///
/// `public_key` must be valid for `public_key_len` reads and `levels_out` for
/// one write.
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
    let out_bytes =
        unsafe { core::slice::from_raw_parts_mut(out, out_len as usize) };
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
    let message_bytes =
        unsafe { core::slice::from_raw_parts(message, message_len as usize) };
    // SAFETY: as above.
    let out_bytes =
        unsafe { core::slice::from_raw_parts_mut(out, out_len as usize) };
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
