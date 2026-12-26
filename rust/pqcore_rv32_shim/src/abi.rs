//! C ABI mirrors and pointer helpers for the PQCore shim.
//!
//! These types are byte-for-byte the ones in `include/pqfw/abi/pqcore_ffi.hpp`
//! (itself a mirror of PQCore's `pqcore.h`): `repr(C)` structs whose layout is
//! asserted on the C++ side. The shim exports the exact C symbol names so the
//! firmware engine table can bind them without an adapter.
//!
//! The pointer helpers mirror `pqcore-ffi`'s descriptor validation exactly
//! (same status codes, same detail codes, same check order), so a caller
//! cannot distinguish the shim from the real module by probing errors:
//!
//! - `input`: length 0 returns an empty slice even for a null pointer; a
//!   null pointer with a non-zero length is `INVALID_ARGUMENT` detail
//!   `DETAIL_NULL_POINTER`.
//! - `output`: length 0 is `INVALID_LENGTH` detail `DETAIL_NULL_POINTER`; a
//!   null pointer is `INVALID_ARGUMENT` detail `DETAIL_NULL_POINTER`.
//! - `input_buffer` / `output_buffer`: a non-zero `reserved` field is
//!   `INVALID_ARGUMENT` detail `DETAIL_BUFFER_RESERVED`; a failed `usize`
//!   conversion or a length different from the exact expected length is
//!   `INVALID_LENGTH` detail `DETAIL_BUFFER_LENGTH`.

use pqcore_types::Error;

// Status codes, identical to the PQCore C ABI.
pub const PQCORE_OK: i32 = 0;
pub const PQCORE_INVALID_ARGUMENT: i32 = -1;
pub const PQCORE_INVALID_LENGTH: i32 = -2;
pub const PQCORE_OUT_OF_RANGE: i32 = -3;
pub const PQCORE_OVERFLOW: i32 = -4;
pub const PQCORE_UNSUPPORTED: i32 = -5;
pub const PQCORE_NOT_INITIALIZED: i32 = -6;
pub const PQCORE_INVALID_STATE: i32 = -7;
pub const PQCORE_SELF_TEST_FAILED: i32 = -8;
pub const PQCORE_INTEGRITY_FAILED: i32 = -9;
pub const PQCORE_ENTROPY_FAILURE: i32 = -10;
pub const PQCORE_AUTHENTICATION_FAILED: i32 = -11;
pub const PQCORE_INTERNAL: i32 = -12;

// Error details, identical to pqcore-ffi (`error.rs`, `ffi.rs`).
/// Null pointer or failed `usize` conversion in a raw-pointer argument.
pub const DETAIL_NULL_POINTER: u32 = 0x1001;
/// Buffer length mismatch or failed `usize` conversion in a descriptor.
pub const DETAIL_BUFFER_LENGTH: u32 = 0x1301;
/// Non-zero `reserved` field in a buffer descriptor.
pub const DETAIL_BUFFER_RESERVED: u32 = 0x1302;
/// Entropy source class outside the documented 0..=4 set.
pub const DETAIL_ENTROPY_CLASS: u32 = 0x1303;
/// Unknown pre-hash OID for the SLH-DSA pre-hash entry points.
pub const DETAIL_PREHASH: u32 = 0x1305;
/// Null/empty entropy callback descriptor.
pub const DETAIL_ENTROPY_DESCRIPTOR: u32 = 0x1201;

/// Detail attached to the error the stack guard returns. `detail` carries the
/// operation's stack requirement in bytes so a refused call is diagnosable
/// without ever running the operation.
pub const DETAIL_STACK_BUDGET: u32 = 0x5354_4143; // "STAC"

/// `pqcore_error_t`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PqcoreError {
    pub code: i32,
    pub detail: u32,
}

impl PqcoreError {
    pub const OK: Self = Self {
        code: PQCORE_OK,
        detail: 0,
    };

    pub const fn new(code: i32, detail: u32) -> Self {
        Self { code, detail }
    }

    pub const fn invalid_argument(detail: u32) -> Self {
        Self::new(PQCORE_INVALID_ARGUMENT, detail)
    }

    pub const fn invalid_length(detail: u32) -> Self {
        Self::new(PQCORE_INVALID_LENGTH, detail)
    }

    pub const fn ok(self) -> bool {
        self.code == PQCORE_OK
    }
}

/// `pqcore_service_output_t`.
#[repr(C)]
pub struct PqcoreServiceOutput {
    pub indicator: u8,
    pub reserved: [u8; 3],
    pub written: u32,
}

/// `pqcore_buffer_t`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PqcoreBuffer {
    pub data: *mut u8,
    pub len: u32,
    pub reserved: u32,
}

/// `pqcore_const_buffer_t`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PqcoreConstBuffer {
    pub data: *const u8,
    pub len: u32,
    pub reserved: u32,
}

/// `PqcoreEntropyCallbackDescriptor`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PqcoreEntropyCallbackDescriptor {
    pub context: *mut core::ffi::c_void,
    pub fill: Option<unsafe extern "C" fn(*mut core::ffi::c_void, *mut u8, usize) -> i32>,
}

/// Maps a PQCore error onto the ABI status word.
///
/// The detail is PQCore's numeric error detail (a constant code), never
/// key material.
pub fn map_error(error: Error) -> PqcoreError {
    PqcoreError {
        code: error.code().status(),
        detail: error.detail(),
    }
}

/// Records the service output for one successful call.
///
/// The indicator is always "non-approved" (1): this shim performs no module
/// lifecycle, self-tests or validation, so it must never claim approval.
///
/// # Safety
///
/// `out` must be null or valid for one write.
pub unsafe fn set_service(out: *mut PqcoreServiceOutput, written: u32) {
    if !out.is_null() {
        // SAFETY: the caller guarantees `out` is valid for one write.
        unsafe {
            (*out).indicator = 1;
            (*out).reserved = [0; 3];
            (*out).written = written;
        }
    }
}

/// Reads a caller input buffer.
///
/// # Safety
///
/// `buffer.data` must be valid for `buffer.len` reads when non-null.
pub unsafe fn input<'a>(pointer: *const u8, length: usize) -> Result<&'a [u8], PqcoreError> {
    if length == 0 {
        return Ok(&[]);
    }
    if pointer.is_null() {
        return Err(PqcoreError::invalid_argument(DETAIL_NULL_POINTER));
    }
    // SAFETY: the caller guarantees the pointer is valid for `length` reads.
    Ok(unsafe { core::slice::from_raw_parts(pointer, length) })
}

/// Validates a caller output buffer and returns it with exactly `length` bytes.
///
/// # Safety
///
/// `pointer` must be valid for `length` writes when non-null.
pub unsafe fn output<'a>(pointer: *mut u8, length: usize) -> Result<&'a mut [u8], PqcoreError> {
    if length == 0 {
        return Err(PqcoreError::invalid_length(DETAIL_NULL_POINTER));
    }
    if pointer.is_null() {
        return Err(PqcoreError::invalid_argument(DETAIL_NULL_POINTER));
    }
    // SAFETY: the caller guarantees the pointer is valid for `length` writes.
    Ok(unsafe { core::slice::from_raw_parts_mut(pointer, length) })
}

/// Converts a descriptor length, mirroring `pqcore-ffi::descriptor_length`.
fn descriptor_length(len: u32) -> Result<usize, PqcoreError> {
    usize::try_from(len).map_err(|_| PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH))
}

/// Borrows a caller-owned input descriptor of exactly `expected` bytes.
///
/// # Safety
///
/// `buffer.data` must be valid for `buffer.len` reads when non-zero, and the
/// returned slice must not outlive the caller's buffer.
pub unsafe fn input_buffer<'a>(
    buffer: PqcoreConstBuffer,
    expected: usize,
) -> Result<&'a [u8], PqcoreError> {
    if buffer.reserved != 0 {
        return Err(PqcoreError::invalid_argument(DETAIL_BUFFER_RESERVED));
    }
    let length = descriptor_length(buffer.len)?;
    if length != expected {
        return Err(PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH));
    }
    // SAFETY: forwarded from the caller; `input` checks null and length zero.
    unsafe { input(buffer.data, length) }
}

/// Borrows a caller-owned input descriptor of any length.
///
/// # Safety
///
/// Same as [`input_buffer`].
pub unsafe fn input_buffer_any<'a>(buffer: PqcoreConstBuffer) -> Result<&'a [u8], PqcoreError> {
    if buffer.reserved != 0 {
        return Err(PqcoreError::invalid_argument(DETAIL_BUFFER_RESERVED));
    }
    let length = descriptor_length(buffer.len)?;
    // SAFETY: forwarded from the caller.
    unsafe { input(buffer.data, length) }
}

/// Borrows a caller-owned output descriptor of exactly `expected` bytes.
///
/// # Safety
///
/// `buffer.data` must be valid for `buffer.len` writes and must not alias any
/// other live buffer for the duration of the returned slice.
pub unsafe fn output_buffer<'a>(
    buffer: PqcoreBuffer,
    expected: usize,
) -> Result<&'a mut [u8], PqcoreError> {
    if buffer.reserved != 0 {
        return Err(PqcoreError::invalid_argument(DETAIL_BUFFER_RESERVED));
    }
    let length = descriptor_length(buffer.len)?;
    if length != expected {
        return Err(PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH));
    }
    // SAFETY: forwarded from the caller; `output` rejects null and zero length.
    unsafe { output(buffer.data, length) }
}

/// Copies `source` into a caller output slice, checking its capacity.
pub fn write_out(out: &mut [u8], source: &[u8]) -> Result<u32, PqcoreError> {
    if out.len() < source.len() {
        return Err(PqcoreError::invalid_length(DETAIL_BUFFER_LENGTH));
    }
    out[..source.len()].copy_from_slice(source);
    Ok(source.len() as u32)
}
