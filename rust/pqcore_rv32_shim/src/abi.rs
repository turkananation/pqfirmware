//! C ABI mirrors and pointer helpers for the PQCore shim.
//!
//! These types are byte-for-byte the ones in `include/pqfw/abi/pqcore_ffi.hpp`
//! (itself a mirror of PQCore's `pqcore.h`): `repr(C)` structs whose layout is
//! asserted on the C++ side. The shim exports the exact C symbol names so the
//! firmware engine table can bind them without an adapter.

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
pub struct PqcoreBuffer {
    pub data: *mut u8,
    pub len: u32,
    pub reserved: u32,
}

/// `pqcore_const_buffer_t`.
#[repr(C)]
pub struct PqcoreConstBuffer {
    pub data: *const u8,
    pub len: u32,
    pub reserved: u32,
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

/// Records the service output for one call.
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
pub unsafe fn input<'a>(buffer: PqcoreConstBuffer) -> Result<&'a [u8], PqcoreError> {
    let len = buffer.len as usize;
    if len == 0 {
        return Ok(&[]);
    }
    if buffer.data.is_null() {
        return Err(PqcoreError::new(PQCORE_INVALID_ARGUMENT, 1));
    }
    // SAFETY: the caller guarantees the pointer is valid for `len` reads.
    Ok(unsafe { core::slice::from_raw_parts(buffer.data, len) })
}

/// Validates a caller output buffer and returns it with exactly `need` bytes.
///
/// # Safety
///
/// `buffer.data` must be valid for `buffer.len` writes when non-null.
pub unsafe fn output<'a>(buffer: PqcoreBuffer, need: usize) -> Result<&'a mut [u8], PqcoreError> {
    if buffer.data.is_null() {
        return Err(PqcoreError::new(PQCORE_INVALID_ARGUMENT, 1));
    }
    if (buffer.len as usize) < need {
        return Err(PqcoreError::new(PQCORE_INVALID_LENGTH, 1));
    }
    // SAFETY: the caller guarantees the pointer is valid for `buffer.len`
    // writes, and `need <= buffer.len`.
    Ok(unsafe { core::slice::from_raw_parts_mut(buffer.data, need) })
}

/// Copies `source` into a caller output slice, checking its capacity.
pub fn write_out(out: &mut [u8], source: &[u8]) -> Result<u32, PqcoreError> {
    if out.len() < source.len() {
        return Err(PqcoreError::new(PQCORE_INVALID_LENGTH, 2));
    }
    out[..source.len()].copy_from_slice(source);
    Ok(source.len() as u32)
}
