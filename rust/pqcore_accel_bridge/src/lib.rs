//! C bridge to PQCore's software accelerator implementations.
//!
//! The PQCore accelerator traits live in `pqcore-hw-backend`. This crate
//! instantiates the bit-identical software backends and exposes a small,
//! checked C ABI; the C++ firmware HAL (`hal::PqcoreSoftwareKernel`) calls it.
//!
//! Every entry point validates its pointers and counts and returns a stable
//! status: 0 success, 1 null pointer, 2 bad count, 3 unsupported. No result is
//! ever approximated.

#![no_std]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::slice;

use pqcore_hash::keccak::State;
use pqcore_hw_backend::KernelRepresentation;
use pqcore_hw_backend::keccak::{
    KeccakAccelerator, KeccakOperation, SoftwareKeccakAccelerator,
};

// The bridge is no_std and is linked into a C++ binary, so it owns its panic
// path. A panic means a violated invariant: stop rather than continue.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// The call succeeded.
pub const STATUS_OK: u32 = 0;
/// A required pointer was null.
pub const STATUS_NULL: u32 = 1;
/// A count was zero, too large, or not a supported shape.
pub const STATUS_COUNT: u32 = 2;
/// The operation is not supported by this bridge.
pub const STATUS_UNSUPPORTED: u32 = 3;

/// ABI version of the bridge entry points.
#[no_mangle]
pub extern "C" fn pqfw_pqcore_accel_abi() -> u32 {
    1
}

fn run_keccak(
    accelerator: &SoftwareKeccakAccelerator,
    operation: KeccakOperation,
    states: &mut [&mut State],
) -> u32 {
    accelerator
        .execute(operation, KernelRepresentation::Plain, states)
        .map_or(STATUS_UNSUPPORTED, |()| STATUS_OK)
}

/// Applies `count` Keccak-f[1600] permutations to `states` in place.
///
/// `states` must hold `count * 25` `u64` words. `count` is 1, 2 or 4, the
/// shapes supported by PQCore's `KeccakAccelerator`.
///
/// # Safety
///
/// `states` must point to `count * 25` writable `u64` words.
#[no_mangle]
pub unsafe extern "C" fn pqfw_pqcore_keccak_permute(states: *mut u64, count: u32) -> u32 {
    if states.is_null() {
        return STATUS_NULL;
    }
    let count = count as usize;
    let operation = match count {
        1 => KeccakOperation::Permute,
        2 => KeccakOperation::PermuteX2,
        4 => KeccakOperation::PermuteX4,
        _ => return STATUS_COUNT,
    };
    let words = match count.checked_mul(25) {
        Some(words) => words,
        None => return STATUS_COUNT,
    };
    // SAFETY: the caller guarantees `states` points to `count * 25` writable
    // u64 words for the duration of the call.
    let raw = unsafe { slice::from_raw_parts_mut(states, words) };
    let accelerator = SoftwareKeccakAccelerator::new();

    // Split the buffer into non-overlapping 25-word states first; taking
    // several &mut from one slice in a single expression is rejected.
    let (chunk0, rest) = raw.split_at_mut(25);
    let Ok(state0) = <&mut [u64; 25]>::try_from(chunk0) else {
        return STATUS_COUNT;
    };
    if count == 1 {
        return run_keccak(&accelerator, operation, &mut [state0]);
    }
    let (chunk1, rest) = rest.split_at_mut(25);
    let Ok(state1) = <&mut [u64; 25]>::try_from(chunk1) else {
        return STATUS_COUNT;
    };
    if count == 2 {
        return run_keccak(&accelerator, operation, &mut [state0, state1]);
    }
    let (chunk2, rest) = rest.split_at_mut(25);
    let (chunk3, _) = rest.split_at_mut(25);
    let (Ok(state2), Ok(state3)) = (
        <&mut [u64; 25]>::try_from(chunk2),
        <&mut [u64; 25]>::try_from(chunk3),
    ) else {
        return STATUS_COUNT;
    };
    run_keccak(&accelerator, operation, &mut [state0, state1, state2, state3])
}
