//! Static BSS scratch for the stack-heavy PQCore operations.
//!
//! Every shim entry point must fit the normative 64 KiB stack floor
//! (ADR 0008). Some PQCore operations have intrinsically large working sets
//! (SLH-DSA's redundant fault-check encoding; the ML-DSA, HQC and FN-DSA
//! workspaces as their crate APIs are added), so the algorithm crates expose
//! caller-owned workspace types and this module owns one static BSS instance
//! behind a single global lease:
//!
//! - the lease is fail-closed: when the scratch is already in use (a
//!   re-entrant call through the C ABI, or two cores), the operation is
//!   refused with `PQCORE_INTERNAL`, detail [`DETAIL_WORKSPACE_BUSY`]. The
//!   scratch is never silently shared;
//! - a lease is an RAII guard: the workspace is volatile-zeroized before the
//!   operation uses it and again when the guard drops, on every exit path
//!   including errors, so no secret residue survives an operation;
//! - the union is never type-punned: a field is only ever accessed through
//!   the lease function that matches it, and only while that lease is held.
//!   Every field type is plain integer/byte arrays (no niches), so the
//!   zeroization writes are well-defined for any resident bytes;
//! - this is static BSS, not stack: it does not make the images RAM-cheaper
//!   than a big stack (the RAM map is documented in
//!   `docs/plans/STACK_BUDGET.md`), and it sits in the same PMP-protected,
//!   non-executable writable data segment as the rest of the image.
//!
//! Host tests do not take this lease: they pass per-test local workspaces
//! through the same `*_with_workspace` functions, so cargo's parallel test
//! threads cannot contend on the single firmware scratch while still
//! exercising the exact production code path.

use core::mem::ManuallyDrop;
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicBool, Ordering};

use pqcore_fndsa::{KeygenWorkspace as FnDsaKeygenWorkspace, SignWorkspace as FnDsaSignWorkspace};
use pqcore_hqc::{
    KemDecapsWorkspace as HqcDecapsWorkspace, KemEncapsWorkspace as HqcEncapsWorkspace,
    KemKeygenWorkspace as HqcKeygenWorkspace,
};
use pqcore_mldsa::engine::{
    KeygenWorkspace as MlDsaKeygenWorkspace, SignWorkspace as MlDsaSignWorkspace,
    VerifyWorkspace as MlDsaVerifyWorkspace,
};
use pqcore_mlkem::{MlKemDecapsWorkspace, MlKemEncapsWorkspace, MlKemKeygenWorkspace};
use pqcore_slhdsa::SignWorkspace;

use crate::abi::{PqcoreError, PQCORE_INTERNAL};

/// Error detail for a refused scratch lease ("SCR1").
pub const DETAIL_WORKSPACE_BUSY: u32 = 0x5343_5231;

/// The typed error returned when the scratch is already in use.
pub fn workspace_busy() -> PqcoreError {
    PqcoreError::new(PQCORE_INTERNAL, DETAIL_WORKSPACE_BUSY)
}

/// Global in-use flag: `false` means the scratch union below is free.
///
/// The firmware images are single-core and single-threaded; this flag guards
/// against re-entrancy (one operation calling another through the C ABI while
/// the first still holds the scratch).
static IN_USE: AtomicBool = AtomicBool::new(false);

/// The static scratch union.
///
/// The size is the largest variant, not the sum: an operation that needs a
/// different kind of scratch reuses the same bytes. Every field is wrapped
/// in `ManuallyDrop` (the compiler's requirement for union fields): the
/// workspaces have no `Drop` glue of their own, and release zeroization is
/// explicit in the lease guards, never drop glue.
#[repr(C)]
union Scratch {
    /// SLH-DSA signing: the redundant fault-check encoding (all variants
    /// share the largest signature size).
    slh_sign: ManuallyDrop<SignWorkspace>,
    /// ML-DSA-44 signing workspace (K=4, L=4).
    mldsa44_sign: ManuallyDrop<MlDsaSignWorkspace<4, 4>>,
    /// ML-DSA-65 signing workspace (K=6, L=5).
    mldsa65_sign: ManuallyDrop<MlDsaSignWorkspace<6, 5>>,
    /// ML-DSA-87 signing workspace (K=8, L=7).
    mldsa87_sign: ManuallyDrop<MlDsaSignWorkspace<8, 7>>,
    /// ML-DSA keygen workspaces (K,L per parameter set).
    mldsa44_keygen: ManuallyDrop<MlDsaKeygenWorkspace<4, 4>>,
    mldsa65_keygen: ManuallyDrop<MlDsaKeygenWorkspace<6, 5>>,
    mldsa87_keygen: ManuallyDrop<MlDsaKeygenWorkspace<8, 7>>,
    /// ML-DSA verify workspaces (K,L per parameter set).
    mldsa44_verify: ManuallyDrop<MlDsaVerifyWorkspace<4, 4>>,
    mldsa65_verify: ManuallyDrop<MlDsaVerifyWorkspace<6, 5>>,
    mldsa87_verify: ManuallyDrop<MlDsaVerifyWorkspace<8, 7>>,
    /// FN-DSA sign workspace (covers 512/1024 MAXN layout).
    fndsa_sign: ManuallyDrop<FnDsaSignWorkspace>,
    /// FN-DSA keygen workspace (caller-owned solver scratch; leased on RV targets).
    fndsa_keygen: ManuallyDrop<FnDsaKeygenWorkspace>,
    /// HQC workspaces (shared across parameter sets; max-sized buffers).
    hqc_keygen: ManuallyDrop<HqcKeygenWorkspace>,
    hqc_encaps: ManuallyDrop<HqcEncapsWorkspace>,
    hqc_decaps: ManuallyDrop<HqcDecapsWorkspace>,
    /// ML-KEM workspaces.
    mlkem_keygen: ManuallyDrop<MlKemKeygenWorkspace>,
    mlkem_encaps: ManuallyDrop<MlKemEncapsWorkspace>,
    mlkem_decaps: ManuallyDrop<MlKemDecapsWorkspace>,
}

// SAFETY: the firmware images are single-core, single-threaded, and every
// access goes through the IN_USE lease taken in a lease function, so no two
// live references into SCRATCH can exist at the same time. The union is only
// ever accessed through the lease function of its active field.
static mut SCRATCH: Scratch = Scratch {
    slh_sign: ManuallyDrop::new(SignWorkspace::new()),
};

/// RAII lease of the SLH-DSA signing workspace.
///
/// Dropping the lease volatile-zeroizes the workspace and releases the
/// global flag, on every exit path.
pub struct SlhSignLease {
    workspace: &'static mut SignWorkspace,
}

impl SlhSignLease {
    /// The leased workspace for the operation to use.
    pub fn workspace(&mut self) -> &mut SignWorkspace {
        self.workspace
    }
}

impl Drop for SlhSignLease {
    fn drop(&mut self) {
        self.workspace.zeroize();
        IN_USE.store(false, Ordering::Release);
    }
}

/// Takes the global lease for SLH-DSA signing, or `None` when the scratch is
/// already in use (the caller must refuse the operation fail-closed with
/// [`workspace_busy`]).
pub fn lease_slh_sign() -> Option<SlhSignLease> {
    if IN_USE
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return None;
    }
    // SAFETY: the compare_exchange above is the only admission point, so this
    // caller owns the scratch exclusively until the returned guard drops.
    // `slh_sign` is the active field of this lease; writing through the
    // reference is well-defined for any resident bytes because the type is
    // plain byte arrays, and the zeroize below means the operation never
    // observes stale data from another variant.
    let workspace = unsafe { &mut **addr_of_mut!(SCRATCH.slh_sign) };
    workspace.zeroize();
    Some(SlhSignLease { workspace })
}

macro_rules! mldsa_sign_lease {
    ($name:ident, $lease:ident, $field:ident, $kk:expr, $ll:expr) => {
        pub struct $lease {
            workspace: &'static mut MlDsaSignWorkspace<$kk, $ll>,
        }

        impl $lease {
            pub fn workspace(&mut self) -> &mut MlDsaSignWorkspace<$kk, $ll> {
                self.workspace
            }
        }

        impl Drop for $lease {
            fn drop(&mut self) {
                self.workspace.zeroize();
                IN_USE.store(false, Ordering::Release);
            }
        }

        pub fn $name() -> Option<$lease> {
            if IN_USE
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return None;
            }
            // SAFETY: exclusive lease acquired above; this field is the active
            // union member for the returned lease, and it is plain integer
            // arrays that are safe to zeroize/write for any resident bytes.
            let workspace = unsafe { &mut **addr_of_mut!(SCRATCH.$field) };
            workspace.zeroize();
            Some($lease { workspace })
        }
    };
}

mldsa_sign_lease!(lease_mldsa44_sign, MlDsa44SignLease, mldsa44_sign, 4, 4);
mldsa_sign_lease!(lease_mldsa65_sign, MlDsa65SignLease, mldsa65_sign, 6, 5);
mldsa_sign_lease!(lease_mldsa87_sign, MlDsa87SignLease, mldsa87_sign, 8, 7);

macro_rules! mldsa_keygen_lease {
    ($name:ident, $lease:ident, $field:ident, $kk:expr, $ll:expr) => {
        pub struct $lease {
            workspace: &'static mut MlDsaKeygenWorkspace<$kk, $ll>,
        }

        impl $lease {
            pub fn workspace(&mut self) -> &mut MlDsaKeygenWorkspace<$kk, $ll> {
                self.workspace
            }
        }

        impl Drop for $lease {
            fn drop(&mut self) {
                self.workspace.zeroize();
                IN_USE.store(false, Ordering::Release);
            }
        }

        pub fn $name() -> Option<$lease> {
            if IN_USE
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return None;
            }
            // SAFETY: exclusive lease acquired above; active union field is
            // plain integer arrays, zeroized before use.
            let workspace = unsafe { &mut **addr_of_mut!(SCRATCH.$field) };
            workspace.zeroize();
            Some($lease { workspace })
        }
    };
}

mldsa_keygen_lease!(
    lease_mldsa44_keygen,
    MlDsa44KeygenLease,
    mldsa44_keygen,
    4,
    4
);
mldsa_keygen_lease!(
    lease_mldsa65_keygen,
    MlDsa65KeygenLease,
    mldsa65_keygen,
    6,
    5
);
mldsa_keygen_lease!(
    lease_mldsa87_keygen,
    MlDsa87KeygenLease,
    mldsa87_keygen,
    8,
    7
);

macro_rules! mldsa_verify_lease {
    ($name:ident, $lease:ident, $field:ident, $kk:expr, $ll:expr) => {
        pub struct $lease {
            workspace: &'static mut MlDsaVerifyWorkspace<$kk, $ll>,
        }

        impl $lease {
            pub fn workspace(&mut self) -> &mut MlDsaVerifyWorkspace<$kk, $ll> {
                self.workspace
            }
        }

        impl Drop for $lease {
            fn drop(&mut self) {
                self.workspace.zeroize();
                IN_USE.store(false, Ordering::Release);
            }
        }

        pub fn $name() -> Option<$lease> {
            if IN_USE
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return None;
            }
            // SAFETY: exclusive lease acquired above; active union field is
            // plain integer arrays, zeroized before use.
            let workspace = unsafe { &mut **addr_of_mut!(SCRATCH.$field) };
            workspace.zeroize();
            Some($lease { workspace })
        }
    };
}

mldsa_verify_lease!(
    lease_mldsa44_verify,
    MlDsa44VerifyLease,
    mldsa44_verify,
    4,
    4
);
mldsa_verify_lease!(
    lease_mldsa65_verify,
    MlDsa65VerifyLease,
    mldsa65_verify,
    6,
    5
);
mldsa_verify_lease!(
    lease_mldsa87_verify,
    MlDsa87VerifyLease,
    mldsa87_verify,
    8,
    7
);

macro_rules! simple_lease {
    ($fn_name:ident, $lease_name:ident, $field:ident, $ty:ty) => {
        pub struct $lease_name {
            workspace: &'static mut $ty,
        }
        impl $lease_name {
            pub fn workspace(&mut self) -> &mut $ty {
                self.workspace
            }
        }
        impl Drop for $lease_name {
            fn drop(&mut self) {
                self.workspace.zeroize();
                IN_USE.store(false, Ordering::Release);
            }
        }
        pub fn $fn_name() -> Option<$lease_name> {
            if IN_USE
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return None;
            }
            // SAFETY: exclusive global lease; active union field is plain byte/integer arrays.
            let workspace = unsafe { &mut **addr_of_mut!(SCRATCH.$field) };
            workspace.zeroize();
            Some($lease_name { workspace })
        }
    };
}

simple_lease!(
    lease_fndsa_sign,
    FnDsaSignLease,
    fndsa_sign,
    FnDsaSignWorkspace
);
simple_lease!(
    lease_fndsa_keygen,
    FnDsaKeygenLease,
    fndsa_keygen,
    FnDsaKeygenWorkspace
);
simple_lease!(
    lease_hqc_keygen,
    HqcKeygenLease,
    hqc_keygen,
    HqcKeygenWorkspace
);
simple_lease!(
    lease_hqc_encaps,
    HqcEncapsLease,
    hqc_encaps,
    HqcEncapsWorkspace
);
simple_lease!(
    lease_hqc_decaps,
    HqcDecapsLease,
    hqc_decaps,
    HqcDecapsWorkspace
);

/// Resets the lease state (test hook for the fail-closed semantics).
#[cfg(test)]
pub fn test_unlock() {
    IN_USE.store(false, Ordering::Release);
}

/// Whether the scratch is currently leased.
#[cfg(test)]
pub fn test_in_use() -> bool {
    IN_USE.load(Ordering::Acquire)
}

macro_rules! simple_lease {
    ($lease:ident, $field:ident, $ty:ty, $acquire:ident) => {
        pub struct $lease {
            workspace: &'static mut $ty,
        }
        impl $lease {
            pub fn workspace(&mut self) -> &mut $ty {
                self.workspace
            }
        }
        impl Drop for $lease {
            fn drop(&mut self) {
                self.workspace.zeroize();
                IN_USE.store(false, Ordering::Release);
            }
        }
        pub fn $acquire() -> Result<$lease, PqcoreError> {
            if IN_USE
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(workspace_busy());
            }
            // SAFETY: the lease owns SCRATCH for the lifetime of the guard.
            let workspace = unsafe { &mut *addr_of_mut!((*addr_of_mut!(SCRATCH)).$field) };
            workspace.zeroize();
            Ok($lease { workspace })
        }
    };
}

simple_lease!(
    MlKemKeygenLease,
    mlkem_keygen,
    MlKemKeygenWorkspace,
    lease_mlkem_keygen
);
simple_lease!(
    MlKemEncapsLease,
    mlkem_encaps,
    MlKemEncapsWorkspace,
    lease_mlkem_encaps
);
simple_lease!(
    MlKemDecapsLease,
    mlkem_decaps,
    MlKemDecapsWorkspace,
    lease_mlkem_decaps
);
