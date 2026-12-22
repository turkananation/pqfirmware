#ifndef PQFW_ABI_PQFOUNDRY_WIRE_HPP
#define PQFW_ABI_PQFOUNDRY_WIRE_HPP

// ABI mirror of pqfoundry.h (provisioning / ceremony wire contract).
//
// scripts/check_abi_sync.py compiles this header with
// -DPQFW_ABI_HAVE_PQFOUNDRY and the sibling include directory, activating the
// static assertions that compare every mirrored value and layout against the
// generated C header.

#include <cstddef>

#include "pqfw/core/types.hpp"

#if defined(PQFW_ABI_HAVE_PQFOUNDRY)
#include "pqfoundry.h"
#endif

namespace pqfw {
namespace abi {

// Status codes.
inline constexpr i32 kPqfoundryOk = 0;
inline constexpr i32 kPqfoundryInvalidArgument = -1;
inline constexpr i32 kPqfoundryInvalidState = -2;
inline constexpr i32 kPqfoundryLengthMismatch = -4;
inline constexpr i32 kPqfoundryOutOfRange = -5;
inline constexpr i32 kPqfoundryOverflow = -6;
inline constexpr i32 kPqfoundryAuthenticationFailed = -7;
inline constexpr i32 kPqfoundryReplayDetected = -8;
inline constexpr i32 kPqfoundryRollbackDetected = -9;
inline constexpr i32 kPqfoundryQuorumNotMet = -10;
inline constexpr i32 kPqfoundryIndexExhausted = -11;
inline constexpr i32 kPqfoundryPolicyDenied = -12;
inline constexpr i32 kPqfoundryInterrupted = -13;
inline constexpr i32 kPqfoundryUnsupported = -16;
inline constexpr i32 kPqfoundryInternal = -18;

inline constexpr u32 kPqfoundryAbiVersion = 1;
inline constexpr u32 kPqfoundryDigestBytes = 32;

// Ceremony lifecycle states.
inline constexpr u8 kPqfoundryCeremonyDraft = 0;
inline constexpr u8 kPqfoundryCeremonyCollecting = 1;
inline constexpr u8 kPqfoundryCeremonyApproved = 2;
inline constexpr u8 kPqfoundryCeremonyRejected = 3;
inline constexpr u8 kPqfoundryCeremonyExecuted = 4;

// Error value returned by every C entry point.
struct PqfoundryError {
  i32 code;
  u32 detail;
};

// Opaque ceremony handle; zero is never valid.
using PqfoundryCeremony = u64;

// C mirror of one custodian approval.
struct PqfoundryApproval {
  u8 signer_id[16];
  u8 role;
  u8 decision;
  u8 reserved[2];
  u8 transcript_digest[kPqfoundryDigestBytes];
  u8 attestation[64];
};

// Attestation-verification callback. Zero return means valid.
using PqfoundryVerifyFn = i32 (*)(void* context, const u8* signer_id, u8 role,
                                 u8 decision, const u8* transcript_digest,
                                 const u8* attestation);

// ATE attestation verifier passed to finalize.
struct PqfoundryVerifier {
  PqfoundryVerifyFn verify;
  void* context;
};

// C mirror of a finalized ceremony.
struct PqfoundryCeremonyOutcome {
  u8 state;
  u8 approvals;
  u8 rejections;
  u8 reserved;
  u8 audit_digest[kPqfoundryDigestBytes];
};

// C mirror of a quorum policy.
struct PqfoundryQuorumPolicy {
  u8 threshold;
  u8 total;
  u8 max_rejections;
  u8 reserved;
};

// Provisioning entry points used by the firmware scaffold. The remaining
// ceremony calls are bound when pqfoundry integration lands.
extern "C" {
u32 pqfoundry_abi_version(void);
PqfoundryError pqfoundry_ceremony_create(u8 threshold, u8 total,
                                        u8 max_rejections,
                                        PqfoundryCeremony* out);
PqfoundryError pqfoundry_ceremony_destroy(PqfoundryCeremony handle);
PqfoundryError pqfoundry_ceremony_begin(PqfoundryCeremony handle);
PqfoundryError pqfoundry_ceremony_submit(PqfoundryCeremony handle,
                                        const PqfoundryApproval* approval);
}

static_assert(sizeof(PqfoundryError) == 8U, "pqfoundry error must be 8 bytes");
static_assert(sizeof(PqfoundryApproval) == 116U, "approval wire size");
static_assert(sizeof(PqfoundryVerifier) == 16U, "verifier wire size");
static_assert(sizeof(PqfoundryCeremonyOutcome) == 36U, "outcome wire size");
static_assert(sizeof(PqfoundryQuorumPolicy) == 4U, "policy wire size");
static_assert(offsetof(PqfoundryApproval, signer_id) == 0U, "signer id offset");
static_assert(offsetof(PqfoundryApproval, role) == 16U, "role offset");
static_assert(offsetof(PqfoundryApproval, decision) == 17U, "decision offset");
static_assert(offsetof(PqfoundryApproval, reserved) == 18U, "reserved offset");
static_assert(offsetof(PqfoundryApproval, transcript_digest) == 20U,
              "transcript offset");
static_assert(offsetof(PqfoundryApproval, attestation) == 52U,
              "attestation offset");

#if defined(PQFW_ABI_HAVE_PQFOUNDRY)
static_assert(kPqfoundryOk == PQFOUNDRY_OK, "PQFOUNDRY_OK drift");
static_assert(kPqfoundryInvalidArgument == PQFOUNDRY_INVALID_ARGUMENT,
              "PQFOUNDRY_INVALID_ARGUMENT drift");
static_assert(kPqfoundryInvalidState == PQFOUNDRY_INVALID_STATE,
              "PQFOUNDRY_INVALID_STATE drift");
static_assert(kPqfoundryLengthMismatch == PQFOUNDRY_LENGTH_MISMATCH,
              "PQFOUNDRY_LENGTH_MISMATCH drift");
static_assert(kPqfoundryOutOfRange == PQFOUNDRY_OUT_OF_RANGE,
              "PQFOUNDRY_OUT_OF_RANGE drift");
static_assert(kPqfoundryOverflow == PQFOUNDRY_OVERFLOW, "PQFOUNDRY_OVERFLOW drift");
static_assert(kPqfoundryAuthenticationFailed == PQFOUNDRY_AUTHENTICATION_FAILED,
              "PQFOUNDRY_AUTHENTICATION_FAILED drift");
static_assert(kPqfoundryReplayDetected == PQFOUNDRY_REPLAY_DETECTED,
              "PQFOUNDRY_REPLAY_DETECTED drift");
static_assert(kPqfoundryRollbackDetected == PQFOUNDRY_ROLLBACK_DETECTED,
              "PQFOUNDRY_ROLLBACK_DETECTED drift");
static_assert(kPqfoundryQuorumNotMet == PQFOUNDRY_QUORUM_NOT_MET,
              "PQFOUNDRY_QUORUM_NOT_MET drift");
static_assert(kPqfoundryIndexExhausted == PQFOUNDRY_INDEX_EXHAUSTED,
              "PQFOUNDRY_INDEX_EXHAUSTED drift");
static_assert(kPqfoundryPolicyDenied == PQFOUNDRY_POLICY_DENIED,
              "PQFOUNDRY_POLICY_DENIED drift");
static_assert(kPqfoundryInterrupted == PQFOUNDRY_INTERRUPTED,
              "PQFOUNDRY_INTERRUPTED drift");
static_assert(kPqfoundryUnsupported == PQFOUNDRY_UNSUPPORTED,
              "PQFOUNDRY_UNSUPPORTED drift");
static_assert(kPqfoundryInternal == PQFOUNDRY_INTERNAL, "PQFOUNDRY_INTERNAL drift");
static_assert(kPqfoundryAbiVersion == PQFOUNDRY_ABI_VERSION,
              "PQFOUNDRY_ABI_VERSION drift");
static_assert(kPqfoundryDigestBytes == PQFOUNDRY_DIGEST_BYTES,
              "PQFOUNDRY_DIGEST_BYTES drift");
static_assert(kPqfoundryCeremonyDraft == PQFOUNDRY_CEREMONY_DRAFT,
              "PQFOUNDRY_CEREMONY_DRAFT drift");
static_assert(kPqfoundryCeremonyCollecting == PQFOUNDRY_CEREMONY_COLLECTING,
              "PQFOUNDRY_CEREMONY_COLLECTING drift");
static_assert(kPqfoundryCeremonyApproved == PQFOUNDRY_CEREMONY_APPROVED,
              "PQFOUNDRY_CEREMONY_APPROVED drift");
static_assert(kPqfoundryCeremonyRejected == PQFOUNDRY_CEREMONY_REJECTED,
              "PQFOUNDRY_CEREMONY_REJECTED drift");
static_assert(kPqfoundryCeremonyExecuted == PQFOUNDRY_CEREMONY_EXECUTED,
              "PQFOUNDRY_CEREMONY_EXECUTED drift");
static_assert(sizeof(PqfoundryError) == sizeof(pqfoundry_error_t),
              "pqfoundry_error_t size drift");
static_assert(sizeof(PqfoundryApproval) == sizeof(pqfoundry_approval_t),
              "pqfoundry_approval_t size drift");
static_assert(sizeof(PqfoundryVerifier) == sizeof(pqfoundry_verifier_t),
              "pqfoundry_verifier_t size drift");
static_assert(sizeof(PqfoundryCeremonyOutcome) ==
                  sizeof(pqfoundry_ceremony_outcome_t),
              "pqfoundry_ceremony_outcome_t size drift");
static_assert(sizeof(PqfoundryQuorumPolicy) == sizeof(pqfoundry_quorum_policy_t),
              "pqfoundry_quorum_policy_t size drift");
static_assert(offsetof(PqfoundryApproval, attestation) ==
                  offsetof(pqfoundry_approval_t, attestation),
              "pqfoundry_approval_t.attestation drift");
static_assert(offsetof(PqfoundryCeremonyOutcome, audit_digest) ==
                  offsetof(pqfoundry_ceremony_outcome_t, audit_digest),
              "pqfoundry_ceremony_outcome_t.audit_digest drift");
#endif

}  // namespace abi
}  // namespace pqfw

#endif  // PQFW_ABI_PQFOUNDRY_WIRE_HPP
