#include "pqfw/boot/journal_handoff.hpp"

#include <array>

#include "pqfw/fault/fi_guards.hpp"

namespace pqfw {
namespace boot {

JournalHandoff::JournalHandoff(crypto::NvmJournal& journal,
                               ILeafSigner& signer) noexcept
    : journal_(journal), signer_(signer), reserved_copy_(), index_copy_(),
      relation_copy_(), crash_point_(HandoffCrashPoint::kNone),
      fault_latched_(false), signed_leaves_(0U), latched_faults_(0U)
#if defined(PQFW_FAULT_INJECTION)
      , index_bitflip_(0xFFFFFFFFU), reserved_bitflip_(0xFFFFFFFFU),
      flip_comparison_result_(false), corrupt_cfi_step_(false)
#endif
{}

void JournalHandoff::latch() noexcept {
  fault_latched_ = true;
  if (latched_faults_ != 0xFFFFFFFFU) {
    ++latched_faults_;
  }
}

bool JournalHandoff::compare_guarded(u32 reserved, u32 index) noexcept {
#if defined(PQFW_FAULT_INJECTION)
  // A bit flip on the value as seen by the comparator. The redundant copies
  // hold the journal's own values, so the mismatch is detected below.
  if (index_bitflip_ < 32U) {
    index ^= (1U << index_bitflip_);
  }
  if (reserved_bitflip_ < 32U) {
    reserved ^= (1U << reserved_bitflip_);
  }
#endif
  // Redundant value copies: both halves must agree with each other and with
  // the value the comparator is about to use.
  if (!reserved_copy_.is_consistent() || !index_copy_.is_consistent() ||
      reserved_copy_.value() != reserved || index_copy_.value() != index) {
    latch();
    return false;
  }

  // Direct and inverted forms of the reservation relation. A fault that flips
  // one result leaves the two forms inconsistent.
  const bool direct =
      (reserved != 0xFFFFFFFFU) && ((reserved + 1U) == index);
  const bool inverted =
      (reserved == 0xFFFFFFFFU) || ((reserved + 1U) != index);
  if (direct == inverted) {
    latch();
    return false;
  }
  if (!relation_copy_.set(direct ? 1U : 0U)) {
    latch();
    return false;
  }
#if defined(PQFW_FAULT_INJECTION)
  if (flip_comparison_result_) {
    flip_comparison_result_ = false;
    // Corrupt the shadow copy so the redundant pair disagrees.
    relation_copy_.inject_corruption_for_test((~relation_copy_.value()) ^ 1U);
  }
#endif
  if (!relation_copy_.is_consistent() ||
      relation_copy_.value() != (direct ? 1U : 0U)) {
    latch();
    return false;
  }
  if (!direct) {
    latch();
    return false;
  }
  return true;
}

Result<u32> JournalHandoff::run_once() noexcept {
  if (fault_latched_) {
    return Error::kFaultLatched;
  }

  fault::CfiTokenGuard token(fault::kHandoffCfiInitial);
  token.step(fault::kHandoffCfiStepReserve);
#if defined(PQFW_FAULT_INJECTION)
  if (corrupt_cfi_step_) {
    corrupt_cfi_step_ = false;
    token.step(fault::kHandoffCfiStepCompare);
  }
#endif
  if (token.token() != fault::kHandoffCfiAfterReserve) {
    latch();
    return Error::kFaultLatched;
  }

  if (crash_point_ == HandoffCrashPoint::kAfterReserve) {
    return Error::kTimeout;  // simulated power loss after the durable reserve
  }
  Result<crypto::ReservationToken> reservation = journal_.reserve();
  if (reservation.is_err()) {
    return reservation.error();
  }
  const u32 leaf = reservation.value().index();
  if (!reserved_copy_.set(journal_.reserved_index()) ||
      !index_copy_.set(journal_.committed_index())) {
    latch();
    return Error::kFaultLatched;
  }

  token.step(fault::kHandoffCfiStepCompare);
  if (token.token() != fault::kHandoffCfiAfterCompare) {
    latch();
    return Error::kFaultLatched;
  }
  if (!compare_guarded(journal_.reserved_index(), journal_.committed_index())) {
    return Error::kFaultLatched;
  }
  if (crash_point_ == HandoffCrashPoint::kAfterCompare) {
    return Error::kTimeout;
  }

  token.step(fault::kHandoffCfiStepSign);
  if (token.token() != fault::kHandoffCfiAfterSign) {
    latch();
    return Error::kFaultLatched;
  }
  std::array<u8, kAuthPathCapacity> auth{};
  u32 auth_length = 0U;
  const Result<void> signature =
      signer_.sign_leaf(leaf, ByteSpan(auth.data(), auth.size()), auth_length);
  if (signature.is_err()) {
    return signature.error();
  }
  if (auth_length > auth.size()) {
    latch();
    return Error::kFaultLatched;
  }
  if (signed_leaves_ != 0xFFFFFFFFU) {
    ++signed_leaves_;
  }
  if (crash_point_ == HandoffCrashPoint::kAfterSign) {
    return Error::kTimeout;  // the leaf is signed but not committed
  }

  token.step(fault::kHandoffCfiStepCommit);
  if (!token.validate(fault::kHandoffCfiFinal)) {
    latch();
    return Error::kFaultLatched;
  }

  crypto::ReservationToken moved = static_cast<crypto::ReservationToken&&>(reservation.value());
  const Result<void> committed = journal_.commit(
      static_cast<crypto::ReservationToken&&>(moved),
      ConstByteSpan(auth.data(), auth_length));
  if (committed.is_err()) {
    return committed.error();
  }
  return leaf;
}

#if defined(PQFW_FAULT_INJECTION)
void JournalHandoff::inject_index_bitflip(u32 bit) noexcept {
  index_bitflip_ = (bit < 32U) ? bit : 0xFFFFFFFFU;
}

void JournalHandoff::inject_reserved_bitflip(u32 bit) noexcept {
  reserved_bitflip_ = (bit < 32U) ? bit : 0xFFFFFFFFU;
}

void JournalHandoff::inject_comparison_result_flip() noexcept {
  flip_comparison_result_ = true;
}

void JournalHandoff::inject_cfi_step_corruption() noexcept {
  corrupt_cfi_step_ = true;
}
#endif

}  // namespace boot
}  // namespace pqfw
