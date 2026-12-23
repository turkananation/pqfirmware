#ifndef PQFW_BOOT_JOURNAL_HANDOFF_HPP
#define PQFW_BOOT_JOURNAL_HANDOFF_HPP

// Signed-leaf handoff between the NVM journal and the boot signer.
//
// The journal guarantees that a leaf index is durably reserved before it can
// be signed. This module is the policy around that handoff:
//
//   reserve -> compare (redundant, CFI-chained) -> sign -> commit
//
// - The comparison between `reserved` and `index` keeps a direct and an
//   inverted copy of the relation; a fault that flips one copy is detected by
//   the other and latches, and the signer is never called afterwards.
// - `index` and `reserved` also keep redundant copies, so a bit flip on the
//   value between the journal and the comparator is a mismatch, not a
//   silently different leaf.
// - A deterministic crash point can be placed at each step to model power
//   loss. After a reboot the journal burns any possibly-signed leaf, so the
//   next signed leaf is never one that was issued before.
//
// The capacitor-backed durability of the NVM itself is covered by the
// journal's write/readback/MAC protocol; this module never trusts a torn slot.

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/nvm_journal.hpp"
#include "pqfw/fault/redundancy.hpp"

namespace pqfw {
namespace boot {

// Signer called with a durably reserved leaf. It must write the auth path
// into `auth_path` and report its length.
class ILeafSigner {
 public:
  ILeafSigner() = default;
  ILeafSigner(const ILeafSigner&) = delete;
  ILeafSigner& operator=(const ILeafSigner&) = delete;
  ILeafSigner(ILeafSigner&&) = delete;
  ILeafSigner& operator=(ILeafSigner&&) = delete;

  [[nodiscard]] virtual Result<void> sign_leaf(u32 leaf, ByteSpan auth_path,
                                              u32& auth_length) noexcept = 0;

 protected:
  ~ILeafSigner() = default;
};

enum class HandoffCrashPoint : u32 {
  kNone = 0,
  kAfterReserve = 1,
  kAfterCompare = 2,
  kAfterSign = 3,
};

class JournalHandoff {
 public:
  static constexpr usize kAuthPathCapacity = crypto::NvmJournal::kAuthPathBytes;

  JournalHandoff(crypto::NvmJournal& journal, ILeafSigner& signer) noexcept;

  JournalHandoff(const JournalHandoff&) = delete;
  JournalHandoff& operator=(const JournalHandoff&) = delete;
  JournalHandoff(JournalHandoff&&) = delete;
  JournalHandoff& operator=(JournalHandoff&&) = delete;
  ~JournalHandoff() = default;

  // One reserve/compare/sign/commit sequence. Returns the signed leaf, or a
  // typed error. After a latched fault every later call refuses.
  [[nodiscard]] Result<u32> run_once() noexcept;

  void set_crash_point(HandoffCrashPoint point) noexcept { crash_point_ = point; }
  [[nodiscard]] HandoffCrashPoint crash_point() const noexcept { return crash_point_; }

  [[nodiscard]] bool fault_latched() const noexcept { return fault_latched_; }
  [[nodiscard]] u32 signed_leaves() const noexcept { return signed_leaves_; }
  [[nodiscard]] u32 latched_faults() const noexcept { return latched_faults_; }

#if defined(PQFW_FAULT_INJECTION)
  // Test-only hooks, each modelling one injected fault.
  void inject_index_bitflip(u32 bit) noexcept;
  void inject_reserved_bitflip(u32 bit) noexcept;
  void inject_comparison_result_flip() noexcept;
  void inject_cfi_step_corruption() noexcept;
#endif

 private:
  [[nodiscard]] bool compare_guarded(u32 reserved, u32 index) noexcept;
  void latch() noexcept;

  crypto::NvmJournal& journal_;
  ILeafSigner& signer_;
  fault::Redundant<u32> reserved_copy_;
  fault::Redundant<u32> index_copy_;
  fault::Redundant<u32> relation_copy_;
  HandoffCrashPoint crash_point_;
  bool fault_latched_;
  u32 signed_leaves_;
  u32 latched_faults_;
#if defined(PQFW_FAULT_INJECTION)
  u32 index_bitflip_;
  u32 reserved_bitflip_;
  bool flip_comparison_result_;
  bool corrupt_cfi_step_;
#endif
};

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_JOURNAL_HANDOFF_HPP
