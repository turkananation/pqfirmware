#ifndef PQFW_PROTOCOL_AUDIT_LOG_HPP
#define PQFW_PROTOCOL_AUDIT_LOG_HPP

// Fixed-capacity audit log with a CRC-32C hash chain.
//
// Records are kept oldest-first for iteration. When the log is full the
// oldest record is dropped and its chain value becomes the verification seed,
// so the retained chain still verifies without unbounded storage.

#include <array>

#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace protocol {

struct AuditRecord {
  u32 sequence;
  u32 event;
  u32 detail;
  u32 timestamp;
  u32 chain;
};

class AuditLog {
 public:
  static constexpr usize kCapacity = pqfw::kAuditLogEntries;

  constexpr AuditLog() noexcept
      : records_{}, head_(0U), count_(0U), seed_(0xFFFFFFFFU), sequence_(0U) {}

  AuditLog(const AuditLog&) = delete;
  AuditLog& operator=(const AuditLog&) = delete;
  AuditLog(AuditLog&&) = delete;
  AuditLog& operator=(AuditLog&&) = delete;
  ~AuditLog() = default;

  [[nodiscard]] Result<void> append(u32 event, u32 detail, u32 timestamp) noexcept;

  [[nodiscard]] usize size() const noexcept { return count_; }

  // 0 is the oldest retained record.
  [[nodiscard]] const AuditRecord& at(usize index) const noexcept;

  [[nodiscard]] Result<void> verify_chain() const noexcept;

  [[nodiscard]] u32 head() const noexcept {
    return (count_ == 0U) ? seed_ : records_[physical(count_ - 1U)].chain;
  }

#if defined(PQFW_FAULT_INJECTION)
  // Test-only hook: corrupts one retained record's chain value.
  void inject_record_corruption_for_test(usize index, u32 chain) noexcept {
    if (index < count_) {
      records_[physical(index)].chain = chain;
    }
  }
#endif

 private:
  [[nodiscard]] usize physical(usize logical) const noexcept {
    return (head_ + logical) % kCapacity;
  }

  std::array<AuditRecord, kCapacity> records_;
  usize head_;
  usize count_;
  u32 seed_;
  u32 sequence_;
};

}  // namespace protocol
}  // namespace pqfw

#endif  // PQFW_PROTOCOL_AUDIT_LOG_HPP
