#include "pqfw/protocol/audit_log.hpp"

#include "pqfw/core/crc32c.hpp"

namespace pqfw {
namespace protocol {

namespace {

constexpr usize kChainWords = 5U;

u32 compute_chain(u32 sequence, u32 event, u32 detail, u32 timestamp,
                  u32 previous_chain) noexcept {
  const u32 words[kChainWords] = {sequence, event, detail, timestamp,
                                 previous_chain};
  return crc32c_words(words, kChainWords);
}

}  // namespace

Result<void> AuditLog::append(u32 event, u32 detail, u32 timestamp) noexcept {
  if (sequence_ == 0xFFFFFFFFU) {
    return Error::kOverflow;
  }
  ++sequence_;
  const u32 previous = head();
  AuditRecord record{};
  record.sequence = sequence_;
  record.event = event;
  record.detail = detail;
  record.timestamp = timestamp;
  record.chain = compute_chain(record.sequence, record.event, record.detail,
                               record.timestamp, previous);

  if (count_ == kCapacity) {
    // Drop the oldest: its chain becomes the new verification seed.
    seed_ = records_[head_].chain;
    head_ = (head_ + 1U) % kCapacity;
    --count_;
  }
  records_[physical(count_)] = record;
  ++count_;
  return {};
}

const AuditRecord& AuditLog::at(usize index) const noexcept {
  if (index >= count_) {
    trap();
  }
  return records_[physical(index)];
}

Result<void> AuditLog::verify_chain() const noexcept {
  u32 chain = seed_;
  for (usize index = 0U; index < count_; ++index) {
    const AuditRecord& record = records_[physical(index)];
    chain = compute_chain(record.sequence, record.event, record.detail,
                          record.timestamp, chain);
    if (chain != record.chain) {
      return Error::kIntegrityFailed;
    }
  }
  return {};
}

}  // namespace protocol
}  // namespace pqfw
