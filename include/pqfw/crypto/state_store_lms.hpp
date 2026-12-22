#ifndef PQFW_CRYPTO_STATE_STORE_LMS_HPP
#define PQFW_CRYPTO_STATE_STORE_LMS_HPP

// LMS/XMSS one-time-signature index store with Reserve-Burn-Commit.
//
// The invariant is that an OTS leaf index is never reused, even across a
// power loss between any two steps. The record in NVM is self-describing
// (magic, index, complement, CRC-32C) and every write is read back. An
// ambiguous record permanently retires the key slot instead of guessing.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_nvm.hpp"

namespace pqfw {
namespace crypto {

enum class LmsStoreState : u8 {
  kUninitialized = 0,
  kIdle = 1,
  kReserved = 2,
  kBurned = 3,
  kCommitted = 4,
  kRetired = 5,
};

class LmsStateStore {
 public:
  static constexpr usize kRecordBytes = 16U;

  LmsStateStore(hal::INvm& nvm, u32 record_offset) noexcept;

  LmsStateStore(const LmsStateStore&) = delete;
  LmsStateStore& operator=(const LmsStateStore&) = delete;
  LmsStateStore(LmsStateStore&&) = delete;
  LmsStateStore& operator=(LmsStateStore&&) = delete;
  ~LmsStateStore() = default;

  // Reads and validates the persisted record. A torn or inconsistent record
  // retires the store.
  [[nodiscard]] Result<void> initialize() noexcept;

  // Phase 1: marks committed + 1 as reserved in volatile state only.
  [[nodiscard]] Result<void> reserve_next() noexcept;

  // Phase 2: writes the reserved index to NVM and syncs.
  [[nodiscard]] Result<void> burn() noexcept;

  // Phase 3: reads the record back and requires index > previous committed.
  [[nodiscard]] Result<void> commit() noexcept;

  // Retires the store after an ambiguous write.
  void abort() noexcept;

  [[nodiscard]] u32 committed_index() const noexcept { return committed_; }
  [[nodiscard]] u32 reserved_index() const noexcept { return reserved_; }
  [[nodiscard]] LmsStoreState state() const noexcept { return state_; }
  [[nodiscard]] bool is_retired() const noexcept { return state_ == LmsStoreState::kRetired; }
  [[nodiscard]] bool is_consistent() const noexcept {
    return committed_inverted_ == ~committed_;
  }

 private:
  [[nodiscard]] Result<void> read_record(u32& index, bool& valid) noexcept;
  [[nodiscard]] Result<void> write_record(u32 index) noexcept;

  hal::INvm& nvm_;
  u32 record_offset_;
  u32 committed_;
  u32 committed_inverted_;
  u32 reserved_;
  LmsStoreState state_;
};

}  // namespace crypto
}  // namespace pqfw

#endif  // PQFW_CRYPTO_STATE_STORE_LMS_HPP
