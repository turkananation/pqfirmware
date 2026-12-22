#ifndef PQFirmware_HAL_HPP
#define PQFirmware_HAL_HPP

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

#include "pqfirmware/fault.hpp"
#include "pqfirmware/register_map.hpp"
#include "pqfirmware/ring.hpp"
#include "pqfirmware/status.hpp"

namespace pqfirmware {

// Host simulation of the 64 KiB PQForge accelerator window defined by the
// generated pqforge_hal register contract (schema version 1).
//
// Access model: the window is an array of std::atomic 32-bit words accessed
// with relaxed ordering. That stands in for volatile MMIO in the host
// simulation (it is never elided and is race-free under the sanitizers); on a
// real target the same window would be volatile device memory, and the ring
// indices alone carry acquire/release ordering.
//
// Rules modelled from the integration roadmap:
// - hardware is not trusted to behave: every offset is bounds- and
//   alignment-checked before access;
// - faults are sticky and latch;
// - the key vault is write-only and its zeroize strobe is a request, never a
//   confirmation (schema version 1 has no completion bit);
// - OTP/eFuse storage is one-way: bits may only be set, never cleared.
//
// Schema version 1 defines no tamper, watchdog, or fault-injection registers.
// Those sources exist only as simulation control (inject_fault and the
// command-router watchdog); no MMIO offset is invented for them.
class SimulatedHal {
 public:
  static constexpr std::uint32_t kWindowBytes = hal_regs::kAcceleratorWindowBytes;
  static constexpr std::size_t kWindowWords =
      static_cast<std::size_t>(kWindowBytes) / sizeof(std::uint32_t);
  // Host-simulation key-vault budget: the schema fixes the window, not the
  // number or width of key slots.
  static constexpr std::size_t kKeySlots = 4U;
  static constexpr std::size_t kKeyWords = 8U;

  static_assert(kH2dRingAbsoluteOffset + hal_regs::kH2dRingBytes <= kWindowBytes,
                "H2D ring must lie inside the accelerator window");
  static_assert(kD2hRingAbsoluteOffset + hal_regs::kD2hRingBytes <= kWindowBytes,
                "D2H ring must lie inside the accelerator window");
  static_assert(kOtpAbsoluteOffset + hal_regs::kOtpBytes <= kWindowBytes,
                "OTP array must lie inside the accelerator window");
  static_assert((kH2dRingAbsoluteOffset % 4U) == 0U, "H2D ring alignment");
  static_assert((kD2hRingAbsoluteOffset % 4U) == 0U, "D2H ring alignment");
  static_assert(kOtpAbsoluteOffset >=
                    hal_regs::kMailboxWindowOffset + hal_regs::kMailboxWindowBytes,
                "OTP must never live in the mailbox window");

  SimulatedHal() noexcept;
  SimulatedHal(const SimulatedHal&) = delete;
  SimulatedHal& operator=(const SimulatedHal&) = delete;
  SimulatedHal(SimulatedHal&&) = delete;
  SimulatedHal& operator=(SimulatedHal&&) = delete;
  ~SimulatedHal() = default;

  // Raw 32-bit window access by byte offset. Offsets must be 4-byte aligned
  // and lie inside the 64 KiB window.
  [[nodiscard]] Status read32(std::uint32_t offset, std::uint32_t& out) const noexcept;
  [[nodiscard]] Status write32(std::uint32_t offset, std::uint32_t value) noexcept;

  [[nodiscard]] Status read_register(Register reg, std::uint32_t& out) const noexcept;
  [[nodiscard]] Status write_register(Register reg, std::uint32_t value) noexcept;
  [[nodiscard]] std::uint32_t register_word(Register reg) const noexcept;

  // Shared I/O window access by byte offset (4-byte aligned words).
  [[nodiscard]] Status write_shared_io(std::uint32_t byte_offset,
                                       std::uint32_t value) noexcept;
  [[nodiscard]] Status read_shared_io(std::uint32_t byte_offset,
                                      std::uint32_t& out) const noexcept;

  // Ring storage views into the MMIO window at the generated ring offsets.
  // Head/tail are ring-local state: schema version 1 defines no doorbell
  // registers for them.
  [[nodiscard]] std::atomic<std::uint32_t>* h2d_slot_storage() noexcept;
  [[nodiscard]] std::atomic<std::uint32_t>* d2h_slot_storage() noexcept;

  // Loads a complete key into a vault slot (index, words, commit).
  [[nodiscard]] Status load_key(std::size_t slot,
                                const std::array<std::uint32_t, kKeyWords>& key) noexcept;

  // Requests key-vault zeroization. There is no completion status to observe,
  // so callers may only report "requested".
  [[nodiscard]] Status request_key_vault_zeroize() noexcept;
  [[nodiscard]] bool key_vault_zeroize_requested() const noexcept;

  // The router acknowledges the pending zeroize strobe exactly once.
  [[nodiscard]] bool consume_zeroize_strobe() noexcept;

  // Latches a sticky fault. inject_fault is the simulation control that stands
  // in for the tamper/watchdog/fault-inject registers schema version 1 lacks.
  void latch_fault(FaultCode code) noexcept;
  void inject_fault(FaultCode code) noexcept;
  [[nodiscard]] std::uint32_t fault() const noexcept;

  // Clears the fault latch. Refuses until key-vault zeroization was requested.
  [[nodiscard]] Status clear_fault() noexcept;

  // Device-side maintenance of the status and interrupt registers. These are
  // not host MMIO writes.
  void set_status_bits(std::uint32_t bits) noexcept;
  void clear_status_bits(std::uint32_t bits) noexcept;
  void raise_irq(std::uint32_t bits) noexcept;
  [[nodiscard]] std::uint32_t irq_pending() const noexcept;

 private:
  [[nodiscard]] Status window_index(std::uint32_t offset, std::size_t& index) const noexcept;
  void reset_registers() noexcept;

  std::array<std::atomic<std::uint32_t>, kWindowWords> window_{};
  std::array<std::array<std::uint32_t, kKeyWords>, kKeySlots> keys_{};
  std::uint32_t key_index_ = 0U;
  std::uint32_t key_cursor_ = 0U;
  bool key_committed_ = false;
  std::uint32_t fault_ = 0U;
  std::uint32_t status_bits_ = 0U;
  std::uint32_t irq_pending_ = 0U;
  bool zeroize_requested_ = false;
  bool zeroize_pending_ = false;
};

}  // namespace pqfirmware

#endif  // PQFirmware_HAL_HPP
