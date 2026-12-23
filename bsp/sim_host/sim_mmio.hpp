#ifndef PQFW_BSP_SIM_HOST_SIM_MMIO_HPP
#define PQFW_BSP_SIM_HOST_SIM_MMIO_HPP

// Host-simulation MMIO backend for the 64 KiB pqforge_hal window.
//
// This is a functional register model, not a timing or silicon model. It
// enforces the properties the firmware is allowed to rely on:
//   - every access is 4-byte aligned and inside the window;
//   - read-only registers reject writes;
//   - the key vault data register is write-only;
//   - OTP/eFuse bits only change 0 -> 1;
//   - the zeroize strobe clears all key material;
//   - TAMPER_STATUS is write-one-to-clear, ZEROIZE_TRIGGER accepts only its
//     magic value, WATCHDOG_KICK is windowed, FAULT_INJECT_DIAG is refused when
//     the production lock is set, and ring doorbells notify with a generation
//     so a repeated value is never a lost event.
// Offsets come from the generated pqforge_hal header through abi/.

#include <array>

#include "pqfw/abi/pqforge_hal_regs.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_mmio.hpp"

namespace pqfw {
namespace bsp {

// Simulation-visible fault bits (not an ABI contract).
enum class SimFault : u32 {
  kNone = 0U,
  kBus = 1U << 0U,
  kPolicy = 1U << 1U,
  kOtp = 1U << 2U,
};

class SimMmio final : public hal::IMmio {
 public:
  static constexpr u32 kWindowBytes = abi::hal_regs::kAcceleratorWindowBytes;
  static constexpr usize kWindowWords =
      static_cast<usize>(kWindowBytes) / sizeof(u32);
  static constexpr usize kKeySlots = 4U;
  static constexpr usize kKeyWords = 8U;

  SimMmio() noexcept;

  SimMmio(const SimMmio&) = delete;
  SimMmio& operator=(const SimMmio&) = delete;
  SimMmio(SimMmio&&) = delete;
  SimMmio& operator=(SimMmio&&) = delete;
  ~SimMmio() = default;

  [[nodiscard]] Result<u32> read32(u32 offset) const noexcept override;
  [[nodiscard]] Result<void> write32(u32 offset, u32 value) noexcept override;
  [[nodiscard]] Result<void> read_bytes(u32 offset,
                                        ByteSpan out) const noexcept override;
  [[nodiscard]] Result<void> write_bytes(u32 offset,
                                         ConstByteSpan in) noexcept override;
  [[nodiscard]] u32 window_bytes() const noexcept override {
    return kWindowBytes;
  }

  // Test and simulation helpers.
  [[nodiscard]] u32 raw_word(usize index) const noexcept { return window_[index]; }
  [[nodiscard]] u32 faults() const noexcept { return faults_; }
  void clear_faults() noexcept { faults_ = 0U; }
  [[nodiscard]] bool zeroize_requested() const noexcept {
    return zeroize_requested_;
  }
  [[nodiscard]] u32 zeroize_strobes() const noexcept { return zeroize_strobes_; }
  [[nodiscard]] bool key_committed(usize slot) const noexcept {
    return slot < kKeySlots && key_committed_[slot];
  }
  [[nodiscard]] u32 key_word(usize slot, usize word) const noexcept {
    return keys_[slot][word];
  }

  // Tamper latch: hardware sets bits, a W1C write clears them.
  void raise_tamper(u32 sources) noexcept;
  [[nodiscard]] u32 tamper_status() const noexcept { return tamper_latched_; }

  // Interrupt pending bits are hardware-set and software-cleared (W1C); this
  // is the hardware side for tests.
  void raise_irq(u32 bits) noexcept {
    window_[csr_absolute(abi::hal_regs::kCsrIrq) /
            static_cast<u32>(sizeof(u32))] |= bits;
  }

  // Watchdog window. tick() advances the time base.
  void tick(u32 ticks) noexcept;
  [[nodiscard]] bool watchdog_expired() const noexcept { return watchdog_expired_; }
  [[nodiscard]] u32 watchdog_kicks() const noexcept { return watchdog_kicks_; }
  [[nodiscard]] u32 watchdog_violations() const noexcept { return watchdog_violations_; }
  [[nodiscard]] u32 watchdog_elapsed() const noexcept { return watchdog_elapsed_; }

  // Non-production diagnostics.
  [[nodiscard]] bool fault_injection_armed() const noexcept { return fault_inject_armed_; }
  [[nodiscard]] u32 fault_injection_latch() const noexcept { return fault_inject_latch_; }
  [[nodiscard]] bool production_locked() const noexcept { return production_locked_; }
  void set_production_locked(bool locked) noexcept { production_locked_ = locked; }

  // Device side of the ring doorbells. The host owns the H2D head and the D2H
  // tail; the device owns the H2D tail and the D2H head.
  [[nodiscard]] Result<void> device_write_h2d_tail(u32 value) noexcept;
  [[nodiscard]] Result<void> device_write_d2h_head(u32 value) noexcept;
  [[nodiscard]] bool device_take_h2d_head(u32& out) noexcept;
  [[nodiscard]] bool host_take_h2d_tail(u32& out) noexcept;
  [[nodiscard]] bool host_take_d2h_head(u32& out) noexcept;
  [[nodiscard]] bool device_take_d2h_tail(u32& out) noexcept;

  // Absolute window offsets of the regions this model special-cases.
  [[nodiscard]] static constexpr u32 csr_absolute(u32 relative) noexcept {
    return abi::hal_regs::kCsrWindowOffset + relative;
  }
  [[nodiscard]] static constexpr u32 mailbox_absolute(u32 relative) noexcept {
    return abi::hal_regs::kMailboxWindowOffset + relative;
  }
  [[nodiscard]] static constexpr u32 key_vault_absolute(u32 relative) noexcept {
    return abi::hal_regs::kKeyVaultWindowOffset + relative;
  }
  [[nodiscard]] static constexpr u32 reserved_absolute(u32 relative) noexcept {
    return abi::hal_regs::kReservedWindowOffset + relative;
  }
  [[nodiscard]] static constexpr u32 otp_absolute() noexcept {
    return abi::hal_regs::kOtpAbsoluteOffset;
  }

 private:
  struct Doorbell {
    u32 value;
    u32 generation;
    u32 consumed;
  };

  enum DoorbellIndex : usize {
    kH2dHead = 0U,
    kH2dTail = 1U,
    kD2hHead = 2U,
    kD2hTail = 3U,
  };

  [[nodiscard]] Result<usize> index_of(u32 offset, u32 access_bytes) const noexcept;
  void latch(SimFault fault) const noexcept {
    faults_ |= static_cast<u32>(fault);
  }
  void zeroize_keys() noexcept;
  [[nodiscard]] Result<void> write_watchdog(u32 value) noexcept;
  [[nodiscard]] Result<void> write_fault_inject(u32 value, u32 offset) noexcept;
  void publish(usize index, u32 value) noexcept;
  [[nodiscard]] bool take(usize index, u32& out) noexcept;

  std::array<u32, kWindowWords> window_;
  std::array<std::array<u32, kKeyWords>, kKeySlots> keys_;
  std::array<u32, kKeyWords> key_stage_;
  std::array<bool, kKeySlots> key_committed_;
  u32 key_index_;
  u32 key_cursor_;
  bool zeroize_requested_;
  mutable u32 faults_;
  u32 zeroize_strobes_;
  u32 tamper_latched_;
  u32 watchdog_elapsed_;
  u32 watchdog_kicks_;
  u32 watchdog_violations_;
  u32 watchdog_expected_;
  bool watchdog_expired_;
  bool fault_inject_armed_;
  u32 fault_inject_latch_;
  bool production_locked_;
  Doorbell doorbells_[4];
};

static_assert(SimMmio::kWindowBytes == pqfw::kMmioWindowBytes,
              "simulation window must match the firmware MMIO contract");
static_assert(abi::hal_regs::kOtpAbsoluteOffset >=
                  abi::hal_regs::kMailboxWindowOffset +
                      abi::hal_regs::kMailboxWindowBytes,
              "OTP must stay outside the mailbox window");

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_MMIO_HPP
