#ifndef PQFW_BSP_SIM_HOST_SIM_VERILATOR_MMIO_HPP
#define PQFW_BSP_SIM_HOST_SIM_VERILATOR_MMIO_HPP

// Host-simulation MMIO adapter over PQCore's Verilated CSR model.
//
// PQCore owns the RTL (hw/rtl/pqforge_csr.sv) and the Verilator harness
// (hw/sim/verilator). This adapter does not reimplement the register
// behaviour: it drives the same Verilated model through its MMIO slave port
// and returns exactly what the RTL returns. It is a host-simulation transport,
// not the device: no timing, power, tamper or silicon property is claimed.
//
// The model covers the 4 KiB CSR window only. Mailbox, shared-I/O, key-vault
// and OTP offsets are outside this adapter and are rejected with kOutOfRange
// instead of being answered with a fabricated value.
//
// When the build does not link the Verilated model (the default host test
// binary), the adapter is still constructible but every access fails closed
// with kUnsupported: there is no fallback register model and no fake read.

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_mmio.hpp"

#if defined(PQFW_HAVE_VERILATOR_CSR)
#include "Vpqforge_csr.h"
#endif

namespace pqfw {
namespace bsp {

class VerilatorCsrMmio final : public hal::IMmio {
 public:
  // The CSR window is the only region the PQCore CSR stub implements.
  static constexpr u32 kCsrWindowBytes = 0x1000U;
  static constexpr u32 kWordBytes = 4U;

  VerilatorCsrMmio() noexcept;
  VerilatorCsrMmio(const VerilatorCsrMmio&) = delete;
  VerilatorCsrMmio& operator=(const VerilatorCsrMmio&) = delete;
  VerilatorCsrMmio(VerilatorCsrMmio&&) = delete;
  VerilatorCsrMmio& operator=(VerilatorCsrMmio&&) = delete;
  ~VerilatorCsrMmio() = default;

  // True only when the Verilated model is linked into this binary.
  [[nodiscard]] static constexpr bool model_linked() noexcept {
#if defined(PQFW_HAVE_VERILATOR_CSR)
    return true;
#else
    return false;
#endif
  }

  [[nodiscard]] Result<u32> read32(u32 offset) const noexcept override;
  [[nodiscard]] Result<void> write32(u32 offset, u32 value) noexcept override;
  [[nodiscard]] Result<void> read_bytes(u32 offset,
                                        ByteSpan out) const noexcept override;
  [[nodiscard]] Result<void> write_bytes(u32 offset,
                                         ConstByteSpan in) noexcept override;
  [[nodiscard]] u32 window_bytes() const noexcept override {
    return kCsrWindowBytes;
  }

  // Test controls, mirroring the signals the PQCore testbench drives. They are
  // only meaningful when the model is linked; without it they are inert.
  void set_accelerator_inputs(bool ready, bool busy, bool done, bool fault,
                              bool key_vault_locked) noexcept;
  void set_tamper_sources(u32 sources) noexcept;

  // Values sampled during the last accepted bus cycle.
  [[nodiscard]] u32 last_zeroize_strobe() const noexcept { return zeroize_strobe_; }
  [[nodiscard]] u32 h2d_head_doorbell() const noexcept { return h2d_head_; }
  [[nodiscard]] u32 h2d_tail_doorbell() const noexcept { return h2d_tail_; }
  [[nodiscard]] u32 watchdog_kick() const noexcept { return watchdog_kick_; }

 private:
  [[nodiscard]] Result<u32> check_offset(u32 offset, u32 bytes) const noexcept;
#if defined(PQFW_HAVE_VERILATOR_CSR)
  void tick() const noexcept;
  void drive(u32 offset, bool write, u32 data) const noexcept;
  void idle() const noexcept;

  // eval() is not const in the generated model and a read has to advance the
  // clock, so the model is mutable state behind the logical const read path.
  mutable Vpqforge_csr model_;
#endif
  // Sampled during the last accepted write; always present so the query
  // interface is identical with and without the model.
  mutable u32 zeroize_strobe_{0U};
  mutable u32 h2d_head_{0U};
  mutable u32 h2d_tail_{0U};
  mutable u32 watchdog_kick_{0U};
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_VERILATOR_MMIO_HPP
