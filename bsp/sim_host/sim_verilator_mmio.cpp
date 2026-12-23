#include "sim_host/sim_verilator_mmio.hpp"

#if defined(PQFW_HAVE_VERILATOR_CSR)
#include <type_traits>

#include "verilated.h"
#endif

namespace pqfw {
namespace bsp {

VerilatorCsrMmio::VerilatorCsrMmio() noexcept
#if defined(PQFW_HAVE_VERILATOR_CSR)
    : model_()
#endif
{
#if defined(PQFW_HAVE_VERILATOR_CSR)
  // The generated model reads no plusargs; give it a stable synthetic argv so
  // command-line parsing never depends on the test runner's arguments.
  static char program[] = "pqfw_verilator_cosim";
  static char* argv[] = {program, nullptr};
  Verilated::commandArgs(1, argv);

  model_.rst_n = 0;
  model_.mmio_valid = 0;
  model_.mmio_write = 0;
  model_.mmio_addr = 0;
  model_.mmio_wdata = 0;
  model_.acc_ready = 0;
  model_.acc_busy = 0;
  model_.acc_done = 0;
  model_.acc_fault = 0;
  model_.key_vault_locked = 0;
  model_.tamper_sources = 0;
  tick();
  tick();
  model_.rst_n = 1;
  tick();
  // The PQCore testbench keeps the accelerator ready; STATUS.READY then
  // reflects the input rather than a stale zero.
  model_.acc_ready = 1;
#endif
}

#if defined(PQFW_HAVE_VERILATOR_CSR)

void VerilatorCsrMmio::tick() const noexcept {
  model_.clk = 0;
  model_.eval();
  model_.clk = 1;
  model_.eval();
  model_.clk = 0;
  model_.eval();
}

void VerilatorCsrMmio::drive(u32 offset, bool write, u32 data) const noexcept {
  using AddrType = std::remove_reference_t<decltype(model_.mmio_addr)>;
  model_.mmio_valid = 1;
  model_.mmio_write = write ? 1 : 0;
  model_.mmio_addr = static_cast<AddrType>(offset);
  model_.mmio_wdata = data;
}

void VerilatorCsrMmio::idle() const noexcept {
  model_.mmio_valid = 0;
  model_.mmio_write = 0;
  model_.mmio_addr = 0;
  model_.mmio_wdata = 0;
}

void VerilatorCsrMmio::set_accelerator_inputs(bool ready, bool busy, bool done,
                                              bool fault,
                                              bool key_vault_locked) noexcept {
  model_.acc_ready = ready ? 1 : 0;
  model_.acc_busy = busy ? 1 : 0;
  model_.acc_done = done ? 1 : 0;
  model_.acc_fault = fault ? 1 : 0;
  model_.key_vault_locked = key_vault_locked ? 1 : 0;
}

void VerilatorCsrMmio::set_tamper_sources(u32 sources) noexcept {
  using TamperType = std::remove_reference_t<decltype(model_.tamper_sources)>;
  model_.tamper_sources = static_cast<TamperType>(sources & 0xFFU);
  // The RTL tamper latch samples its sources on the clock edge; advance one
  // cycle so a following read observes the latched value.
  tick();
}

#else

void VerilatorCsrMmio::set_accelerator_inputs(bool /*ready*/, bool /*busy*/,
                                              bool /*done*/, bool /*fault*/,
                                              bool /*key_vault_locked*/) noexcept {}

void VerilatorCsrMmio::set_tamper_sources(u32 /*sources*/) noexcept {}

#endif

Result<u32> VerilatorCsrMmio::check_offset(u32 offset, u32 bytes) const noexcept {
  if ((offset % kWordBytes) != 0U) {
    return Error::kInvalidArgument;
  }
  if (offset >= kCsrWindowBytes || bytes > kCsrWindowBytes - offset) {
    return Error::kOutOfRange;
  }
  return offset / kWordBytes;
}

Result<u32> VerilatorCsrMmio::read32(u32 offset) const noexcept {
  const Result<u32> index = check_offset(offset, kWordBytes);
  if (index.is_err()) {
    return index.error();
  }
#if defined(PQFW_HAVE_VERILATOR_CSR)
  drive(offset, false, 0U);
  tick();
  const bool valid = model_.mmio_rvalid != 0;
  const u32 value = model_.mmio_rdata;
  idle();
  tick();
  if (!valid) {
    return Error::kBusy;  // the RTL did not answer: never fabricate a value
  }
  return value;
#else
  return Error::kUnsupported;
#endif
}

Result<void> VerilatorCsrMmio::write32(u32 offset, u32 value) noexcept {
  const Result<u32> index = check_offset(offset, kWordBytes);
  if (index.is_err()) {
    return index.error();
  }
#if defined(PQFW_HAVE_VERILATOR_CSR)
  drive(offset, true, value);
  tick();
  // Registered side effects of the accepted write are visible now: the
  // zeroize strobe is one cycle wide and the doorbell outputs hold the value.
  zeroize_strobe_ = model_.zeroize_strobe;
  h2d_head_ = model_.h2d_head_doorbell;
  h2d_tail_ = model_.h2d_tail_doorbell;
  watchdog_kick_ = model_.watchdog_kick;
  idle();
  tick();
  return {};
#else
  static_cast<void>(value);
  return Error::kUnsupported;
#endif
}

Result<void> VerilatorCsrMmio::read_bytes(u32 offset, ByteSpan out) const noexcept {
  if (out.size() == 0U) {
    return {};
  }
  const Result<u32> index = check_offset(offset, static_cast<u32>(out.size()));
  if (index.is_err()) {
    return index.error();
  }
  usize byte = 0U;
  while (byte < out.size()) {
    const Result<u32> word = read32(offset + static_cast<u32>(byte));
    if (word.is_err()) {
      return word.error();
    }
    for (usize lane = 0U; lane < kWordBytes && byte < out.size(); ++lane) {
      out[byte] = static_cast<u8>((word.value() >> (lane * 8U)) & 0xFFU);
      ++byte;
    }
  }
  return {};
}

Result<void> VerilatorCsrMmio::write_bytes(u32 offset, ConstByteSpan in) noexcept {
  if (in.size() == 0U) {
    return {};
  }
  const Result<u32> index = check_offset(offset, static_cast<u32>(in.size()));
  if (index.is_err()) {
    return index.error();
  }
  for (usize byte = 0U; byte < in.size();) {
    const u32 address = offset + static_cast<u32>(byte);
    u32 word = 0U;
    usize consumed = 0U;
    for (usize lane = 0U; lane < kWordBytes && byte + lane < in.size(); ++lane) {
      word |= static_cast<u32>(in[byte + lane]) << (lane * 8U);
      ++consumed;
    }
    const Result<void> written = write32(address, word);
    if (written.is_err()) {
      return written.error();
    }
    byte += consumed;
  }
  return {};
}

}  // namespace bsp
}  // namespace pqfw
