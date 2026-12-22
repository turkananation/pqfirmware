#ifndef PQFW_BSP_COMMON_LINKER_SYMBOLS_HPP
#define PQFW_BSP_COMMON_LINKER_SYMBOLS_HPP

// Symbols exported by linker/host_sim.ld (and the silicon scripts).
//
// These are only resolved when the firmware ELF is linked with the matching
// linker script. Host unit tests that do not link the script must not call
// these accessors. Extern "C" keeps the names unmangled so the script's
// PROVIDE() assignments bind directly.

#include "pqfw/core/types.hpp"

extern "C" {
extern pqfw::u8 _sstack[];
extern pqfw::u8 _estack[];
extern pqfw::u8 _scsp[];
extern pqfw::u8 _ecsp[];
extern pqfw::u8 _scanary_start[];
extern pqfw::u8 _scanary_end[];
extern const pqfw::uptr _stack_size;
}

namespace pqfw {
namespace bsp {

class LinkerSymbols {
 public:
  LinkerSymbols() = delete;

  [[nodiscard]] static const u8* stack_base() noexcept { return _sstack; }
  [[nodiscard]] static u8* stack_top() noexcept { return _estack; }
  [[nodiscard]] static usize stack_bytes() noexcept {
    return static_cast<usize>(_estack - _sstack);
  }
  [[nodiscard]] static const u8* csp_base() noexcept { return _scsp; }
  [[nodiscard]] static u8* csp_end() noexcept { return _ecsp; }
  [[nodiscard]] static usize csp_bytes() noexcept {
    return static_cast<usize>(_ecsp - _scsp);
  }
  [[nodiscard]] static const u8* canary_start() noexcept { return _scanary_start; }
  [[nodiscard]] static const u8* canary_end() noexcept { return _scanary_end; }
  [[nodiscard]] static usize declared_stack_bytes() noexcept {
    return static_cast<usize>(_stack_size);
  }
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_COMMON_LINKER_SYMBOLS_HPP
