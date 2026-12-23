#ifndef PQFW_FAULT_TRAP_ROUTER_HPP
#define PQFW_FAULT_TRAP_ROUTER_HPP

// Architecture-independent trap classification.
//
// A BSP trap vector decodes the CPU's cause register and hands the stripped
// cause here: this layer decides whether the trap is a timer tick, a service
// call, or a fault, and which FaultCode it maps to. The fault response itself
// stays in FaultHandler, so the BSP never invents a policy of its own.

#include "pqfw/core/types.hpp"
#include "pqfw/fault/fault_handler.hpp"

namespace pqfw {
namespace fault {

enum class TrapDisposition : u8 {
  kTimerTick = 0,
  kServiceCall = 1,
  kFault = 2,
};

struct TrapDecision {
  TrapDisposition disposition;
  FaultCode code;  // kNone unless disposition is kFault
};

// Classifies one trap. `cause` is the architecture cause code with the
// interrupt bit already removed; `is_interrupt` carries that bit.
[[nodiscard]] TrapDecision decide_trap(bool is_interrupt, u32 cause) noexcept;

// Maps a RISC-V exception cause to a FaultCode (kNone for a service call).
[[nodiscard]] FaultCode fault_code_for_exception(u32 cause) noexcept;

}  // namespace fault
}  // namespace pqfw

#endif  // PQFW_FAULT_TRAP_ROUTER_HPP
