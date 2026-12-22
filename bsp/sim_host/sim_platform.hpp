#ifndef PQFW_BSP_SIM_HOST_SIM_PLATFORM_HPP
#define PQFW_BSP_SIM_HOST_SIM_PLATFORM_HPP

// Aggregate host-simulation platform: all drivers in one object.
//
// The object is roughly 80 KiB (most of it the 64 KiB MMIO window), so it is
// constructed on the host test stack or in dedicated static storage, never
// inside a firmware function frame. The freestanding firmware image does not
// instantiate it.

#include "sim_clock.hpp"
#include "sim_entropy.hpp"
#include "sim_ipc.hpp"
#include "sim_mmio.hpp"
#include "sim_nvm.hpp"
#include "sim_otp.hpp"
#include "sim_reset.hpp"
#include "sim_tamper.hpp"
#include "sim_watchdog.hpp"

namespace pqfw {
namespace bsp {

struct SimPlatform {
  SimMmio mmio;
  SimClock clock;
  SimEntropy entropy;
  SimOtp otp;
  SimNvm nvm;
  SimIpc ipc;
  SimWatchdog watchdog;
  SimReset reset;
  SimTamper tamper;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_PLATFORM_HPP
