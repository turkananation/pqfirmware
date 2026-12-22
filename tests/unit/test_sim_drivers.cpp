#include <array>

#include "sim_host/sim_clock.hpp"
#include "sim_host/sim_entropy.hpp"
#include "sim_host/sim_ipc.hpp"
#include "sim_host/sim_nvm.hpp"
#include "sim_host/sim_reset.hpp"
#include "sim_host/sim_tamper.hpp"
#include "sim_host/sim_watchdog.hpp"
#include "test_support.hpp"

void test_sim_drivers() {
  // Clock and deadline arithmetic.
  {
    pqfw::bsp::SimClock clock(1000000U);
    PQFW_CHECK(clock.now_ticks() == 0U);
    const pqfw::Result<pqfw::u64> deadline = clock.deadline_after_ms(10U);
    PQFW_CHECK(deadline.is_ok());
    PQFW_CHECK(deadline.value() == 10000U);
    PQFW_CHECK(!clock.expired(deadline.value()));
    clock.advance(10000U);
    PQFW_CHECK(clock.expired(deadline.value()));
  }

  // Entropy driver: raw bytes only, refuses when unhealthy, zeroizes.
  {
    pqfw::bsp::SimEntropy entropy(0x1234U);
    std::array<pqfw::u8, 8> bytes{};
    PQFW_CHECK(entropy
                   .get_bytes(pqfw::ByteSpan(bytes.data(), bytes.size()))
                   .is_ok());
    PQFW_CHECK(entropy.bytes_served() == 8U);
    PQFW_CHECK(entropy.health() == pqfw::hal::EntropyHealth::kReady);
    PQFW_CHECK(entropy.min_entropy_bits_per_byte() == 8U);
    entropy.set_health(pqfw::hal::EntropyHealth::kStalled);
    PQFW_CHECK(entropy.get_bytes(pqfw::ByteSpan(bytes.data(), bytes.size()))
                   .error() == pqfw::Error::kEntropyFailure);
    entropy.zeroize();
    entropy.set_health(pqfw::hal::EntropyHealth::kReady);
    // After zeroize the stream restarts deterministically (simulation only).
    std::array<pqfw::u8, 2> first{};
    std::array<pqfw::u8, 2> second{};
    PQFW_CHECK(entropy.get_bytes(pqfw::ByteSpan(first.data(), first.size())).is_ok());
    entropy.zeroize();
    PQFW_CHECK(entropy.get_bytes(pqfw::ByteSpan(second.data(), second.size())).is_ok());
    PQFW_CHECK(first == second);
  }

  // NVM: bounds, erase, torn write hook.
  {
    pqfw::bsp::SimNvm nvm;
    const std::array<pqfw::u8, 4> data{1U, 2U, 3U, 4U};
    PQFW_CHECK(nvm.write(0U, pqfw::ConstByteSpan(data.data(), data.size())).is_ok());
    std::array<pqfw::u8, 4> readback{};
    PQFW_CHECK(nvm.read(0U, pqfw::ByteSpan(readback.data(), readback.size())).is_ok());
    PQFW_CHECK(readback == data);
    PQFW_CHECK(nvm.erase(0U, 4U).is_ok());
    PQFW_CHECK(nvm.read(0U, pqfw::ByteSpan(readback.data(), readback.size())).is_ok());
    PQFW_CHECK(readback[0] == 0xFFU);
    PQFW_CHECK(nvm.read(pqfw::bsp::SimNvm::kCapacity - 2U,
                        pqfw::ByteSpan(readback.data(), readback.size()))
                   .is_err());
    PQFW_CHECK(nvm.sync().is_ok());
  }

  // IPC: bounded word FIFO per channel.
  {
    pqfw::bsp::SimIpc ipc;
    PQFW_CHECK(ipc.send(pqfw::hal::IpcChannel::kHostToDevice, 0xAAU).is_ok());
    PQFW_CHECK(ipc.pending(pqfw::hal::IpcChannel::kHostToDevice) == 1U);
    PQFW_CHECK(ipc.receive(pqfw::hal::IpcChannel::kHostToDevice).value() == 0xAAU);
    PQFW_CHECK(ipc.receive(pqfw::hal::IpcChannel::kHostToDevice).error() ==
               pqfw::Error::kBusy);
    for (pqfw::u32 word = 0U; word < pqfw::bsp::SimIpc::kDepth; ++word) {
      PQFW_CHECK(ipc.send(pqfw::hal::IpcChannel::kDeviceToHost, word).is_ok());
    }
    PQFW_CHECK(ipc.send(pqfw::hal::IpcChannel::kDeviceToHost, 99U).error() ==
               pqfw::Error::kBusy);
    PQFW_CHECK(ipc.pending(pqfw::hal::IpcChannel::kDeviceToHost) ==
               pqfw::bsp::SimIpc::kDepth);
  }

  // Windowed watchdog.
  {
    pqfw::bsp::SimWatchdog watchdog;
    PQFW_CHECK(watchdog.kick().error() == pqfw::Error::kInvalidState);
    PQFW_CHECK(watchdog.configure(10U, 20U).is_ok());
    watchdog.advance(5U);
    PQFW_CHECK(watchdog.kick().error() == pqfw::Error::kPolicyDenied);
    PQFW_CHECK(watchdog.violation());
    watchdog.advance(15U);  // elapsed 20, inside the window
    PQFW_CHECK(watchdog.kick().is_ok());
    PQFW_CHECK(watchdog.kicks() == 1U);
    watchdog.advance(25U);
    PQFW_CHECK(watchdog.expired());
  }

  // Reset request recording.
  {
    pqfw::bsp::SimReset reset(pqfw::hal::ResetCause::kPowerOn);
    PQFW_CHECK(reset.cause() == pqfw::hal::ResetCause::kPowerOn);
    PQFW_CHECK(!reset.system_reset_requested());
    PQFW_CHECK(reset.request_zeroize_reset().is_ok());
    PQFW_CHECK(reset.system_reset_requested());
    PQFW_CHECK(reset.zeroize_reset_requested());
    reset.clear_cause();
    PQFW_CHECK(reset.cause() == pqfw::hal::ResetCause::kUnknown);
  }

  // Tamper sources: clearing requires zeroization.
  {
    pqfw::bsp::SimTamper tamper;
    PQFW_CHECK(tamper
                   .enable(pqfw::hal::tamper_mask(pqfw::hal::TamperSource::kVoltage))
                   .is_ok());
    PQFW_CHECK(tamper.enable(0xFFFFU).is_err());
    tamper.inject(pqfw::hal::TamperSource::kVoltage);
    PQFW_CHECK(tamper.status() != 0U);
    const pqfw::u32 mask = pqfw::hal::tamper_mask(pqfw::hal::TamperSource::kVoltage);
    PQFW_CHECK(tamper.clear(mask, false).error() == pqfw::Error::kInvalidState);
    PQFW_CHECK(tamper.clear(mask, true).is_ok());
    PQFW_CHECK(tamper.status() == 0U);
  }
}
