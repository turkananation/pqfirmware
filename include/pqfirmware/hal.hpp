#ifndef PQFirmware_HAL_HPP
#define PQFirmware_HAL_HPP

#include <array>
#include <cstddef>
#include <cstdint>

#include "pqfirmware/status.hpp"

namespace pqfirmware {

// Host simulation of the accelerator register, shared-I/O, and key-vault
// boundary. This is a small simulation budget, not the 64 KiB pqforge_hal map.
//
// Rules modeled from the integration roadmap:
// - hardware is not trusted to behave: every offset is bounds- and
//   alignment-checked before access;
// - faults are sticky and latch;
// - the key vault is write-only and its zeroize strobe is a request, never a
//   confirmation (no completion bit exists).
class SimulatedHal {
 public:
  static constexpr std::size_t kRegisterWindowWords = 64U;
  static constexpr std::size_t kSharedIoWords = 64U;
  static constexpr std::size_t kKeySlots = 4U;
  static constexpr std::size_t kKeyWords = 8U;

  // Byte offsets inside the register window.
  enum class Register : std::uint32_t {
    kControl = 0U,
    kStatus = 4U,
    kFault = 8U,
    kKeyVaultZeroize = 12U,
  };

  SimulatedHal() = default;
  SimulatedHal(const SimulatedHal&) = delete;
  SimulatedHal& operator=(const SimulatedHal&) = delete;
  SimulatedHal(SimulatedHal&&) = delete;
  SimulatedHal& operator=(SimulatedHal&&) = delete;
  ~SimulatedHal() = default;

  [[nodiscard]] Status read_register(Register reg, std::uint32_t& out) const noexcept;
  [[nodiscard]] Status write_register(Register reg, std::uint32_t value) noexcept;

  [[nodiscard]] Status write_shared_io(std::size_t offset_words,
                                       std::uint32_t value) noexcept;
  [[nodiscard]] Status read_shared_io(std::size_t offset_words,
                                      std::uint32_t& out) const noexcept;

  // Loads key material into a vault slot. There is deliberately no read
  // accessor: software cannot read the vault back.
  [[nodiscard]] Status load_key(std::size_t slot,
                                const std::array<std::uint32_t, kKeyWords>& key) noexcept;

  // Requests key-vault zeroization and records that the request happened.
  // There is no completion status to observe, so callers may only report
  // "requested".
  [[nodiscard]] Status request_key_vault_zeroize() noexcept;
  [[nodiscard]] bool key_vault_zeroize_requested() const noexcept;

  // Latches a sticky fault, as the hardware would on an error.
  void latch_fault(std::uint32_t fault) noexcept;
  [[nodiscard]] std::uint32_t fault() const noexcept;

  // Clears the fault latch. Refuses until key-vault zeroization was requested.
  [[nodiscard]] Status clear_fault() noexcept;

  [[nodiscard]] std::uint32_t register_word(Register reg) const noexcept;

 private:
  [[nodiscard]] static Status register_index(Register reg, std::size_t& index) noexcept;

  std::array<std::uint32_t, kRegisterWindowWords> registers_{};
  std::array<std::uint32_t, kSharedIoWords> shared_io_{};
  std::array<std::array<std::uint32_t, kKeyWords>, kKeySlots> keys_{};
  std::uint32_t fault_ = 0U;
  bool zeroize_requested_ = false;
};

}  // namespace pqfirmware

#endif  // PQFirmware_HAL_HPP
