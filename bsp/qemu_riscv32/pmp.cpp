#include "qemu_riscv32/pmp.hpp"

extern "C" {
extern pqfw::u8 _srodata[];
extern pqfw::u8 _erodata[];
extern pqfw::u8 _scsp[];
extern pqfw::u8 _ecsp[];
extern pqfw::u8 _sstack[];
extern pqfw::u8 _estack[];
extern pqfw::u8 _scanary_start[];
extern pqfw::u8 _scanary_end[];
}

namespace pqfw {
namespace bsp {

namespace {

// PMP cfg bits: R=0, W=1, X=2, A=3..4 (TOR = 1), L=7.
//
// L is set on every entry: in machine mode an unlocked entry is advisory and
// ignored, so only locked entries actually bind the firmware's own accesses.
// The entries are programmed once at boot; being locked until reset is the
// intended fail-closed behaviour.
constexpr u8 kCfgRead = 0x01U;
constexpr u8 kCfgWrite = 0x02U;
constexpr u8 kCfgExecute = 0x04U;
constexpr u8 kCfgTor = 0x08U;
constexpr u8 kCfgLock = 0x80U;

constexpr u8 kCfgRwx = kCfgLock | kCfgRead | kCfgWrite | kCfgExecute | kCfgTor;
constexpr u8 kCfgReadOnly = kCfgLock | kCfgRead | kCfgTor;
constexpr u8 kCfgReadWrite = kCfgLock | kCfgRead | kCfgWrite | kCfgTor;
constexpr u8 kCfgNoAccess = kCfgLock | kCfgTor;

void write_pmpaddr(u32 index, u32 value) noexcept {
  switch (index) {
    case 0U: __asm__ volatile("csrw pmpaddr0, %0" ::"r"(value) : "memory"); break;
    case 1U: __asm__ volatile("csrw pmpaddr1, %0" ::"r"(value) : "memory"); break;
    case 2U: __asm__ volatile("csrw pmpaddr2, %0" ::"r"(value) : "memory"); break;
    case 3U: __asm__ volatile("csrw pmpaddr3, %0" ::"r"(value) : "memory"); break;
    case 4U: __asm__ volatile("csrw pmpaddr4, %0" ::"r"(value) : "memory"); break;
    case 5U: __asm__ volatile("csrw pmpaddr5, %0" ::"r"(value) : "memory"); break;
    case 6U: __asm__ volatile("csrw pmpaddr6, %0" ::"r"(value) : "memory"); break;
    default: break;
  }
}

u32 read_pmpaddr(u32 index) noexcept {
  u32 value = 0U;
  switch (index) {
    case 0U: __asm__ volatile("csrr %0, pmpaddr0" : "=r"(value)); break;
    case 1U: __asm__ volatile("csrr %0, pmpaddr1" : "=r"(value)); break;
    case 2U: __asm__ volatile("csrr %0, pmpaddr2" : "=r"(value)); break;
    case 3U: __asm__ volatile("csrr %0, pmpaddr3" : "=r"(value)); break;
    case 4U: __asm__ volatile("csrr %0, pmpaddr4" : "=r"(value)); break;
    case 5U: __asm__ volatile("csrr %0, pmpaddr5" : "=r"(value)); break;
    case 6U: __asm__ volatile("csrr %0, pmpaddr6" : "=r"(value)); break;
    default: break;
  }
  return value;
}

u32 read_pmpcfg(u32 group) noexcept {
  u32 value = 0U;
  if (group == 0U) {
    __asm__ volatile("csrr %0, pmpcfg0" : "=r"(value));
  } else {
    __asm__ volatile("csrr %0, pmpcfg1" : "=r"(value));
  }
  return value;
}

// The full configuration is fixed at link time from the linker symbols.
struct PlannedEntry {
  uptr top;
  u8 config;
};

PlannedEntry planned(u32 index) noexcept {
  switch (index) {
    case 0U:
      return PlannedEntry{reinterpret_cast<uptr>(_srodata), kCfgRwx};
    case 1U:
      return PlannedEntry{reinterpret_cast<uptr>(_erodata), kCfgReadOnly};
    case 2U:
      return PlannedEntry{reinterpret_cast<uptr>(_scsp), kCfgReadWrite};
    case 3U:
      return PlannedEntry{reinterpret_cast<uptr>(_ecsp), kCfgReadWrite};
    case 4U:
      return PlannedEntry{reinterpret_cast<uptr>(_sstack), kCfgNoAccess};
    case 5U:
      return PlannedEntry{reinterpret_cast<uptr>(_estack), kCfgReadWrite};
    case 6U:
      return PlannedEntry{reinterpret_cast<uptr>(_scanary_end), kCfgNoAccess};
    default:
      return PlannedEntry{0U, 0U};
  }
}

}  // namespace

Result<void> configure_pmp() noexcept {
  PlannedEntry entries[kPmpEntries] = {};
  for (u32 index = 0U; index < kPmpEntries; ++index) {
    entries[index] = planned(index);
  }

  // TOR entries are cumulative: addresses must be increasing and every guard
  // page must be non-empty, otherwise the no-access region would be vacuous.
  for (u32 index = 0U; index < kPmpEntries; ++index) {
    if ((entries[index].top % 4U) != 0U) {
      return Error::kInvalidArgument;
    }
    if (index != 0U && entries[index].top <= entries[index - 1U].top) {
      return Error::kInvalidArgument;
    }
  }

  for (u32 index = 0U; index < kPmpEntries; ++index) {
    write_pmpaddr(index, static_cast<u32>(entries[index].top >> 2U));
  }
  u32 cfg0 = 0U;
  u32 cfg1 = 0U;
  for (u32 index = 0U; index < 4U; ++index) {
    cfg0 |= static_cast<u32>(entries[index].config) << (index * 8U);
  }
  for (u32 index = 4U; index < kPmpEntries; ++index) {
    cfg1 |= static_cast<u32>(entries[index].config) << ((index - 4U) * 8U);
  }
  __asm__ volatile("csrw pmpcfg0, %0" ::"r"(cfg0) : "memory");
  __asm__ volatile("csrw pmpcfg1, %0" ::"r"(cfg1) : "memory");
  __asm__ volatile("fence" ::: "memory");

  // Read-back verification: a CSR write that did not take effect must never
  // be reported as a protected boot.
  for (u32 index = 0U; index < kPmpEntries; ++index) {
    const Result<PmpEntry> entry = read_pmp_entry(index);
    if (entry.is_err()) {
      return entry.error();
    }
    if (entry.value().address_top != static_cast<u32>(entries[index].top) ||
        entry.value().config != entries[index].config) {
      return Error::kIntegrityFailed;
    }
  }
  return {};
}

Result<PmpEntry> read_pmp_entry(u32 index) noexcept {
  if (index >= kPmpEntries) {
    return Error::kOutOfRange;
  }
  const u32 cfg_word = read_pmpcfg(index / 4U);
  const u8 config = static_cast<u8>((cfg_word >> ((index % 4U) * 8U)) & 0xFFU);
  const u32 address = read_pmpaddr(index) << 2U;
  return PmpEntry{address, config};
}

Result<PmpEntry> planned_pmp_entry(u32 index) noexcept {
  if (index >= kPmpEntries) {
    return Error::kOutOfRange;
  }
  const PlannedEntry entry = planned(index);
  return PmpEntry{static_cast<u32>(entry.top), entry.config};
}

const volatile u32* pmp_guard_page() noexcept {
  return reinterpret_cast<const volatile u32*>(_scanary_start);
}

const volatile u32* pmp_stack_guard_page() noexcept {
  // The underflow guard is [_ecsp, _sstack); probe its first word.
  return reinterpret_cast<const volatile u32*>(_ecsp);
}

}  // namespace bsp
}  // namespace pqfw
