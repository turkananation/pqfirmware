#ifndef PQFW_CORE_STATIC_ASSERTS_HPP
#define PQFW_CORE_STATIC_ASSERTS_HPP

// Compile-time environment assertions for the freestanding profile.
//
// Include this header once from the firmware translation units that assume the
// documented execution model. It fails the build (not the run) when the
// platform contradicts an assumption.

#include <climits>
#include <cstddef>

#include "pqfw/config.hpp"
#include "pqfw/core/types.hpp"

// The language subset forbids exceptions and RTTI. Compiling with them
// enabled would change the code generation and pull in unwinding runtime.
#if defined(__cpp_exceptions)
#error "pqfirmware requires -fno-exceptions"
#endif

#if defined(__GXX_RTTI) || defined(__cpp_rtti)
#error "pqfirmware requires -fno-rtti"
#endif

static_assert(CHAR_BIT == 8, "pqfirmware requires 8-bit bytes");
static_assert(sizeof(pqfw::u8) == 1U, "u8 must be one byte");
static_assert(sizeof(pqfw::u16) == 2U, "u16 must be two bytes");
static_assert(sizeof(pqfw::u32) == 4U, "u32 must be four bytes");
static_assert(sizeof(pqfw::u64) == 8U, "u64 must be eight bytes");
static_assert(sizeof(pqfw::usize) == sizeof(void*), "usize must match pointer width");
static_assert(sizeof(void*) <= 8U, "unsupported pointer width");
static_assert(__cplusplus >= 201703L, "pqfirmware requires C++17 or later");
static_assert(pqfw::kStackBudgetFloorBytes == 64U * 1024U,
              "the normative stack floor is 64 KiB");
static_assert(pqfw::kStackBudgetBytes >= pqfw::kStackBudgetFloorBytes,
              "a platform stack budget may never be below the floor");
static_assert(pqfw::kMaxPayloadBytes < 0x10000U,
              "frame payload length must fit the 16-bit wire field");

#endif  // PQFW_CORE_STATIC_ASSERTS_HPP
