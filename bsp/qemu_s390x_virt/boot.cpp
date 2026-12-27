#include "common/linker_symbols.hpp"
#include "common/pqcore_shim_engine.hpp"
#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/core/result.hpp"
#include "qemu_riscv32/qemu_test_entropy.hpp"

extern "C" int pqfw_app_main();
extern "C" int pqfw_app_entropy_check(const pqfw::abi::PqcoreEngineApi* api,
                                      pqfw::hal::IEntropy* source);
using SelfExerciseLogFn = void (*)(void* ctx, const char* msg) noexcept;
struct PqfwSelfExerciseSummary {
  pqfw::u32 passed;
  pqfw::u32 failed;
  pqfw::u32 skipped;
  pqfw::i32 first_error;
};
extern "C" int pqfw_app_crypto_self_exercise(
    const pqfw::abi::PqcoreEngineApi* api, pqfw::abi::PqcoreModule module,
    SelfExerciseLogFn log, void* log_ctx, PqfwSelfExerciseSummary* out) noexcept;

namespace {
#if defined(__s390x__)
static inline int sclp_service_call(unsigned int command, void* sccb) {
  register unsigned long r1 __asm__("1") = command;
  register unsigned long r2 __asm__("2") = reinterpret_cast<unsigned long>(sccb);
  int cc;
  __asm__ volatile(
      ".insn rre,0xb2200000,%1,%2\n"
      "ipm %0\n"
      "srl %0,28"
      : "=d"(cc)
      : "d"(r1), "a"(r2)
      : "cc", "memory");
  return cc;
}

static void sclp_write(const char* msg) {
  // SCCB + Event Write (Write Event Data) for SCLP VT220 console.
  struct __attribute__((packed, aligned(4096))) {
    pqfw::u16 sccb_len;
    pqfw::u16 sccb_flags;
    pqfw::u16 res0;
    pqfw::u16 res1;
    // Write Event Data header
    pqfw::u16 ev_len;
    pqfw::u16 ev_type;     // 0x02 = message
    pqfw::u16 ev_flags;
    pqfw::u16 ev_res;
    // Message buffer descriptor
    pqfw::u16 mdb_len;
    pqfw::u16 mdb_type;    // 0x0001
    pqfw::u32 mdb_tag;
    pqfw::u32 mdb_revision; // 1
    // Message Text Object
    pqfw::u16 mto_len;
    pqfw::u16 mto_type;    // 0x0004
    pqfw::u16 mto_lines;
    pqfw::u8  mto_flags;   // 0x04 = EBCDIC? no, 0x04 is sometimes used; use 0
    pqfw::u8  mto_res[3];
    char data[300];
  } static sccb;
  unsigned char* p = reinterpret_cast<unsigned char*>(&sccb);
  for (unsigned i = 0; i < sizeof(sccb); ++i) p[i] = 0;
  pqfw::u32 n = 0;
  while (msg[n] && n < sizeof(sccb.data) - 2) { sccb.data[n] = msg[n]; ++n; }
  sccb.data[n++] = '\n';
  sccb.mto_len = static_cast<pqfw::u16>(12 + n);
  sccb.mto_type = 0x0004;
  sccb.mto_lines = 1;
  sccb.mto_flags = 0x00;
  sccb.mdb_len = static_cast<pqfw::u16>(16 + sccb.mto_len);
  sccb.mdb_type = 0x0001;
  sccb.mdb_revision = 1;
  sccb.ev_len = static_cast<pqfw::u16>(8 + sccb.mdb_len);
  sccb.ev_type = 0x0002;
  sccb.sccb_len = static_cast<pqfw::u16>(8 + sccb.ev_len);
  sclp_service_call(0x00240001U, &sccb);
}
#else
static void sclp_write(const char*) {}
#endif
void write0(const char* s) { sclp_write(s); }
void hex(pqfw::u32 value) {
  char buf[11]; buf[0]='0'; buf[1]='x';
  for (int i=7;i>=0;--i){ const pqfw::u32 nib=(value>>(static_cast<unsigned>(i)*4U))&0xFU; buf[2+(7-i)]=static_cast<char>(nib<10?('0'+nib):('a'+(nib-10))); }
  buf[10]='\0'; write0(buf);
}
constexpr pqfw::u8 kStackPaint = 0xA5U;
pqfw::uptr stack_pointer() noexcept { pqfw::uptr sp=0U; __asm__ volatile("lgr %0, 15":"=r"(sp)); return sp; }
pqfw::uptr paint_stack() noexcept {
  const pqfw::uptr sp = stack_pointer();
  volatile pqfw::u8* c = reinterpret_cast<volatile pqfw::u8*>(_sstack);
  volatile pqfw::u8* const lim = reinterpret_cast<volatile pqfw::u8*>(sp);
  while (c < lim) { *c = kStackPaint; ++c; } return sp;
}
pqfw::u32 stack_used_bytes(pqfw::uptr painted_from) noexcept {
  const volatile pqfw::u8* c = reinterpret_cast<const volatile pqfw::u8*>(_sstack);
  const volatile pqfw::u8* const lim = reinterpret_cast<const volatile pqfw::u8*>(painted_from);
  while (c < lim && *c == kStackPaint) ++c;
  return static_cast<pqfw::u32>(reinterpret_cast<pqfw::uptr>(_estack) - reinterpret_cast<pqfw::uptr>(c));
}
void log_line(void*, const char* msg) noexcept { write0("selftest: "); write0(msg); }
} // namespace

extern "C" int pqfw_boot_main() {
  const pqfw::uptr painted_from = paint_stack();
  write0("PQFirmware M1: s390x on qemu-system-s390x s390-ccw-virtio");
  if (!pqfw::bsp::shim_engine_available()) { write0("selftest: FAIL (no pqcore shim)"); return 1; }
  const auto& engine = pqfw::bsp::shim_engine_api();
  pqfw::bsp::QemuTestEntropy entropy;
  if (pqfw_app_entropy_check(&engine, &entropy) != 0) { write0("entropy: FAIL (DRBG check)"); return 1; }
  write0("entropy: test source OK, DRBG operational: PASS");
  PqfwSelfExerciseSummary summary{};
  static_cast<void>(pqfw_app_crypto_self_exercise(&engine, 0U, +log_line, nullptr, &summary));
  write0("selftest: summary pass="); hex(summary.passed); write0(" fail="); hex(summary.failed); write0(" skip="); hex(summary.skipped);
  if (summary.failed != 0U) { write0("selftest: FAIL"); return 1; }
  write0("selftest: PASS");
  const int code = pqfw_app_main();
  if (code == 0) write0("boot: PASS"); else { write0("boot: FAIL"); return code; }
  write0("stack high-water: "); hex(stack_used_bytes(painted_from)); write0(" of "); hex(static_cast<pqfw::u32>(pqfw::bsp::LinkerSymbols::stack_bytes())); write0(" bytes");
  return 0;
}
