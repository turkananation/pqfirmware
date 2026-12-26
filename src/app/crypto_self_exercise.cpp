#include "pqfw/app/crypto_self_exercise.hpp"

#include <cstddef>
#include <cstdint>

#include "pqfw/abi/pqcore_ffi.hpp"

namespace pqfw::app {
namespace {

using abi::PqcoreBuffer;
using abi::PqcoreConstBuffer;
using abi::PqcoreError;
using abi::PqcoreModule;
using abi::PqcoreServiceOutput;

struct Scratch {
  // Largest signature/ciphertext: SLH-DSA-SHAKE-256f signature 49856 bytes.
  // HQC-256 ciphertext is 14421 bytes (fits in a/b).
  u8 a[50016];
  u8 b[50016];
  // Largest encapsulation/public key: HQC-256 ek = 7237 bytes.
  u8 c[7400];
  // Largest decapsulation/secret key: ML-DSA-87 sk = 4896 bytes.
  u8 d[5000];
  u8 e[64];
};

Scratch g_scratch{};

void zero(void* p, usize n) {
  volatile u8* v = static_cast<volatile u8*>(p);
  for (usize i = 0; i < n; ++i) {
    v[i] = 0U;
  }
}
void zero_scratch() { zero(&g_scratch, sizeof(g_scratch)); }

bool ok_err(const PqcoreError& e) { return abi::pqcore_error_is_ok(e); }
PqcoreConstBuffer cbuf(const u8* data, u32 len) { return PqcoreConstBuffer{data, len, 0U}; }
PqcoreBuffer mbuf(u8* data, u32 len) { return PqcoreBuffer{data, len, 0U}; }
bool same_bytes(const u8* a, const u8* b, usize n) {
  u8 diff = 0U;
  for (usize i = 0; i < n; ++i) diff = static_cast<u8>(diff | static_cast<u8>(a[i] ^ b[i]));
  return diff == 0U;
}

struct Ctx {
  const abi::PqcoreEngineApi& api;
  PqcoreModule module;
  SelfExerciseLogFn log;
  void* log_ctx;
  SelfExerciseReport report{};
};


void pass(Ctx& ctx, const char* name) { ++ctx.report.passed; 
  // log name as PASS marker (boot prints prefix/suffix)
  if (ctx.log != nullptr) {
    // build "NAME PASS" on stack
    char buf[80]; usize i=0; const char* p=name; while(*p && i+6<sizeof(buf)){buf[i++]=*p++;} const char* sfx=" PASS"; while(*sfx && i+1<sizeof(buf)){buf[i++]=*sfx++;} buf[i]='\0'; ctx.log(ctx.log_ctx, buf);
  }
}
void fail(Ctx& ctx, const char* name) { ++ctx.report.failed;
  if (ctx.log != nullptr) {
    char buf[80]; usize i=0; const char* p=name; while(*p && i+6<sizeof(buf)){buf[i++]=*p++;} const char* sfx=" FAIL"; while(*sfx && i+1<sizeof(buf)){buf[i++]=*sfx++;} buf[i]='\0'; ctx.log(ctx.log_ctx, buf);
  }
}
void skip(Ctx& ctx, const char* name) { ++ctx.report.skipped;
  if (ctx.log != nullptr) {
    char buf[96]; usize i=0; const char* p=name; while(*p && i+6<sizeof(buf)){buf[i++]=*p++;} const char* sfx=" SKIP"; while(*sfx && i+1<sizeof(buf)){buf[i++]=*sfx++;} buf[i]='\0'; ctx.log(ctx.log_ctx, buf);
  }
}

template <usize PK, usize SK, usize SIG>
void sig_ctx(Ctx& ctx, const char* name,
             PqcoreError (*keygen)(PqcoreModule, PqcoreBuffer, PqcoreBuffer, PqcoreServiceOutput*),
             PqcoreError (*sign)(PqcoreModule, PqcoreConstBuffer, PqcoreConstBuffer, PqcoreConstBuffer, PqcoreBuffer, PqcoreServiceOutput*),
             PqcoreError (*verify)(PqcoreModule, PqcoreConstBuffer, PqcoreConstBuffer, PqcoreConstBuffer, PqcoreConstBuffer, PqcoreServiceOutput*)) {
  if (keygen == nullptr || sign == nullptr || verify == nullptr) { skip(ctx, name); return; }
  static_assert(PK <= sizeof(g_scratch.c), "pk");
  static_assert(SK <= sizeof(g_scratch.d), "sk");
  static_assert(SIG <= sizeof(g_scratch.a), "sig");
  zero_scratch();
  PqcoreServiceOutput svc{};
  const u8 msg[] = {'p','q','f','i','r','m','w','a','r','e'};
  bool ok = ok_err(keygen(ctx.module, mbuf(g_scratch.c, static_cast<u32>(PK)), mbuf(g_scratch.d, static_cast<u32>(SK)), &svc));
  ok = ok && ok_err(sign(ctx.module, cbuf(g_scratch.d, static_cast<u32>(SK)), cbuf(msg, sizeof(msg)), cbuf(nullptr, 0U), mbuf(g_scratch.a, static_cast<u32>(SIG)), &svc));
  ok = ok && ok_err(verify(ctx.module, cbuf(g_scratch.c, static_cast<u32>(PK)), cbuf(msg, sizeof(msg)), cbuf(nullptr, 0U), cbuf(g_scratch.a, static_cast<u32>(SIG)), &svc));
  g_scratch.a[SIG - 1U] ^= 0xFFU;
  ok = ok && !ok_err(verify(ctx.module, cbuf(g_scratch.c, static_cast<u32>(PK)), cbuf(msg, sizeof(msg)), cbuf(nullptr, 0U), cbuf(g_scratch.a, static_cast<u32>(SIG)), &svc));
  if (ok) pass(ctx, name); else fail(ctx, name);
  zero_scratch();
}

template <usize PK, usize SK, usize SIG>
void sig_fndsa(Ctx& ctx, const char* name,
               PqcoreError (*keygen)(PqcoreModule, PqcoreBuffer, PqcoreBuffer, PqcoreServiceOutput*),
               PqcoreError (*sign)(PqcoreModule, PqcoreConstBuffer, PqcoreConstBuffer, PqcoreBuffer, PqcoreServiceOutput*),
               PqcoreError (*verify)(PqcoreModule, PqcoreConstBuffer, PqcoreConstBuffer, PqcoreConstBuffer, PqcoreServiceOutput*)) {
  if (keygen == nullptr || sign == nullptr || verify == nullptr) { skip(ctx, name); return; }
  static_assert(PK <= sizeof(g_scratch.c), "pk");
  static_assert(SK <= sizeof(g_scratch.d), "sk");
  static_assert(SIG <= sizeof(g_scratch.b), "sig");
  zero_scratch();
  PqcoreServiceOutput svc{};
  const u8 msg[] = {'p','q','f','i','r','m','w','a','r','e'};
  bool ok = ok_err(keygen(ctx.module, mbuf(g_scratch.c, static_cast<u32>(PK)), mbuf(g_scratch.d, static_cast<u32>(SK)), &svc));
  ok = ok && ok_err(sign(ctx.module, cbuf(g_scratch.d, static_cast<u32>(SK)), cbuf(msg, sizeof(msg)), mbuf(g_scratch.b, static_cast<u32>(SIG)), &svc));
  ok = ok && ok_err(verify(ctx.module, cbuf(g_scratch.c, static_cast<u32>(PK)), cbuf(msg, sizeof(msg)), cbuf(g_scratch.b, static_cast<u32>(SIG)), &svc));
  g_scratch.b[SIG - 1U] ^= 0xFFU;
  ok = ok && !ok_err(verify(ctx.module, cbuf(g_scratch.c, static_cast<u32>(PK)), cbuf(msg, sizeof(msg)), cbuf(g_scratch.b, static_cast<u32>(SIG)), &svc));
  if (ok) pass(ctx, name); else fail(ctx, name);
  zero_scratch();
}

template <usize EK, usize DK, usize CT, usize SS>
void kem(Ctx& ctx, const char* name,
         PqcoreError (*keygen)(PqcoreModule, PqcoreBuffer, PqcoreBuffer, PqcoreServiceOutput*),
         PqcoreError (*encaps)(PqcoreModule, PqcoreConstBuffer, PqcoreBuffer, PqcoreBuffer, PqcoreServiceOutput*),
         PqcoreError (*decaps)(PqcoreModule, PqcoreConstBuffer, PqcoreConstBuffer, PqcoreBuffer, PqcoreServiceOutput*),
         PqcoreError (*export_public)(PqcoreModule, PqcoreConstBuffer, PqcoreBuffer, PqcoreServiceOutput*) = nullptr) {
  if (keygen == nullptr || encaps == nullptr || decaps == nullptr) { skip(ctx, name); return; }
  static_assert(EK <= sizeof(g_scratch.c), "ek");
  static_assert(DK <= sizeof(g_scratch.d), "dk");
  static_assert(CT <= sizeof(g_scratch.a), "ct");
  static_assert(SS <= sizeof(g_scratch.e), "ss");
  zero_scratch();
  PqcoreServiceOutput svc{};
  bool ok = ok_err(keygen(ctx.module, mbuf(g_scratch.c, static_cast<u32>(EK)), mbuf(g_scratch.d, static_cast<u32>(DK)), &svc));
  if (ok && export_public != nullptr) {
    PqcoreServiceOutput svc2{};
    ok = ok_err(export_public(ctx.module, cbuf(g_scratch.d, static_cast<u32>(DK)), mbuf(g_scratch.b, static_cast<u32>(EK)), &svc2));
    ok = ok && svc2.written == static_cast<u32>(EK);
    ok = ok && same_bytes(g_scratch.b, g_scratch.c, EK);
  }
  ok = ok && ok_err(encaps(ctx.module, cbuf(g_scratch.c, static_cast<u32>(EK)), mbuf(g_scratch.a, static_cast<u32>(CT)), mbuf(g_scratch.e, static_cast<u32>(SS)), &svc));
  for (usize i = 0; i < SS; ++i) g_scratch.b[i] = g_scratch.e[i];
  ok = ok && ok_err(decaps(ctx.module, cbuf(g_scratch.d, static_cast<u32>(DK)), cbuf(g_scratch.a, static_cast<u32>(CT)), mbuf(g_scratch.e, static_cast<u32>(SS)), &svc));
  ok = ok && same_bytes(g_scratch.b, g_scratch.e, SS);
  g_scratch.a[CT - 1U] ^= 0xFFU;
  ok = ok && ok_err(decaps(ctx.module, cbuf(g_scratch.d, static_cast<u32>(DK)), cbuf(g_scratch.a, static_cast<u32>(CT)), mbuf(g_scratch.e, static_cast<u32>(SS)), &svc));
  ok = ok && !same_bytes(g_scratch.b, g_scratch.e, SS);
  if (ok) pass(ctx, name); else fail(ctx, name);
  zero_scratch();
}

} // namespace

SelfExerciseReport run_crypto_self_exercise(const abi::PqcoreEngineApi& api, abi::PqcoreModule module,
                                            SelfExerciseLogFn log, void* log_ctx) noexcept {
  Ctx ctx{api, module, log, log_ctx, {}};
  const u8 msg[] = {'p','q','f','w'};

  // Hashes / XOF / Keccak.
  {
    PqcoreServiceOutput svc{};
    if (api.module_sha256 != nullptr) { zero_scratch(); bool ok = ok_err(api.module_sha256(module, msg, 4U, g_scratch.a, &svc)); if (ok) pass(ctx,"SHA-256"); else fail(ctx,"SHA-256"); }
    if (api.module_sha3_256 != nullptr) { zero_scratch(); PqcoreServiceOutput s{}; bool ok = ok_err(api.module_sha3_256(module, msg, 4U, g_scratch.a, &s)); if (ok) pass(ctx,"SHA3-256"); else fail(ctx,"SHA3-256"); }
    if (api.module_shake128 != nullptr) { zero_scratch(); PqcoreServiceOutput s{}; bool ok = ok_err(api.module_shake128(module, msg, 4U, g_scratch.a, 32U, &s)) && s.written==32U; if (ok) pass(ctx,"SHAKE128"); else fail(ctx,"SHAKE128"); }
    if (api.module_shake256 != nullptr) { zero_scratch(); PqcoreServiceOutput s{}; bool ok = ok_err(api.module_shake256(module, msg, 4U, g_scratch.a, 64U, &s)) && s.written==64U; if (ok) pass(ctx,"SHAKE256"); else fail(ctx,"SHAKE256"); }
    if (api.module_keccak_permute != nullptr) {
      zero_scratch();
      // states must be 8-byte aligned; g_scratch is byte-aligned, so use a local.
      alignas(8) static u64 keccak_state[25];
      for (int i=0;i<25;++i) keccak_state[i]=0ULL;
      PqcoreServiceOutput s{};
      bool ok = ok_err(api.module_keccak_permute(module, keccak_state, 1U, &s));
      volatile u8* vz = reinterpret_cast<volatile u8*>(keccak_state);
      for (usize i=0;i<sizeof(keccak_state);++i) vz[i]=0U;
      if (ok) pass(ctx,"Keccak-f1600"); else fail(ctx,"Keccak-f1600");
    }
    zero_scratch();
  }

  // ML-DSA
  sig_ctx<1312,2560,2420>(ctx,"ML-DSA-44",api.mldsa44_keygen,api.mldsa44_sign,api.mldsa44_verify);
  sig_ctx<1952,4032,3309>(ctx,"ML-DSA-65",api.mldsa65_keygen,api.mldsa65_sign,api.mldsa65_verify);
  sig_ctx<2592,4896,4627>(ctx,"ML-DSA-87",api.mldsa87_keygen,api.mldsa87_sign,api.mldsa87_verify);

  // ML-KEM
  kem<800,1632,768,32>(ctx,"ML-KEM-512",api.mlkem512_keygen,api.mlkem512_encaps,api.mlkem512_decaps,api.mlkem512_export_public);
  kem<1184,2400,1088,32>(ctx,"ML-KEM-768",api.mlkem768_keygen,api.mlkem768_encaps,api.mlkem768_decaps,api.mlkem768_export_public);
  kem<1568,3168,1568,32>(ctx,"ML-KEM-1024",api.mlkem1024_keygen,api.mlkem1024_encaps,api.mlkem1024_decaps,api.mlkem1024_export_public);

  // SLH-DSA all 12
  sig_ctx<32,64,7856>(ctx,"SLH-DSA-SHA2-128s",api.slhdsa128s_keygen,api.slhdsa128s_sign,api.slhdsa128s_verify);
  sig_ctx<32,64,17088>(ctx,"SLH-DSA-SHA2-128f",api.slhdsa128f_keygen,api.slhdsa128f_sign,api.slhdsa128f_verify);
  sig_ctx<48,96,16224>(ctx,"SLH-DSA-SHA2-192s",api.slhdsa192s_keygen,api.slhdsa192s_sign,api.slhdsa192s_verify);
  sig_ctx<48,96,35664>(ctx,"SLH-DSA-SHA2-192f",api.slhdsa192f_keygen,api.slhdsa192f_sign,api.slhdsa192f_verify);
  sig_ctx<64,128,29792>(ctx,"SLH-DSA-SHA2-256s",api.slhdsa256s_keygen,api.slhdsa256s_sign,api.slhdsa256s_verify);
  sig_ctx<64,128,49856>(ctx,"SLH-DSA-SHA2-256f",api.slhdsa256f_keygen,api.slhdsa256f_sign,api.slhdsa256f_verify);
  sig_ctx<32,64,7856>(ctx,"SLH-DSA-SHAKE-128s",api.slhdsa_shake128s_keygen,api.slhdsa_shake128s_sign,api.slhdsa_shake128s_verify);
  sig_ctx<32,64,17088>(ctx,"SLH-DSA-SHAKE-128f",api.slhdsa_shake128f_keygen,api.slhdsa_shake128f_sign,api.slhdsa_shake128f_verify);
  sig_ctx<48,96,16224>(ctx,"SLH-DSA-SHAKE-192s",api.slhdsa_shake192s_keygen,api.slhdsa_shake192s_sign,api.slhdsa_shake192s_verify);
  sig_ctx<48,96,35664>(ctx,"SLH-DSA-SHAKE-192f",api.slhdsa_shake192f_keygen,api.slhdsa_shake192f_sign,api.slhdsa_shake192f_verify);
  sig_ctx<64,128,29792>(ctx,"SLH-DSA-SHAKE-256s",api.slhdsa_shake256s_keygen,api.slhdsa_shake256s_sign,api.slhdsa_shake256s_verify);
  sig_ctx<64,128,49856>(ctx,"SLH-DSA-SHAKE-256f",api.slhdsa_shake256f_keygen,api.slhdsa_shake256f_sign,api.slhdsa_shake256f_verify);

  // HashSLH-DSA SHA2-128f
  if (api.slhdsa128f_hash_sign && api.slhdsa128f_hash_verify && api.slhdsa128f_keygen) {
    zero_scratch(); PqcoreServiceOutput svc{}; const u8 m[]={'p','q','f','i','r','m','w','a','r','e'};
    bool ok = ok_err(api.slhdsa128f_keygen(module, mbuf(g_scratch.c,32U), mbuf(g_scratch.d,64U), &svc));
    ok = ok && ok_err(api.slhdsa128f_hash_sign(module, cbuf(g_scratch.d,64U), cbuf(m,sizeof(m)), cbuf(nullptr,0U), 0x01U, mbuf(g_scratch.a,17088U), &svc));
    ok = ok && ok_err(api.slhdsa128f_hash_verify(module, cbuf(g_scratch.c,32U), cbuf(m,sizeof(m)), cbuf(nullptr,0U), 0x01U, cbuf(g_scratch.a,17088U), &svc));
    g_scratch.a[17087]^=0xFFU;
    ok = ok && !ok_err(api.slhdsa128f_hash_verify(module, cbuf(g_scratch.c,32U), cbuf(m,sizeof(m)), cbuf(nullptr,0U), 0x01U, cbuf(g_scratch.a,17088U), &svc));
    if (ok) pass(ctx,"SLH-DSA-SHA2-128f hash"); else fail(ctx,"SLH-DSA-SHA2-128f hash");
    zero_scratch();
  } else { skip(ctx,"SLH-DSA-SHA2-128f hash"); }

  // FN-DSA
  sig_fndsa<897,1281,666>(ctx,"FN-DSA-512",api.fndsa512_keygen,api.fndsa512_sign,api.fndsa512_verify);
  sig_fndsa<1793,2305,1280>(ctx,"FN-DSA-1024",api.fndsa1024_keygen,api.fndsa1024_sign,api.fndsa1024_verify);

  // HQC
  kem<2241,32,4433,32>(ctx,"HQC-128",api.hqc128_keygen,api.hqc128_encaps,api.hqc128_decaps);
  kem<4514,32,8978,32>(ctx,"HQC-192",api.hqc192_keygen,api.hqc192_encaps,api.hqc192_decaps);
  kem<7237,32,14421,32>(ctx,"HQC-256",api.hqc256_keygen,api.hqc256_encaps,api.hqc256_decaps);

  // LMS/HSS verify-only ABI: no keygen/sign to exercise.
  skip(ctx, "LMS keygen/sign (verify-only ABI)");
  skip(ctx, "HSS keygen/sign (verify-only ABI)");

  if (ctx.report.failed != 0U) ctx.report.first_error = Error::kSelfTestFailed;
  else ctx.report.first_error = Error::kNone;
  return ctx.report;
}

}  // namespace pqfw::app

// C entry point for the BSPs. The layer matrix forbids BSP code from
// including app headers, so boot code calls this the same way it calls
// pqfw_app_main / pqfw_app_entropy_check.
extern "C" {

struct PqfwSelfExerciseSummary {
  pqfw::u32 passed;
  pqfw::u32 failed;
  pqfw::u32 skipped;
  pqfw::i32 first_error;
};

int pqfw_app_crypto_self_exercise(
    const pqfw::abi::PqcoreEngineApi* api, pqfw::abi::PqcoreModule module,
    pqfw::app::SelfExerciseLogFn log, void* log_ctx,
    PqfwSelfExerciseSummary* out) noexcept {
  if (api == nullptr || out == nullptr) {
    return 1;
  }
  const pqfw::app::SelfExerciseReport report =
      pqfw::app::run_crypto_self_exercise(*api, module, log, log_ctx);
  out->passed = report.passed;
  out->failed = report.failed;
  out->skipped = report.skipped;
  out->first_error = static_cast<pqfw::i32>(report.first_error);
  return report.failed == 0U ? 0 : 1;
}

}  // extern "C"
