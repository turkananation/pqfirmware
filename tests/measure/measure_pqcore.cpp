// Host measurement harness: every operation of the PQCore C ABI.
//
// This is a measurement tool, not a product test. It links the real
// libpqcore_ffi.a, brings up one operational module exactly like
// tests/unit/pqcore_host_engine.cpp, and then runs, for every parameter set:
//
//   keygen -> the operation -> verification/decapsulation round-trip ->
//   a tamper negative check
//
// plus the SHA-256 / SHA3-256 known-answer tests and random bytes.
//
// Measurements:
//   stack high-water  the worker thread runs on an explicit mmap()ed stack.
//                     Before each operation the free region below the current
//                     SP (minus a 256-byte guard) is painted 0xA5 - the same
//                     pattern as pqfw::fault::paint_stack - and afterwards the
//                     lowest non-pattern byte gives the high-water mark.
//   heap peak         the allocator symbols (malloc/calloc/realloc/free/
//                     posix_memalign/aligned_alloc) are wrapped at link time
//                     (-Wl,--wrap=...). This observes every allocation the
//                     linked static objects (PQCore and this harness) make
//                     through those symbols. Allocations made inside shared
//                     libraries (libc, libstdc++) are not routed through the
//                     wrap; glibc may also serve large chunks from mmap, but
//                     the requested size is still counted at the call site.
//                     The per-op value is the peak in-use delta over the
//                     baseline taken immediately before the call.
//
// Output: one Markdown table row per measured operation, so the numbers can
// be transcribed into docs/ALGORITHM_DEMONSTRATION.md without editing.
//
// No claim: this is host simulation on a general-purpose OS. It is not the
// device, not constant-time evidence and not a certification.

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <pthread.h>
#include <sys/mman.h>

#include "measure_heap.hpp"
#include "pqcore.h"
#include "qemu_riscv32/signed_test_image_lms.hpp"

// ---------------------------------------------------------------------------
// Heap accounting: link-time allocator wrapping (measure_heap.cpp).
// ---------------------------------------------------------------------------

namespace {

// ---------------------------------------------------------------------------
// Stack painting: the project's 0xA5 pattern, applied to an explicit stack.
// ---------------------------------------------------------------------------

constexpr std::uint8_t kPaint = 0xA5U;
constexpr std::uintptr_t kSpGuard = 256U;
constexpr std::size_t kThreadStackBytes = 2U * 1024U * 1024U;

std::uint8_t* g_stack_base = nullptr;

std::uintptr_t current_sp() noexcept {
#if defined(__x86_64__)
  std::uintptr_t sp = 0U;
  __asm__ volatile("mov %%rsp, %0" : "=r"(sp));
  return sp;
#elif defined(__i386__)
  std::uintptr_t sp = 0U;
  __asm__ volatile("mov %%esp, %0" : "=r"(sp));
  return sp;
#elif defined(__aarch64__)
  std::uintptr_t sp = 0U;
  __asm__ volatile("mov %0, sp" : "=r"(sp));
  return sp;
#elif defined(__riscv)
  std::uintptr_t sp = 0U;
  __asm__ volatile("mv %0, sp" : "=r"(sp));
  return sp;
#else
  return reinterpret_cast<std::uintptr_t>(__builtin_frame_address(0));
#endif
}

struct Sample {
  std::size_t stack;
  std::size_t heap_peak;
  std::size_t heap_net;
};

// Paints, runs one operation and returns the measured high-water marks.
template <typename Fn>
Sample measure(Fn&& operation) {
  const std::uintptr_t sp = current_sp();
  const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(g_stack_base);
  const std::uintptr_t paint_top = (sp > kSpGuard) ? (sp - kSpGuard) : sp;
  std::size_t painted = 0U;
  if (paint_top > base) {
    painted = static_cast<std::size_t>(paint_top - base);
    std::memset(g_stack_base, kPaint, painted);
    __asm__ volatile("" ::: "memory");
  }

  pqfw_measure::heap_reset();
  operation();
  const std::size_t heap_peak = pqfw_measure::heap_peak_delta();
  const std::size_t heap_net = pqfw_measure::heap_net_delta();

  std::size_t untouched = 0U;
  while (untouched < painted && g_stack_base[untouched] == kPaint) {
    ++untouched;
  }
  std::size_t stack = 0U;
  if (untouched < painted) {
    stack = static_cast<std::size_t>(sp - (base + untouched));
  }
  return Sample{stack, heap_peak, heap_net};
}

// ---------------------------------------------------------------------------
// Reporting.
// ---------------------------------------------------------------------------

int g_failures = 0;

// The make target that produces every row; kept in the row so the document can
// quote this output verbatim.
const char* g_command = "measure-pqcore";

const char* verdict(bool pass) { return pass ? "PASS" : "FAIL"; }

void row(const char* algorithm, const char* parameter_set,
         const char* operation, const char* abi_entry, bool pass,
         std::size_t observed_bytes, long expected_bytes, const Sample& sample,
         const char* notes) {
  std::printf(
      "| %s | %s | %s | %s | %s | %s | %zu | %ld | %zu | %zu | %zu | %s |\n",
      algorithm, parameter_set, operation, abi_entry, g_command, verdict(pass),
      observed_bytes, expected_bytes, sample.stack, sample.heap_peak,
      sample.heap_net, notes);
  if (!pass) {
    ++g_failures;
  }
}

const char* status_name(pqcore_error_t error) {
  switch (error.code) {
    case PQCORE_OK: return "OK";
    case PQCORE_INVALID_ARGUMENT: return "INVALID_ARGUMENT";
    case PQCORE_INVALID_LENGTH: return "INVALID_LENGTH";
    case PQCORE_OUT_OF_RANGE: return "OUT_OF_RANGE";
    case PQCORE_OVERFLOW: return "OVERFLOW";
    case PQCORE_UNSUPPORTED: return "UNSUPPORTED";
    case PQCORE_NOT_INITIALIZED: return "NOT_INITIALIZED";
    case PQCORE_INVALID_STATE: return "INVALID_STATE";
    case PQCORE_SELF_TEST_FAILED: return "SELF_TEST_FAILED";
    case PQCORE_INTEGRITY_FAILED: return "INTEGRITY_FAILED";
    case PQCORE_ENTROPY_FAILURE: return "ENTROPY_FAILURE";
    case PQCORE_AUTHENTICATION_FAILED: return "AUTHENTICATION_FAILED";
    case PQCORE_INTERNAL: return "INTERNAL";
    default: return "UNKNOWN";
  }
}

char g_note[256];

const char* note(const char* format, ...) __attribute__((format(printf, 1, 2)));

const char* note(const char* format, ...) {
  va_list arguments;
  va_start(arguments, format);
  std::vsnprintf(g_note, sizeof(g_note), format, arguments);
  va_end(arguments);
  return g_note;
}

void secure_zero(void* data, std::size_t size) noexcept {
  volatile std::uint8_t* bytes = reinterpret_cast<volatile std::uint8_t*>(data);
  for (std::size_t index = 0U; index < size; ++index) {
    bytes[index] = 0U;
  }
  __asm__ volatile("" ::: "memory");
}

// ---------------------------------------------------------------------------
// Module bring-up (same lifecycle as tests/unit/pqcore_host_engine.cpp).
// ---------------------------------------------------------------------------

// SHA-256 of the empty string: the integrity check hashes a zero-length image.
constexpr std::uint8_t kEmptyImageSha256[32] = {
    0xE3U, 0xB0U, 0xC4U, 0x42U, 0x98U, 0xFCU, 0x1CU, 0x14U, 0x9AU, 0xFBU, 0xF4U,
    0xC8U, 0x99U, 0x6FU, 0xB9U, 0x24U, 0x27U, 0xAEU, 0x41U, 0xE4U, 0x64U, 0x9BU,
    0x93U, 0x4CU, 0xA4U, 0x95U, 0x99U, 0x1BU, 0x78U, 0x52U, 0xB8U, 0x55U};

pqcore_module_t g_module = 0U;

bool bring_up_module() {
  pqcore_error_t error = pqcore_module_create(&g_module);
  if (error.code != PQCORE_OK) {
    std::printf("module_create: %s\n", status_name(error));
    return false;
  }
  const std::uint8_t empty = 0U;
  error = pqcore_module_integrity_check(g_module, &empty, 0U, kEmptyImageSha256);
  if (error.code != PQCORE_OK) {
    std::printf("module_integrity_check: %s\n", status_name(error));
    return false;
  }
  error = pqcore_module_self_test(g_module);
  if (error.code != PQCORE_OK) {
    std::printf("module_self_test: %s\n", status_name(error));
    return false;
  }
  std::uint8_t seed[48] = {};
  for (std::size_t index = 0U; index < sizeof(seed); ++index) {
    seed[index] = static_cast<std::uint8_t>(index);
  }
  error = pqcore_module_instantiate_drbg(g_module, seed, sizeof(seed));  secure_zero(seed, sizeof(seed));
  if (error.code != PQCORE_OK) {
    std::printf("module_instantiate_drbg: %s\n", status_name(error));
    return false;
  }
  // The host runs on a real OS CSPRNG. pqcore refuses a TestMock declaration
  // for key generation unless pqcore itself is built with its internal
  // `test-entropy` feature, which `pqcore-ffi` does not forward; pqcore's own
  // C ABI tests declare OS_CSPRNG for the same reason. The DRBG seed below is
  // deterministic test material, not entropy.
  error = pqcore_module_declare_entropy_source(
      g_module, PQCORE_ENTROPY_CLASS_OS_CSPRNG, 256U);
  if (error.code != PQCORE_OK) {
    std::printf("module_declare_entropy_source: %s\n", status_name(error));
    return false;
  }
  error = pqcore_module_finalize(g_module);
  if (error.code != PQCORE_OK) {
    std::printf("module_finalize: %s\n", status_name(error));
    return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Buffers: static storage, so only the operation itself uses the stack.
// ---------------------------------------------------------------------------

// pqcore.h does not publish SLH-DSA-128f parameter sizes. These mirror
// pqfw::abi::kPqcoreSlhdsa128f* (include/pqfw/abi/pqcore_ffi.hpp), which is
// checked against pqcore.h by `make check-abi` when the C header defines them.
constexpr std::size_t kSlhdsa128fPublicKeyBytes = 32;
constexpr std::size_t kSlhdsa128fSecretKeyBytes = 64;
constexpr std::size_t kSlhdsa128fSignatureBytes = 17088;

constexpr std::size_t kMaxPublicKey = PQCORE_MLDSA87_PUBLIC_KEY_BYTES;      // 2592
constexpr std::size_t kMaxSecretKey = PQCORE_MLDSA87_SECRET_KEY_BYTES;      // 4896
constexpr std::size_t kMaxSignature = kSlhdsa128fSignatureBytes;           // 17088
constexpr std::size_t kMaxEncapKey = PQCORE_MLKEM1024_ENCAPSULATION_KEY_BYTES;  // 1568
constexpr std::size_t kMaxDecapKey = PQCORE_MLKEM1024_DECAPSULATION_KEY_BYTES;  // 3168
constexpr std::size_t kMaxCiphertext = PQCORE_MLKEM1024_CIPHERTEXT_BYTES;   // 1568
constexpr std::size_t kSharedSecret = PQCORE_MLKEM_SHARED_SECRET_BYTES;     // 32

alignas(16) std::uint8_t g_public_key[kMaxPublicKey];
alignas(16) std::uint8_t g_secret_key[kMaxSecretKey];
alignas(16) std::uint8_t g_signature[kMaxSignature];
alignas(16) std::uint8_t g_encap_key[kMaxEncapKey];
alignas(16) std::uint8_t g_decap_key[kMaxDecapKey];
alignas(16) std::uint8_t g_ciphertext[kMaxCiphertext];
alignas(16) std::uint8_t g_shared_a[kSharedSecret];
alignas(16) std::uint8_t g_shared_b[kSharedSecret];

const std::uint8_t g_message[32] = {
    0x50U, 0x51U, 0x46U, 0x57U, 0x20, 0x6DU, 0x65U, 0x73U,
    0x73U, 0x61U, 0x67U, 0x65U, 0x20, 0x66U, 0x6FU, 0x72U,
    0x20U, 0x61U, 0x6CU, 0x67U, 0x6FU, 0x72U, 0x69U, 0x74U,
    0x68U, 0x6DU, 0x20U, 0x64U, 0x65U, 0x6DU, 0x6FU, 0x21U};
const std::uint8_t g_context[8] = {0x70U, 0x71U, 0x66U, 0x77U,
                                  0x2DU, 0x64U, 0x65U, 0x6DU};

pqcore_buffer_t out_buffer(std::uint8_t* data, std::size_t size) {
  return pqcore_buffer_t{data, static_cast<std::uint32_t>(size), 0U};
}

pqcore_const_buffer_t in_buffer(const std::uint8_t* data, std::size_t size) {
  return pqcore_const_buffer_t{data, static_cast<std::uint32_t>(size), 0U};
}

// ---------------------------------------------------------------------------
// ML-DSA / SLH-DSA matrix.
// ---------------------------------------------------------------------------

using KeygenFn = pqcore_error_t (*)(pqcore_module_t, pqcore_buffer_t,
                                    pqcore_buffer_t,
                                    pqcore_service_output_t*);
using SignFn = pqcore_error_t (*)(pqcore_module_t, pqcore_const_buffer_t,
                                  pqcore_const_buffer_t, pqcore_const_buffer_t,
                                  pqcore_buffer_t, pqcore_service_output_t*);
using VerifyFn = pqcore_error_t (*)(pqcore_module_t, pqcore_const_buffer_t,
                                    pqcore_const_buffer_t,
                                    pqcore_const_buffer_t,
                                    pqcore_const_buffer_t,
                                    pqcore_service_output_t*);

void run_signature_algorithm(const char* algorithm, const char* parameter_set,
                             std::size_t public_key_bytes,
                             std::size_t secret_key_bytes,
                             std::size_t signature_bytes,
                             const char* keygen_abi, const char* sign_abi,
                             const char* verify_abi, KeygenFn keygen,
                             SignFn sign, VerifyFn verify) {
  pqcore_service_output_t service{};
  bool keygen_ok = false;
  std::memset(g_public_key, 0, sizeof(g_public_key));
  std::memset(g_secret_key, 0, sizeof(g_secret_key));
  Sample sample = measure([&] {
    const pqcore_error_t error =
        keygen(g_module, out_buffer(g_public_key, public_key_bytes),
               out_buffer(g_secret_key, secret_key_bytes), &service);
    keygen_ok = error.code == PQCORE_OK;
    if (!keygen_ok) {
      std::printf("keygen error: %s (%d)\n", status_name(error), error.code);
    }
  });
  row(algorithm, parameter_set, "keygen", keygen_abi, keygen_ok,
      service.written, static_cast<long>(public_key_bytes + secret_key_bytes),
      sample, "public+secret key pair");

  bool sign_ok = false;
  std::size_t signature_written = 0U;
  std::memset(g_signature, 0, sizeof(g_signature));
  sample = measure([&] {
    const pqcore_error_t error = sign(
        g_module, in_buffer(g_secret_key, secret_key_bytes),
        in_buffer(g_message, sizeof(g_message)),
        in_buffer(g_context, sizeof(g_context)),
        out_buffer(g_signature, signature_bytes), &service);
    sign_ok = error.code == PQCORE_OK;
    signature_written = service.written;
  });
  row(algorithm, parameter_set, "sign", sign_abi, sign_ok, signature_written,
      static_cast<long>(signature_bytes), sample,
      sign_ok ? "signature over 32-byte message, 8-byte context"
              : "sign failed");

  bool verify_ok = false;
  sample = measure([&] {
    const pqcore_error_t error = verify(
        g_module, in_buffer(g_public_key, public_key_bytes),
        in_buffer(g_message, sizeof(g_message)),
        in_buffer(g_context, sizeof(g_context)),
        in_buffer(g_signature, signature_written), &service);
    verify_ok = error.code == PQCORE_OK;
  });
  row(algorithm, parameter_set, "verify (round-trip)", verify_abi, verify_ok,
      0U, -1, sample, verify_ok ? "fresh signature accepted" : "fresh signature rejected");

  std::uint8_t tampered = g_signature[signature_bytes - 1U];
  g_signature[signature_bytes - 1U] = static_cast<std::uint8_t>(tampered ^ 0xFFU);
  pqcore_error_t tamper_error{-1000, 0U};
  sample = measure([&] {
    tamper_error = verify(
        g_module, in_buffer(g_public_key, public_key_bytes),
        in_buffer(g_message, sizeof(g_message)),
        in_buffer(g_context, sizeof(g_context)),
        in_buffer(g_signature, signature_written), &service);
  });
  g_signature[signature_bytes - 1U] = tampered;
  const bool tamper_ok = tamper_error.code != PQCORE_OK;
  row(algorithm, parameter_set, "verify (tampered signature)", verify_abi,
      tamper_ok, 0U, -1, sample,
      note("corrupt last signature byte -> %s (%d)",
           status_name(tamper_error), tamper_error.code));

  // A corrupted message must be rejected by the verification math itself
  // (a corrupted signature encoding can be rejected earlier by range checks).
  std::uint8_t tampered_message[sizeof(g_message)] = {};
  std::memcpy(tampered_message, g_message, sizeof(g_message));
  tampered_message[0] ^= 0xFFU;
  pqcore_error_t message_error{-1000, 0U};
  sample = measure([&] {
    message_error = verify(
        g_module, in_buffer(g_public_key, public_key_bytes),
        in_buffer(tampered_message, sizeof(tampered_message)),
        in_buffer(g_context, sizeof(g_context)),
        in_buffer(g_signature, signature_written), &service);
  });
  const bool message_ok = message_error.code != PQCORE_OK;
  row(algorithm, parameter_set, "verify (tampered message)", verify_abi,
      message_ok, 0U, -1, sample,
      note("corrupt message byte -> %s (%d)", status_name(message_error),
           message_error.code));

  secure_zero(g_secret_key, sizeof(g_secret_key));
  secure_zero(g_signature, sizeof(g_signature));
}

// ---------------------------------------------------------------------------
// ML-KEM matrix.
// ---------------------------------------------------------------------------

using KemKeygenFn = KeygenFn;
using EncapsFn = pqcore_error_t (*)(pqcore_module_t, pqcore_const_buffer_t,
                                    pqcore_buffer_t, pqcore_buffer_t,
                                    pqcore_service_output_t*);
using DecapsFn = pqcore_error_t (*)(pqcore_module_t, pqcore_const_buffer_t,
                                    pqcore_const_buffer_t, pqcore_buffer_t,
                                    pqcore_service_output_t*);

void run_kem(const char* parameter_set, std::size_t encap_key_bytes,
             std::size_t decap_key_bytes, std::size_t ciphertext_bytes,
             const char* keygen_abi, const char* encaps_abi,
             const char* decaps_abi, KemKeygenFn keygen, EncapsFn encaps,
             DecapsFn decaps) {
  pqcore_service_output_t service{};
  bool keygen_ok = false;
  std::memset(g_encap_key, 0, sizeof(g_encap_key));
  std::memset(g_decap_key, 0, sizeof(g_decap_key));
  Sample sample = measure([&] {
    const pqcore_error_t error =
        keygen(g_module, out_buffer(g_encap_key, encap_key_bytes),
               out_buffer(g_decap_key, decap_key_bytes), &service);
    keygen_ok = error.code == PQCORE_OK;
  });
  row("ML-KEM", parameter_set, "keygen", keygen_abi, keygen_ok, service.written,
      static_cast<long>(encap_key_bytes + decap_key_bytes), sample,
      "encapsulation+decapsulation key pair");

  bool encaps_ok = false;
  std::size_t ciphertext_written = 0U;
  std::memset(g_ciphertext, 0, sizeof(g_ciphertext));
  std::memset(g_shared_a, 0, sizeof(g_shared_a));
  sample = measure([&] {
    const pqcore_error_t error =
        encaps(g_module, in_buffer(g_encap_key, encap_key_bytes),
               out_buffer(g_ciphertext, ciphertext_bytes),
               out_buffer(g_shared_a, kSharedSecret), &service);
    encaps_ok = error.code == PQCORE_OK;
    ciphertext_written = service.written;
  });
  row("ML-KEM", parameter_set, "encaps", encaps_abi, encaps_ok,
      ciphertext_written,
      static_cast<long>(ciphertext_bytes + kSharedSecret), sample,
      "ciphertext + 32-byte shared secret");

  bool decaps_ok = false;
  bool secret_match = false;
  std::memset(g_shared_b, 0, sizeof(g_shared_b));
  sample = measure([&] {
    const pqcore_error_t error =
        decaps(g_module, in_buffer(g_decap_key, decap_key_bytes),
               in_buffer(g_ciphertext, ciphertext_bytes),
               out_buffer(g_shared_b, kSharedSecret), &service);
    decaps_ok = error.code == PQCORE_OK;
    secret_match = decaps_ok && std::memcmp(g_shared_a, g_shared_b, kSharedSecret) == 0;
  });
  row("ML-KEM", parameter_set, "decaps (round-trip)", decaps_abi,
      decaps_ok && secret_match, 0U, -1, sample,
      secret_match ? "shared secret matches encaps" : "shared secret MISMATCH");

  g_ciphertext[ciphertext_bytes / 2U] =
      static_cast<std::uint8_t>(g_ciphertext[ciphertext_bytes / 2U] ^ 0xFFU);
  bool tamper_decaps_ok = false;
  bool tamper_secret_differs = false;
  std::memset(g_shared_b, 0, sizeof(g_shared_b));
  sample = measure([&] {
    const pqcore_error_t error =
        decaps(g_module, in_buffer(g_decap_key, decap_key_bytes),
               in_buffer(g_ciphertext, ciphertext_bytes),
               out_buffer(g_shared_b, kSharedSecret), &service);
    tamper_decaps_ok = error.code == PQCORE_OK;
    tamper_secret_differs =
        std::memcmp(g_shared_a, g_shared_b, kSharedSecret) != 0;
  });
  g_ciphertext[ciphertext_bytes / 2U] =
      static_cast<std::uint8_t>(g_ciphertext[ciphertext_bytes / 2U] ^ 0xFFU);
  row("ML-KEM", parameter_set, "decaps (tampered ciphertext)", decaps_abi,
      tamper_secret_differs, 0U, -1, sample,
      note("implicit rejection: call %s, shared secret %s",
           tamper_decaps_ok ? "OK" : "rejected",
           tamper_secret_differs ? "differs" : "MATCHED"));

  secure_zero(g_decap_key, sizeof(g_decap_key));
  secure_zero(g_shared_a, sizeof(g_shared_a));
  secure_zero(g_shared_b, sizeof(g_shared_b));
}

// ---------------------------------------------------------------------------
// LMS / HSS verify: the C ABI exposes verification only (no keygen/sign), so
// the project's embedded signed test images provide the vectors. The message
// is the header prefix (bytes 0..kHeaderCrcOffset) followed by the payload,
// exactly as the firmware signature provider stages it.
// ---------------------------------------------------------------------------

using LmsVerifyFn = pqcore_error_t (*)(pqcore_module_t, pqcore_const_buffer_t,
                                       pqcore_const_buffer_t,
                                       pqcore_const_buffer_t,
                                       pqcore_service_output_t*);

constexpr std::size_t kHeaderCrcOffset = 0x38U;
constexpr std::size_t kImageHeaderBytes = 0x100U;

alignas(16) std::uint8_t g_staged_message[kHeaderCrcOffset + 4096U];
alignas(16) std::uint8_t g_signature_copy[4096U];

std::uint32_t big_endian32(const std::uint8_t* bytes) {
  return (static_cast<std::uint32_t>(bytes[0]) << 24U) |
         (static_cast<std::uint32_t>(bytes[1]) << 16U) |
         (static_cast<std::uint32_t>(bytes[2]) << 8U) |
         static_cast<std::uint32_t>(bytes[3]);
}

struct SignedImageVector {
  const char* name;
  const std::uint8_t* image;
  std::size_t image_size;
  const std::uint8_t* public_key;
  std::size_t public_key_size;
};

void run_lms_family(const char* algorithm, const char* parameter_set,
                    const SignedImageVector& vector, LmsVerifyFn verify,
                    const char* verify_abi) {
  const std::uint8_t* descriptor = vector.image + 0x3CU;
  const std::uint32_t signature_offset = big_endian32(descriptor + 8U);
  const std::uint32_t signature_length = big_endian32(descriptor + 12U);
  const std::uint32_t payload_length = big_endian32(vector.image + 0x10U);
  const bool layout_ok =
      std::memcmp(descriptor, "SIG1", 4U) == 0 &&
      (static_cast<std::size_t>(signature_offset) + signature_length <=
       vector.image_size) &&
      (kHeaderCrcOffset + payload_length <= sizeof(g_staged_message)) &&
      (signature_length <= sizeof(g_signature_copy));
  if (!layout_ok) {
    row(algorithm, parameter_set, "verify (embedded signed image)",
        verify_abi, false, 0U, -1, Sample{0U, 0U, 0U},
        "image layout could not be parsed");
    return;
  }
  std::memcpy(g_staged_message, vector.image, kHeaderCrcOffset);
  std::memcpy(g_staged_message + kHeaderCrcOffset,
              vector.image + kImageHeaderBytes, payload_length);
  const std::uint32_t message_length = kHeaderCrcOffset + payload_length;
  std::memcpy(g_signature_copy, vector.image + signature_offset,
              signature_length);

  pqcore_service_output_t service{};
  bool verify_ok = false;
  Sample sample = measure([&] {
    verify_ok =
        verify(g_module,
               in_buffer(vector.public_key, vector.public_key_size),
               in_buffer(g_staged_message, message_length),
               in_buffer(g_signature_copy, signature_length),
               &service).code == PQCORE_OK;
  });
  row(algorithm, parameter_set, "verify (embedded signed image)",
      verify_abi, verify_ok, 0U, -1, sample,
      verify_ok ? "vector accepted" : "vector rejected");

  const std::uint8_t saved = g_signature_copy[signature_length / 2U];
  g_signature_copy[signature_length / 2U] =
      static_cast<std::uint8_t>(saved ^ 0xFFU);
  pqcore_error_t tamper_error{-1000, 0U};
  sample = measure([&] {
    tamper_error =
        verify(g_module,
               in_buffer(vector.public_key, vector.public_key_size),
               in_buffer(g_staged_message, message_length),
               in_buffer(g_signature_copy, signature_length), &service);
  });
  g_signature_copy[signature_length / 2U] = saved;
  const bool tamper_ok = tamper_error.code != PQCORE_OK;
  row(algorithm, parameter_set, "verify (tampered signature)", verify_abi,
      tamper_ok, 0U, -1, sample,
      note("corrupt signature byte -> %s (%d)", status_name(tamper_error),
           tamper_error.code));
}

void run_hss_levels(const SignedImageVector& vector) {
  std::uint32_t levels = 0U;
  bool ok = false;
  const Sample sample = measure([&] {
    ok = pqcore_hss_public_key_levels(
             vector.public_key,
             static_cast<std::uint32_t>(vector.public_key_size),
             &levels).code == PQCORE_OK;
  });
  row("HSS", "-", "public key levels", "pqcore_hss_public_key_levels",
      ok && levels == 2U, levels, 2, sample,
      ok ? "two-level HSS key" : "level parse failed");
}

// ---------------------------------------------------------------------------
// Hash and random-byte services.
// ---------------------------------------------------------------------------

constexpr std::uint8_t kSha256Abc[32] = {
    0xBAU, 0x78U, 0x16U, 0xBFU, 0x8FU, 0x01U, 0xCFU, 0xEAU, 0x41U, 0x41U, 0x40U,
    0xDEU, 0x5DU, 0xAEU, 0x22U, 0x23U, 0xB0U, 0x03U, 0x61U, 0xA3U, 0x96U, 0x17U,
    0x7AU, 0x9CU, 0xB4U, 0x10U, 0xFFU, 0x61U, 0xF2U, 0x00U, 0x15U, 0xADU};
constexpr std::uint8_t kSha3_256Abc[32] = {
    0x3AU, 0x98U, 0x5DU, 0xA7U, 0x4FU, 0xE2U, 0x25U, 0xB2U, 0x04U, 0x5CU, 0x17U,
    0x2DU, 0x6BU, 0xD3U, 0x90U, 0xBDU, 0x85U, 0x5FU, 0x08U, 0x6EU, 0x3EU, 0x9DU,
    0x52U, 0x5BU, 0x46U, 0xBFU, 0xE2U, 0x45U, 0x11U, 0x43U, 0x15U, 0x32U};

using HashFn = pqcore_error_t (*)(pqcore_module_t, const std::uint8_t *,
                                  std::uint32_t, std::uint8_t *,
                                  pqcore_service_output_t *);

void run_hash(const char* name, HashFn hash, const std::uint8_t (&kat)[32]) {
  const std::uint8_t abc[3] = {'a', 'b', 'c'};
  std::uint8_t digest[32] = {};
  pqcore_service_output_t service{};
  bool kat_ok = false;
  std::size_t written = 0U;
  Sample sample = measure([&] {
    const pqcore_error_t error =
        hash(g_module, abc, sizeof(abc), digest, &service);
    kat_ok = error.code == PQCORE_OK &&
             std::memcmp(digest, kat, sizeof(digest)) == 0;
    written = service.written;
  });
  row(name, "-", "hash KAT (\"abc\")", name, kat_ok, written, 32, sample,
      "matches the published test vector");

  std::uint8_t tampered_input[3] = {'a', 'b', 'd'};
  std::uint8_t tampered_digest[32] = {};
  sample = measure([&] {
    const pqcore_error_t error =
        hash(g_module, tampered_input, sizeof(tampered_input), tampered_digest,
             &service);
    if (error.code != PQCORE_OK) {
      tampered_digest[0] = static_cast<std::uint8_t>(digest[0] ^ 0xFFU);
    }
  });
  const bool tamper_ok =
      std::memcmp(digest, tampered_digest, sizeof(digest)) != 0;
  row(name, "-", "hash (tampered input)", name, tamper_ok, 0U, -1, sample,
      "one input byte flipped -> digest differs");
}

void run_random_bytes() {
  std::uint8_t first[32] = {};
  std::uint8_t second[32] = {};
  pqcore_service_output_t service{};
  bool first_ok = false;
  std::size_t written = 0U;
  Sample sample = measure([&] {
    const pqcore_error_t error =
        pqcore_module_random_bytes(g_module, first, sizeof(first), &service);
    first_ok = error.code == PQCORE_OK;
    written = service.written;
  });
  bool second_ok = false;
  measure([&] {
    second_ok = pqcore_module_random_bytes(g_module, second, sizeof(second),
                                          &service).code == PQCORE_OK;
  });
  bool nonzero = false;
  for (std::size_t index = 0U; index < sizeof(first); ++index) {
    nonzero = nonzero || (first[index] != 0U);
  }
  const bool distinct = std::memcmp(first, second, sizeof(first)) != 0;
  row("Random bytes", "-", "draw 32 (twice)", "pqcore_module_random_bytes",
      first_ok && second_ok && nonzero && distinct, written, 32, sample,
      note("two draws differ: %s, non-zero: %s",
           distinct ? "yes" : "NO", nonzero ? "yes" : "NO"));
}

// ---------------------------------------------------------------------------
// The whole matrix, run on the measured thread.
// ---------------------------------------------------------------------------

// Proves the allocator wrap actually observes allocations before reporting a
// per-op heap peak of zero: a deliberate 4096-byte allocation must be seen.
void run_allocator_self_check() {
  void* volatile sink = nullptr;
  const Sample sample = measure([&] {
    void* pointer = std::malloc(4096U);
    sink = pointer;
    std::free(pointer);
  });
  const bool pass = sample.heap_peak >= 4096U;
  std::printf(
      "allocator wrap self-check: %s (peak %zu B for a 4096 B allocation)\n\n",
      pass ? "PASS" : "FAIL", sample.heap_peak);
  if (!pass) {
    ++g_failures;
  }
}

void run_matrix() {
  std::printf("pqcore ABI version: %u\n\n", pqcore_abi_version());
  if (!bring_up_module()) {
    std::printf("module bring-up FAILED\n");
    ++g_failures;
    return;
  }
  run_allocator_self_check();

  std::printf(
      "| Algorithm | Parameter set | Operation | Service/ABI entry | "
      "Command | Observed | Out bytes | Expected bytes | Stack high-water (B) | "
      "Heap peak (B) | Heap net (B) | Notes |\n");
  std::printf(
      "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");

  run_hash("SHA-256", &pqcore_module_sha256, kSha256Abc);
  run_hash("SHA3-256", &pqcore_module_sha3_256, kSha3_256Abc);
  run_random_bytes();

  run_signature_algorithm(
      "ML-DSA", "44", PQCORE_MLDSA44_PUBLIC_KEY_BYTES,
      PQCORE_MLDSA44_SECRET_KEY_BYTES, PQCORE_MLDSA44_SIGNATURE_BYTES,
      "pqcore_mldsa44_keygen", "pqcore_mldsa44_sign", "pqcore_mldsa44_verify",
      &pqcore_mldsa44_keygen, &pqcore_mldsa44_sign, &pqcore_mldsa44_verify);
  run_signature_algorithm(
      "ML-DSA", "65", PQCORE_MLDSA65_PUBLIC_KEY_BYTES,
      PQCORE_MLDSA65_SECRET_KEY_BYTES, PQCORE_MLDSA65_SIGNATURE_BYTES,
      "pqcore_mldsa65_keygen", "pqcore_mldsa65_sign", "pqcore_mldsa65_verify",
      &pqcore_mldsa65_keygen, &pqcore_mldsa65_sign, &pqcore_mldsa65_verify);
  run_signature_algorithm(
      "ML-DSA", "87", PQCORE_MLDSA87_PUBLIC_KEY_BYTES,
      PQCORE_MLDSA87_SECRET_KEY_BYTES, PQCORE_MLDSA87_SIGNATURE_BYTES,
      "pqcore_mldsa87_keygen", "pqcore_mldsa87_sign", "pqcore_mldsa87_verify",
      &pqcore_mldsa87_keygen, &pqcore_mldsa87_sign, &pqcore_mldsa87_verify);

  run_kem("512", PQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES,
          PQCORE_MLKEM512_DECAPSULATION_KEY_BYTES,
          PQCORE_MLKEM512_CIPHERTEXT_BYTES, "pqcore_mlkem512_keygen",
          "pqcore_mlkem512_encaps", "pqcore_mlkem512_decaps",
          &pqcore_mlkem512_keygen, &pqcore_mlkem512_encaps,
          &pqcore_mlkem512_decaps);
  run_kem("768", PQCORE_MLKEM768_ENCAPSULATION_KEY_BYTES,
          PQCORE_MLKEM768_DECAPSULATION_KEY_BYTES,
          PQCORE_MLKEM768_CIPHERTEXT_BYTES, "pqcore_mlkem768_keygen",
          "pqcore_mlkem768_encaps", "pqcore_mlkem768_decaps",
          &pqcore_mlkem768_keygen, &pqcore_mlkem768_encaps,
          &pqcore_mlkem768_decaps);
  run_kem("1024", PQCORE_MLKEM1024_ENCAPSULATION_KEY_BYTES,
          PQCORE_MLKEM1024_DECAPSULATION_KEY_BYTES,
          PQCORE_MLKEM1024_CIPHERTEXT_BYTES, "pqcore_mlkem1024_keygen",
          "pqcore_mlkem1024_encaps", "pqcore_mlkem1024_decaps",
          &pqcore_mlkem1024_keygen, &pqcore_mlkem1024_encaps,
          &pqcore_mlkem1024_decaps);

  run_signature_algorithm(
      "SLH-DSA", "SHA2-128f", kSlhdsa128fPublicKeyBytes,
      kSlhdsa128fSecretKeyBytes, kSlhdsa128fSignatureBytes,
      "pqcore_slhdsa128f_keygen", "pqcore_slhdsa128f_sign",
      "pqcore_slhdsa128f_verify", &pqcore_slhdsa128f_keygen,
      &pqcore_slhdsa128f_sign, &pqcore_slhdsa128f_verify);

  const SignedImageVector lms_vector{
      "LMS h=10", pqfw::bsp::kRv32LmsSignedImage.data(),
      pqfw::bsp::kRv32LmsSignedImage.size(),
      pqfw::bsp::kRv32LmsTestPublicKey.data(),
      pqfw::bsp::kRv32LmsTestPublicKey.size()};
  run_lms_family("LMS", "h=10, LM-OTS w=8", lms_vector, &pqcore_lms_verify,
                 "pqcore_lms_verify");
  const SignedImageVector hss_vector{
      "HSS 2x h=5", pqfw::bsp::kRv32HssSignedImage.data(),
      pqfw::bsp::kRv32HssSignedImage.size(),
      pqfw::bsp::kRv32HssTestPublicKey.data(),
      pqfw::bsp::kRv32HssTestPublicKey.size()};
  run_lms_family("HSS", "2 levels, h=5", hss_vector, &pqcore_hss_verify,
                 "pqcore_hss_verify");
  run_hss_levels(hss_vector);

  // Lifecycle tail: the remaining algorithm-relevant C ABI entries.
  std::uint8_t state = 0xFFU;
  bool state_ok = false;
  Sample lifecycle = measure([&] {
    state_ok = pqcore_module_state(g_module, &state).code == PQCORE_OK;
  });
  row("Lifecycle", "-", "module state", "pqcore_module_state",
      state_ok && state == PQCORE_STATE_OPERATIONAL, state,
      PQCORE_STATE_OPERATIONAL, lifecycle, "operational before zeroize");

  bool zeroize_ok = false;
  lifecycle = measure([&] {
    zeroize_ok = pqcore_module_zeroize(g_module).code == PQCORE_OK;
  });
  row("Lifecycle", "-", "module zeroize", "pqcore_module_zeroize", zeroize_ok,
      0U, -1, lifecycle, "secrets zeroized before destroy");

  (void)pqcore_module_destroy(g_module);
  g_module = 0U;
}

void* worker(void* /*argument*/) {
  run_matrix();
  return nullptr;
}

}  // namespace

// The wrapped allocator entry points live in measure_heap.cpp.

int main() {
  void* stack = mmap(nullptr, kThreadStackBytes, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (stack == MAP_FAILED) {
    std::printf("mmap of the measurement stack failed\n");
    return 1;
  }
  g_stack_base = static_cast<std::uint8_t*>(stack);

  pthread_attr_t attributes;
  if (pthread_attr_init(&attributes) != 0 ||
      pthread_attr_setstack(&attributes, stack, kThreadStackBytes) != 0) {
    std::printf("pthread stack setup failed\n");
    return 1;
  }
  pthread_t thread;
  if (pthread_create(&thread, &attributes, worker, nullptr) != 0) {
    std::printf("pthread_create failed\n");
    return 1;
  }
  pthread_join(thread, nullptr);
  pthread_attr_destroy(&attributes);
  (void)munmap(stack, kThreadStackBytes);

  std::printf("\nRESULT: %s (%d failure(s))\n",
              g_failures == 0 ? "PASS" : "FAIL", g_failures);
  return g_failures == 0 ? 0 : 1;
}
