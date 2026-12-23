// Independent verifier for a captured attestation quote.
//
// The firmware signs the 80-byte quote body (version, SVN, stage count,
// algorithm, nonce, measurement) and appends the signature. This tool takes
// the LMS public key and the raw quote, and verifies the signature through
// PQCore's C ABI (pqcore_lms_verify) - the same verifier the boot path uses,
// but a separate process and a separate link, not the firmware that produced
// the quote.
//
// It checks the signature only. Field policy (SVN, nonce, algorithm) and the
// measurement cross-check are done by the caller, which knows what it asked
// for.
//
// Usage: verify_quote --public-key <hexfile> --quote <binfile>
// Exit: 0 signature valid, 1 invalid, 2 usage/format error.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "pqcore.h"

namespace {

constexpr std::size_t kQuoteBodyBytes = 80U;

// SHA-256 of the empty string: the integrity check hashes a zero-length
// caller image (same constant as tests/unit/pqcore_host_engine.cpp).
constexpr std::uint8_t kEmptyImageSha256[32] = {
    0xE3U, 0xB0U, 0xC4U, 0x42U, 0x98U, 0xFCU, 0x1CU, 0x14U, 0x9AU, 0xFBU, 0xF4U,
    0xC8U, 0x99U, 0x6FU, 0xB9U, 0x24U, 0x27U, 0xAEU, 0x41U, 0xE4U, 0x64U, 0x9BU,
    0x93U, 0x4CU, 0xA4U, 0x95U, 0x99U, 0x1BU, 0x78U, 0x52U, 0xB8U, 0x55U};

// One operational PQCore module, exactly like the firmware test harness:
// the LMS verifier requires a live operational handle, not a null one.
bool bring_up_module(pqcore_module_t& out) {
  pqcore_module_t module = 0U;
  pqcore_error_t error = pqcore_module_create(&module);
  if (error.code != PQCORE_OK) return false;
  const std::uint8_t empty = 0U;
  error = pqcore_module_integrity_check(module, &empty, 0U,
                                        kEmptyImageSha256);
  if (error.code == PQCORE_OK) {
    error = pqcore_module_self_test(module);
  }
  std::uint8_t seed[48] = {};
  for (std::size_t index = 0U; index < sizeof(seed); ++index) {
    seed[index] = static_cast<std::uint8_t>(index);
  }
  if (error.code == PQCORE_OK) {
    error = pqcore_module_instantiate_drbg(module, seed,
                                          static_cast<std::uint32_t>(sizeof(seed)));
  }
  // The host runs on an OS CSPRNG; PQCore's own C ABI tests declare the same
  // class because the C ABI does not forward its test-entropy feature.
  if (error.code == PQCORE_OK) {
    error = pqcore_module_declare_entropy_source(
        module, PQCORE_ENTROPY_CLASS_OS_CSPRNG, 256U);
  }
  if (error.code == PQCORE_OK) {
    error = pqcore_module_finalize(module);
  }
  if (error.code != PQCORE_OK) {
    (void)pqcore_module_destroy(module);
    return false;
  }
  out = module;
  return true;
}

int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool read_hex(const char* path, std::vector<std::uint8_t>& out) {
  std::FILE* file = std::fopen(path, "r");
  if (file == nullptr) return false;
  char buffer[4096];
  std::size_t length = std::fread(buffer, 1U, sizeof(buffer), file);
  std::fclose(file);
  std::size_t index = 0U;
  int high = -1;
  while (index < length) {
    const char c = buffer[index++];
    if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
    const int nibble = hex_nibble(c);
    if (nibble < 0) return false;
    if (high < 0) {
      high = nibble;
    } else {
      out.push_back(static_cast<std::uint8_t>((high << 4) | nibble));
      high = -1;
    }
  }
  return high < 0;
}

bool read_file(const char* path, std::vector<std::uint8_t>& out) {
  std::FILE* file = std::fopen(path, "rb");
  if (file == nullptr) return false;
  std::uint8_t chunk[4096];
  std::size_t length = 0U;
  while ((length = std::fread(chunk, 1U, sizeof(chunk), file)) > 0U) {
    out.insert(out.end(), chunk, chunk + length);
  }
  std::fclose(file);
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  const char* public_key_path = nullptr;
  const char* quote_path = nullptr;
  for (int index = 1; index + 1 < argc; index += 2) {
    if (std::strcmp(argv[index], "--public-key") == 0) {
      public_key_path = argv[index + 1];
    } else if (std::strcmp(argv[index], "--quote") == 0) {
      quote_path = argv[index + 1];
    } else {
      std::printf("unknown argument: %s\n", argv[index]);
      return 2;
    }
  }
  if (public_key_path == nullptr || quote_path == nullptr) {
    std::printf("usage: %s --public-key <hexfile> --quote <binfile>\n", argv[0]);
    return 2;
  }

  std::vector<std::uint8_t> public_key;
  std::vector<std::uint8_t> quote;
  if (!read_hex(public_key_path, public_key)) {
    std::printf("cannot read public key hex: %s\n", public_key_path);
    return 2;
  }
  if (!read_file(quote_path, quote)) {
    std::printf("cannot read quote: %s\n", quote_path);
    return 2;
  }
  if (quote.size() <= kQuoteBodyBytes) {
    std::printf("quote too short: %zu bytes\n", quote.size());
    return 2;
  }

  pqcore_module_t module = 0U;
  if (!bring_up_module(module)) {
    std::printf("PQCore module bring-up failed\n");
    return 2;
  }
  const pqcore_const_buffer_t key{public_key.data(),
                                  static_cast<std::uint32_t>(public_key.size()),
                                  0U};
  const pqcore_const_buffer_t message{
      quote.data(), static_cast<std::uint32_t>(kQuoteBodyBytes), 0U};
  const pqcore_const_buffer_t signature{
      quote.data() + kQuoteBodyBytes,
      static_cast<std::uint32_t>(quote.size() - kQuoteBodyBytes), 0U};
  pqcore_service_output_t service{};
  const pqcore_error_t error =
      pqcore_lms_verify(module, key, message, signature, &service);
  (void)pqcore_module_destroy(module);
  std::printf("pqcore_lms_verify: code=%d detail=%u (key %zu B, quote %zu B)\n",
              error.code, error.detail, public_key.size(), quote.size());
  return error.code == PQCORE_OK ? 0 : 1;
}
