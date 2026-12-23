// Host-side command-session driver for the protocol conformance transcripts.
//
// It exercises the same pqfw::app::CommandSession the RV32 UART transport runs
// (framed decoder -> replay window -> command router -> writer), on the host,
// with the same request bytes. The engine here only needs SHA3-256 for the
// quote measurement path; the transcript commands (echo, version) never reach
// it, so a deterministic stand-in is enough and no PQCore checkout is needed.
//
// Wire format of the request/response files (big-endian, unambiguous):
//   repeat: u32 length, then `length` bytes of one transport frame
// One response record is written per request record; a request that is
// refused writes a zero-length record (no response bytes), exactly like the
// firmware, which writes nothing for a refused command.
//
// Usage: pqfw_host_transport <requests.bin> <responses.bin>

#include <array>
#include <cstdio>
#include <cstdlib>

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/app/command_session.hpp"
#include "pqfw/config.hpp"
#include "pqfw/core/types.hpp"

namespace {

using pqfw::u8;
using pqfw::u32;

// Deterministic stand-in for the module hash. It is never called by the
// conformance transcript; if a future transcript adds a quote command this
// must be replaced with the real engine so the bytes stay comparable.
pqfw::abi::PqcoreError stand_in_sha3(
    pqfw::abi::PqcoreModule /*module*/, const u8* input, u32 input_length,
    u8* digest_out, pqfw::abi::PqcoreServiceOutput* service) noexcept {
  for (u32 index = 0U; index < pqfw::kHashBytes; ++index) {
    digest_out[index] = static_cast<u8>(0xA5U ^ index);
  }
  for (u32 index = 0U; index < input_length; ++index) {
    digest_out[index % pqfw::kHashBytes] ^= input[index];
  }
  if (service != nullptr) {
    service->indicator = 1U;
    service->written = pqfw::kHashBytes;
  }
  return pqfw::abi::PqcoreError{pqfw::abi::kPqcoreOk, 0U};
}

struct Capture {
  std::array<u8, 16U * pqfw::kMaxFrameBytes> bytes{};
  u32 length = 0U;
};

void capture_writer(void* context, const u8* data, u32 length) noexcept {
  auto* capture = static_cast<Capture*>(context);
  for (u32 index = 0U;
       index < length && capture->length < capture->bytes.size(); ++index) {
    capture->bytes[capture->length] = data[index];
    ++capture->length;
  }
}

bool read_u32(std::FILE* file, u32& value) {
  std::array<u8, 4U> raw{};
  if (std::fread(raw.data(), 1U, raw.size(), file) != raw.size()) {
    return false;
  }
  value = (static_cast<u32>(raw[0]) << 24U) |
          (static_cast<u32>(raw[1]) << 16U) |
          (static_cast<u32>(raw[2]) << 8U) | static_cast<u32>(raw[3]);
  return true;
}

bool write_u32(std::FILE* file, u32 value) {
  const std::array<u8, 4U> raw{static_cast<u8>(value >> 24U),
                              static_cast<u8>(value >> 16U),
                              static_cast<u8>(value >> 8U),
                              static_cast<u8>(value)};
  return std::fwrite(raw.data(), 1U, raw.size(), file) == raw.size();
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 3) {
    std::printf("usage: %s <requests.bin> <responses.bin>\n", argv[0]);
    return 2;
  }
  std::FILE* requests = std::fopen(argv[1], "rb");
  if (requests == nullptr) {
    std::printf("cannot open %s\n", argv[1]);
    return 2;
  }
  std::FILE* responses = std::fopen(argv[2], "wb");
  if (responses == nullptr) {
    std::fclose(requests);
    std::printf("cannot create %s\n", argv[2]);
    return 2;
  }

  pqfw::app::CommandSession session;
  Capture capture;
  session.configure(&capture_writer, &capture);
  pqfw::abi::PqcoreEngineApi engine{};
  engine.module_sha3_256 = &stand_in_sha3;
  const pqfw::app::SessionConfig config{&engine, 0U, nullptr,
                                       pqfw::ConstByteSpan(), 0U};
  if (session.initialize(config).is_err()) {
    std::printf("command session initialization failed\n");
    std::fclose(requests);
    std::fclose(responses);
    return 3;
  }

  int status = 0;
  for (;;) {
    u32 length = 0U;
    if (!read_u32(requests, length)) {
      break;  // clean end of file (a short record is a format error below)
    }
    if (length > pqfw::kMaxFrameBytes) {
      std::printf("request record too large: %u\n", length);
      status = 4;
      break;
    }
    std::array<u8, pqfw::kMaxFrameBytes> frame{};
    if (std::fread(frame.data(), 1U, length, requests) != length) {
      std::printf("truncated request record\n");
      status = 4;
      break;
    }
    capture.length = 0U;
    session.feed_bytes(frame.data(), length);
    if (!write_u32(responses, capture.length) ||
        std::fwrite(capture.bytes.data(), 1U, capture.length, responses) !=
            capture.length) {
      std::printf("response write failed\n");
      status = 5;
      break;
    }
  }

  std::fclose(requests);
  std::fclose(responses);
  std::printf("host transport: %u responses, %u replayed\n", session.responses(),
              session.replayed());
  return status;
}
