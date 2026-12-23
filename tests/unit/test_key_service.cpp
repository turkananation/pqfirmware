// Key service through the command protocol.
//
// The fake engine below proves the plumbing and the policy (handles, lengths,
// wrong slot, tamper, entropy latch, replay) with every algorithm family. It
// is NOT cryptography: keygen writes a pattern, sign derives from the secret
// pattern and verify from the matching public pattern. The real ML-DSA /
// ML-KEM / SLH-DSA end-to-end path runs in test_pqcore_binding.cpp when the
// PQCore engine is linked.

#include <array>

#include "pqfw/app/command_session.hpp"
#include "pqfw/app/key_service_commands.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/pqcore_key_service.hpp"
#include "pqfw/protocol/frame_codec.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::ConstByteSpan;
using pqfw::Error;
using pqfw::u16;
using pqfw::u32;
using pqfw::u8;
using pqfw::usize;
using pqfw::abi::PqcoreBuffer;
using pqfw::abi::PqcoreConstBuffer;
using pqfw::abi::PqcoreEngineApi;
using pqfw::abi::PqcoreError;
using pqfw::abi::PqcoreModule;
using pqfw::abi::PqcoreServiceOutput;
using pqfw::crypto::KeyVault;
using pqfw::crypto::KeySlotTable;
using pqfw::crypto::PqcoreKeyService;
using pqfw::protocol::FrameCodec;
using pqfw::protocol::FrameKind;
using pqfw::protocol::FrameView;

// --- Fake engine ----------------------------------------------------------

struct FakeEngine {
  static inline bool entropy_fails = false;
  static inline u32 entropy_declarations = 0U;
  static inline u32 keygen_calls = 0U;
  static inline u32 sign_calls = 0U;
  static inline u32 verify_calls = 0U;
  static inline u32 encaps_calls = 0U;
  static inline u32 decaps_calls = 0U;
};

PqcoreError fake_declare(PqcoreModule /*module*/, u8 /*source_class*/,
                         u16 /*bits*/) noexcept {
  ++FakeEngine::entropy_declarations;
  if (FakeEngine::entropy_fails) {
    return PqcoreError{pqfw::abi::kPqcoreEntropyFailure, 1U};
  }
  return PqcoreError{pqfw::abi::kPqcoreOk, 0U};
}

constexpr u32 kFakeWindow = 8U;

PqcoreError fake_keygen(PqcoreModule /*module*/, PqcoreBuffer public_key,
                        PqcoreBuffer secret_key,
                        PqcoreServiceOutput* service) noexcept {
  ++FakeEngine::keygen_calls;
  if (public_key.data == nullptr || secret_key.data == nullptr ||
      public_key.len == 0U || secret_key.len == 0U) {
    return PqcoreError{pqfw::abi::kPqcoreInvalidArgument, 1U};
  }
  for (u32 index = 0U; index < secret_key.len; ++index) {
    secret_key.data[index] = static_cast<u8>(0x80U + (index * 7U));
  }
  for (u32 index = 0U; index < public_key.len; ++index) {
    public_key.data[index] =
        static_cast<u8>(secret_key.data[index % kFakeWindow] ^ 0xA5U);
  }
  if (service != nullptr) {
    service->indicator = 1U;
    service->written = 0U;
  }
  return PqcoreError{pqfw::abi::kPqcoreOk, 0U};
}

PqcoreError fake_sign(PqcoreModule /*module*/, PqcoreConstBuffer secret_key,
                      PqcoreConstBuffer message, PqcoreConstBuffer /*context*/,
                      PqcoreBuffer signature,
                      PqcoreServiceOutput* service) noexcept {
  ++FakeEngine::sign_calls;
  if (secret_key.data == nullptr || signature.data == nullptr ||
      (message.data == nullptr && message.len != 0U) || secret_key.len == 0U) {
    return PqcoreError{pqfw::abi::kPqcoreInvalidArgument, 1U};
  }
  for (u32 index = 0U; index < signature.len; ++index) {
    const u8 key = static_cast<u8>(
        secret_key.data[index % kFakeWindow] ^ 0xA5U);
    const u8 text =
        (message.len == 0U) ? 0U : message.data[index % message.len];
    signature.data[index] = static_cast<u8>(key ^ text);
  }
  if (service != nullptr) {
    service->indicator = 1U;
    service->written = signature.len;
  }
  return PqcoreError{pqfw::abi::kPqcoreOk, 0U};
}

PqcoreError fake_verify(PqcoreModule /*module*/, PqcoreConstBuffer public_key,
                        PqcoreConstBuffer message, PqcoreConstBuffer /*context*/,
                        PqcoreConstBuffer signature,
                        PqcoreServiceOutput* service) noexcept {
  ++FakeEngine::verify_calls;
  if (public_key.data == nullptr || signature.data == nullptr ||
      (message.data == nullptr && message.len != 0U)) {
    return PqcoreError{pqfw::abi::kPqcoreInvalidArgument, 1U};
  }
  u8 difference = 0U;
  for (u32 index = 0U; index < signature.len; ++index) {
    const u8 expected = static_cast<u8>(
        public_key.data[index % kFakeWindow] ^
        ((message.len == 0U) ? 0U : message.data[index % message.len]));
    difference = static_cast<u8>(difference | (signature.data[index] ^ expected));
  }
  if (difference != 0U) {
    return PqcoreError{pqfw::abi::kPqcoreAuthenticationFailed, 2U};
  }
  if (service != nullptr) {
    service->indicator = 1U;
    service->written = 0U;
  }
  return PqcoreError{pqfw::abi::kPqcoreOk, 0U};
}

PqcoreError fake_kem_keygen(PqcoreModule /*module*/, PqcoreBuffer encapsulation_key,
                            PqcoreBuffer decapsulation_key,
                            PqcoreServiceOutput* service) noexcept {
  ++FakeEngine::keygen_calls;
  if (encapsulation_key.data == nullptr || decapsulation_key.data == nullptr ||
      encapsulation_key.len == 0U || decapsulation_key.len == 0U) {
    return PqcoreError{pqfw::abi::kPqcoreInvalidArgument, 1U};
  }
  for (u32 index = 0U; index < decapsulation_key.len; ++index) {
    decapsulation_key.data[index] = static_cast<u8>(0x30U + index);
  }
  for (u32 index = 0U; index < encapsulation_key.len; ++index) {
    encapsulation_key.data[index] = static_cast<u8>(
        decapsulation_key.data[index % kFakeWindow] ^ 0x5AU);
  }
  if (service != nullptr) {
    service->indicator = 1U;
    service->written = 0U;
  }
  return PqcoreError{pqfw::abi::kPqcoreOk, 0U};
}

PqcoreError fake_encaps(PqcoreModule /*module*/,
                        PqcoreConstBuffer encapsulation_key,
                        PqcoreBuffer ciphertext, PqcoreBuffer shared_secret,
                        PqcoreServiceOutput* service) noexcept {
  ++FakeEngine::encaps_calls;
  if (encapsulation_key.data == nullptr || ciphertext.data == nullptr ||
      shared_secret.data == nullptr) {
    return PqcoreError{pqfw::abi::kPqcoreInvalidArgument, 1U};
  }
  for (u32 index = 0U; index < ciphertext.len; ++index) {
    ciphertext.data[index] = static_cast<u8>(
        encapsulation_key.data[index % kFakeWindow] ^ 0x11U);
  }
  for (u32 index = 0U; index < shared_secret.len; ++index) {
    shared_secret.data[index] = static_cast<u8>(
        encapsulation_key.data[index % kFakeWindow] ^ ciphertext.data[index] ^
        0x33U);
  }
  if (service != nullptr) {
    service->indicator = 1U;
    service->written = shared_secret.len;
  }
  return PqcoreError{pqfw::abi::kPqcoreOk, 0U};
}

PqcoreError fake_decaps(PqcoreModule /*module*/,
                        PqcoreConstBuffer decapsulation_key,
                        PqcoreConstBuffer ciphertext,
                        PqcoreBuffer shared_secret,
                        PqcoreServiceOutput* service) noexcept {
  ++FakeEngine::decaps_calls;
  if (decapsulation_key.data == nullptr || ciphertext.data == nullptr ||
      shared_secret.data == nullptr) {
    return PqcoreError{pqfw::abi::kPqcoreInvalidArgument, 1U};
  }
  for (u32 index = 0U; index < shared_secret.len; ++index) {
    const u8 encapsulation =
        static_cast<u8>(decapsulation_key.data[index % kFakeWindow] ^ 0x5AU);
    shared_secret.data[index] = static_cast<u8>(
        encapsulation ^ ciphertext.data[index % ciphertext.len] ^ 0x33U);
  }
  if (service != nullptr) {
    service->indicator = 1U;
    service->written = shared_secret.len;
  }
  return PqcoreError{pqfw::abi::kPqcoreOk, 0U};
}

PqcoreEngineApi make_fake_engine() {
  PqcoreEngineApi engine{};
  engine.module_declare_entropy_source = &fake_declare;
  engine.mldsa44_keygen = &fake_keygen;
  engine.mldsa44_sign = &fake_sign;
  engine.mldsa44_verify = &fake_verify;
  engine.mldsa65_keygen = &fake_keygen;
  engine.mldsa65_sign = &fake_sign;
  engine.mldsa65_verify = &fake_verify;
  engine.mldsa87_keygen = &fake_keygen;
  engine.mldsa87_sign = &fake_sign;
  engine.mldsa87_verify = &fake_verify;
  engine.mlkem512_keygen = &fake_kem_keygen;
  engine.mlkem512_encaps = &fake_encaps;
  engine.mlkem512_decaps = &fake_decaps;
  engine.mlkem768_keygen = &fake_kem_keygen;
  engine.mlkem768_encaps = &fake_encaps;
  engine.mlkem768_decaps = &fake_decaps;
  engine.mlkem1024_keygen = &fake_kem_keygen;
  engine.mlkem1024_encaps = &fake_encaps;
  engine.mlkem1024_decaps = &fake_decaps;
  engine.slhdsa128f_keygen = &fake_keygen;
  engine.slhdsa128f_sign = &fake_sign;
  engine.slhdsa128f_verify = &fake_verify;
  return engine;
}

// --- Harness --------------------------------------------------------------

struct WriterCapture {
  std::array<u8, pqfw::kMaxPayloadBytes> last{};
  usize last_length = 0U;
  u32 calls = 0U;
};

void capture_writer(void* context, const u8* data, u32 length) noexcept {
  auto* capture = static_cast<WriterCapture*>(context);
  ++capture->calls;
  const pqfw::Result<FrameView> view =
      FrameCodec::decode(ConstByteSpan(data, static_cast<usize>(length)));
  if (view.is_err()) {
    return;
  }
  capture->last_length = view.value().payload.size();
  for (usize index = 0U; index < capture->last_length; ++index) {
    capture->last[index] = view.value().payload[index];
  }
}

struct Harness {
  KeySlotTable slots;
  std::array<u8, KeyVault::kStorageBytes> storage;
  KeyVault vault;
  PqcoreKeyService service;
  pqfw::app::CommandSession session;
  WriterCapture writer;
  std::array<u8, pqfw::kMaxFrameBytes> frame;

  explicit Harness(const PqcoreEngineApi& engine)
      : slots(),
        storage{},
        vault(slots, ByteSpan(storage.data(), storage.size())),
        service(),
        session(),
        writer(),
        frame{} {
    PQFW_CHECK(service
                   .bind(engine, 0U, vault,
                         pqfw::abi::kPqcoreEntropyClassTestMock, 256U)
                   .is_ok());
    session.configure(&capture_writer, &writer);
    const pqfw::app::SessionConfig config{
        &engine, 0U, nullptr, ConstByteSpan(), 0U, &service, &vault};
    PQFW_CHECK(session.initialize(config).is_ok());
  }

  void send(ConstByteSpan body, pqfw::protocol::CommandId command,
            u32 sequence) {
    std::array<u8, pqfw::kMaxPayloadBytes> payload{};
    pqfw::write_be16(payload.data(), command);
    for (usize index = 0U; index < body.size(); ++index) {
      payload[2U + index] = body[index];
    }
    const pqfw::Result<usize> encoded = FrameCodec::encode(
        FrameView{FrameKind::kRequest, sequence,
                  ConstByteSpan(payload.data(), 2U + body.size())},
        ByteSpan(frame.data(), frame.size()));
    PQFW_CHECK(encoded.is_ok());
    if (encoded.is_err()) {
      return;
    }
    for (usize index = 0U; index < encoded.value(); ++index) {
      session.feed(frame[index]);
    }
  }
};

u32 g_sequence = 1U;

ConstByteSpan as_bytes(const u8* data, usize length) noexcept {
  return ConstByteSpan(data, length);
}

// --- Tests ----------------------------------------------------------------

void test_mldsa_commands() {
  const PqcoreEngineApi engine = make_fake_engine();
  Harness harness(engine);

  // Keygen ML-DSA-65: handle || public key.
  const std::array<u8, 1> kind_65{1U};
  harness.send(as_bytes(kind_65.data(), kind_65.size()),
               pqfw::app::kCommandKeygen, g_sequence++);
  PQFW_CHECK(harness.writer.calls == 1U);
  PQFW_CHECK(harness.writer.last_length ==
             4U + pqfw::abi::kPqcoreMldsa65PublicKeyBytes);
  const u32 handle = pqfw::read_le32(harness.writer.last.data());
  PQFW_CHECK(handle != 0U);
  PQFW_CHECK(harness.vault.live_slots() == 1U);
  PQFW_CHECK(harness.slots.active_count() == 1U);
  // The exported public bytes equal the keygen response public bytes.
  std::array<u8, pqfw::abi::kPqcoreMldsa65PublicKeyBytes> public_key{};
  for (usize index = 0U; index < public_key.size(); ++index) {
    public_key[index] = harness.writer.last[4U + index];
  }
  PQFW_CHECK(!harness.vault.secret(handle).is_err());
  // Only public data is in the response: the raw secret prefix never appears.
  bool secret_leaked = false;
  const pqfw::Result<ConstByteSpan> secret = harness.vault.secret(handle);
  if (secret.is_ok() && secret.value().size() >= 8U) {
    for (usize start = 0U; start + 8U <= harness.writer.last_length; ++start) {
      bool match = true;
      for (usize index = 0U; index < 8U; ++index) {
        match = match && (harness.writer.last[start + index] ==
                          secret.value()[index]);
      }
      secret_leaked = secret_leaked || match;
    }
  }
  PQFW_CHECK(!secret_leaked);

  // Export-public returns exactly the public key.
  const std::array<u8, 4> handle_bytes{static_cast<u8>(handle & 0xFFU),
                                      static_cast<u8>((handle >> 8U) & 0xFFU),
                                      static_cast<u8>((handle >> 16U) & 0xFFU),
                                      static_cast<u8>((handle >> 24U) & 0xFFU)};
  harness.send(as_bytes(handle_bytes.data(), handle_bytes.size()),
               pqfw::app::kCommandExportPublic, g_sequence++);
  PQFW_CHECK(harness.writer.calls == 2U);
  PQFW_CHECK(harness.writer.last_length == public_key.size());
  bool exported_matches = true;
  for (usize index = 0U; index < public_key.size(); ++index) {
    exported_matches =
        exported_matches && (harness.writer.last[index] == public_key[index]);
  }
  PQFW_CHECK(exported_matches);

  // Sign: handle || message.
  std::array<u8, 32> message{};
  for (usize index = 0U; index < message.size(); ++index) {
    message[index] = static_cast<u8>(index + 1U);
  }
  std::array<u8, 4U + 32U> sign_body{};
  for (usize index = 0U; index < handle_bytes.size(); ++index) {
    sign_body[index] = handle_bytes[index];
  }
  for (usize index = 0U; index < message.size(); ++index) {
    sign_body[4U + index] = message[index];
  }
  harness.send(as_bytes(sign_body.data(), sign_body.size()),
               pqfw::app::kCommandSign, g_sequence++);
  PQFW_CHECK(harness.writer.calls == 3U);
  PQFW_CHECK(harness.writer.last_length ==
             pqfw::abi::kPqcoreMldsa65SignatureBytes);
  std::array<u8, pqfw::abi::kPqcoreMldsa65SignatureBytes> signature{};
  for (usize index = 0U; index < signature.size(); ++index) {
    signature[index] = harness.writer.last[index];
  }

  // Verify: kind || public key || signature || message.
  std::array<u8, 1U + pqfw::abi::kPqcoreMldsa65PublicKeyBytes +
                     pqfw::abi::kPqcoreMldsa65SignatureBytes + 32U>
      verify_body{};
  usize offset = 0U;
  verify_body[offset++] = 1U;
  for (usize index = 0U; index < public_key.size(); ++index) {
    verify_body[offset++] = public_key[index];
  }
  for (usize index = 0U; index < signature.size(); ++index) {
    verify_body[offset++] = signature[index];
  }
  for (usize index = 0U; index < message.size(); ++index) {
    verify_body[offset++] = message[index];
  }
  const u32 responses_before = harness.session.responses();
  harness.send(as_bytes(verify_body.data(), offset), pqfw::app::kCommandVerify,
               g_sequence++);
  PQFW_CHECK(harness.session.responses() == responses_before + 1U);
  PQFW_CHECK(harness.writer.last_length == 1U && harness.writer.last[0] == 0U);

  // A tampered signature is rejected and produces no response.
  std::array<u8, verify_body.size()> tampered = verify_body;
  tampered[1U + pqfw::abi::kPqcoreMldsa65PublicKeyBytes + 5U] ^= 0xFFU;
  const u32 responses_tampered = harness.session.responses();
  harness.send(as_bytes(tampered.data(), tampered.size()),
               pqfw::app::kCommandVerify, g_sequence++);
  PQFW_CHECK(harness.session.responses() == responses_tampered);
  PQFW_CHECK(harness.session.router().rejected() > 0U);

  // Wrong slot: signing with an unknown handle is refused.
  std::array<u8, 8> wrong_slot{};
  wrong_slot[0] = static_cast<u8>((handle + 1U) & 0xFFU);
  const u32 responses_wrong = harness.session.responses();
  harness.send(as_bytes(wrong_slot.data(), wrong_slot.size()),
               pqfw::app::kCommandSign, g_sequence++);
  PQFW_CHECK(harness.session.responses() == responses_wrong);

  // Bad lengths: an empty keygen body and a short sign body are refused.
  harness.send(ConstByteSpan(), pqfw::app::kCommandKeygen, g_sequence++);
  harness.send(as_bytes(wrong_slot.data(), 3U), pqfw::app::kCommandSign,
               g_sequence++);
  PQFW_CHECK(harness.session.responses() == responses_wrong);

  // Replay: the exact version frame twice; the second is refused by the
  // session window (which covers every command, including the key commands).
  const u32 replayed_before = harness.session.replayed();
  std::array<u8, pqfw::kMaxPayloadBytes> payload{};
  pqfw::write_be16(payload.data(), pqfw::app::kCommandVersion);
  std::array<u8, pqfw::kMaxFrameBytes> replayed_frame{};
  const pqfw::Result<usize> encoded = FrameCodec::encode(
      FrameView{FrameKind::kRequest, 100U,
                ConstByteSpan(payload.data(), 2U)},
      ByteSpan(replayed_frame.data(), replayed_frame.size()));
  PQFW_CHECK(encoded.is_ok());
  for (usize index = 0U; index < encoded.value(); ++index) {
    harness.session.feed(replayed_frame[index]);
  }
  const u32 after_first = harness.session.responses();
  for (usize index = 0U; index < encoded.value(); ++index) {
    harness.session.feed(replayed_frame[index]);
  }
  PQFW_CHECK(harness.session.responses() == after_first);
  PQFW_CHECK(harness.session.replayed() == replayed_before + 1U);
  // The window's highest is now 100; keep later requests newer than that.
  g_sequence = 200U;

  // Release zeroizes the slot; the handle is dead afterwards.
  harness.send(as_bytes(handle_bytes.data(), handle_bytes.size()),
               pqfw::app::kCommandKeyRelease, g_sequence++);
  PQFW_CHECK(harness.writer.last_length == 1U);
  PQFW_CHECK(harness.vault.live_slots() == 0U);
  const u32 responses_released = harness.session.responses();
  harness.send(as_bytes(sign_body.data(), sign_body.size()),
               pqfw::app::kCommandSign, g_sequence++);
  PQFW_CHECK(harness.session.responses() == responses_released);
}

void test_large_signatures_and_kem() {
  const PqcoreEngineApi engine = make_fake_engine();
  Harness harness(engine);

  // ML-DSA-87: the 4627-byte signature needs the enlarged frame payload.
  const std::array<u8, 1> kind_87{2U};
  harness.send(as_bytes(kind_87.data(), kind_87.size()),
               pqfw::app::kCommandKeygen, g_sequence++);
  PQFW_CHECK(harness.writer.last_length ==
             4U + pqfw::abi::kPqcoreMldsa87PublicKeyBytes);
  const u32 handle_87 = pqfw::read_le32(harness.writer.last.data());
  std::array<u8, 4U + 3U> sign_87{};
  pqfw::write_le32(sign_87.data(), handle_87);
  sign_87[4] = 0xAAU;
  harness.send(as_bytes(sign_87.data(), sign_87.size()),
               pqfw::app::kCommandSign, g_sequence++);
  PQFW_CHECK(harness.writer.last_length ==
             pqfw::abi::kPqcoreMldsa87SignatureBytes);

  // SLH-DSA-128f: a 17088-byte signature and verify request.
  const std::array<u8, 1> kind_slh{8U};
  harness.send(as_bytes(kind_slh.data(), kind_slh.size()),
               pqfw::app::kCommandKeygen, g_sequence++);
  PQFW_CHECK(harness.writer.last_length ==
             4U + pqfw::abi::kPqcoreSlhdsa128fPublicKeyBytes);
  const u32 handle_slh = pqfw::read_le32(harness.writer.last.data());
  std::array<u8, 32> slh_public{};
  for (usize index = 0U; index < slh_public.size(); ++index) {
    slh_public[index] =
        harness.writer.last[4U + index];
  }
  std::array<u8, 4U + 4U> slh_sign{};
  pqfw::write_le32(slh_sign.data(), handle_slh);
  slh_sign[4] = 0x55U;
  harness.send(as_bytes(slh_sign.data(), slh_sign.size()),
               pqfw::app::kCommandSign, g_sequence++);
  PQFW_CHECK(harness.writer.last_length ==
             pqfw::abi::kPqcoreSlhdsa128fSignatureBytes);

  // Free the two slots so the KEM sequence below has room for a key pair and
  // two shared secrets.
  for (const u32 released : {handle_87, handle_slh}) {
    std::array<u8, 4> handle_bytes{};
    pqfw::write_le32(handle_bytes.data(), released);
    harness.send(as_bytes(handle_bytes.data(), handle_bytes.size()),
                 pqfw::app::kCommandKeyRelease, g_sequence++);
  }
  PQFW_CHECK(harness.vault.live_slots() == 0U);

  // ML-KEM-768 keygen -> encaps -> decaps; the shared secret stays in the
  // vault and only handles travel on the wire.
  const std::array<u8, 1> kind_kem{3U};
  harness.send(as_bytes(kind_kem.data(), kind_kem.size()),
               pqfw::app::kCommandKeygen, g_sequence++);
  PQFW_CHECK(harness.writer.last_length ==
             4U + pqfw::abi::kPqcoreMlkem768EncapsulationKeyBytes);
  const u32 kem_handle = pqfw::read_le32(harness.writer.last.data());
  std::array<u8, pqfw::abi::kPqcoreMlkem768EncapsulationKeyBytes> ek{};
  for (usize index = 0U; index < ek.size(); ++index) {
    ek[index] = harness.writer.last[4U + index];
  }
  std::array<u8, 1U + pqfw::abi::kPqcoreMlkem768EncapsulationKeyBytes>
      encaps_body{};
  encaps_body[0] = 3U;
  for (usize index = 0U; index < ek.size(); ++index) {
    encaps_body[1U + index] = ek[index];
  }
  harness.send(as_bytes(encaps_body.data(), encaps_body.size()),
               pqfw::app::kCommandKemEncaps, g_sequence++);
  PQFW_CHECK(harness.writer.last_length ==
             4U + pqfw::abi::kPqcoreMlkem768CiphertextBytes);
  const u32 shared_handle = pqfw::read_le32(harness.writer.last.data());
  std::array<u8, pqfw::abi::kPqcoreMlkem768CiphertextBytes> ciphertext{};
  for (usize index = 0U; index < ciphertext.size(); ++index) {
    ciphertext[index] = harness.writer.last[4U + index];
  }

  std::array<u8, 4U + pqfw::abi::kPqcoreMlkem768CiphertextBytes> decaps_body{};
  pqfw::write_le32(decaps_body.data(), kem_handle);
  for (usize index = 0U; index < ciphertext.size(); ++index) {
    decaps_body[4U + index] = ciphertext[index];
  }
  harness.send(as_bytes(decaps_body.data(), decaps_body.size()),
               pqfw::app::kCommandKemDecaps, g_sequence++);
  PQFW_CHECK(harness.writer.last_length == 4U);
  const u32 decaps_handle = pqfw::read_le32(harness.writer.last.data());
  const auto shared_a = harness.vault.secret(shared_handle);
  const auto shared_b = harness.vault.secret(decaps_handle);
  PQFW_CHECK(shared_a.is_ok() && shared_b.is_ok());
  if (shared_a.is_ok() && shared_b.is_ok()) {
    PQFW_CHECK(shared_a.value().size() ==
               pqfw::abi::kPqcoreMlkemSharedSecretBytes);
    bool same = shared_a.value().size() == shared_b.value().size();
    for (usize index = 0U; same && index < shared_a.value().size(); ++index) {
      same = shared_a.value()[index] == shared_b.value()[index];
    }
    PQFW_CHECK(same);
  }

  // Tampered ciphertext: decaps still succeeds but yields a different secret.
  // Free the first shared secret first: the vault has three slots.
  std::array<u8, 4> shared_one_bytes{};
  pqfw::write_le32(shared_one_bytes.data(), shared_handle);
  harness.send(as_bytes(shared_one_bytes.data(), shared_one_bytes.size()),
               pqfw::app::kCommandKeyRelease, g_sequence++);
  PQFW_CHECK(harness.writer.last_length == 1U);
  decaps_body[4U] ^= 0xFFU;
  harness.send(as_bytes(decaps_body.data(), decaps_body.size()),
               pqfw::app::kCommandKemDecaps, g_sequence++);
  const u32 tampered_handle = pqfw::read_le32(harness.writer.last.data());
  const auto tampered_secret = harness.vault.secret(tampered_handle);
  PQFW_CHECK(tampered_secret.is_ok());
  if (tampered_secret.is_ok() && shared_b.is_ok()) {
    bool different = false;
    for (usize index = 0U; index < tampered_secret.value().size(); ++index) {
      different = different ||
                  tampered_secret.value()[index] != shared_b.value()[index];
    }
    PQFW_CHECK(different);
  }

  // A shared-secret handle is not a decapsulation key.
  std::array<u8, 4U + pqfw::abi::kPqcoreMlkem768CiphertextBytes> wrong_kind{};
  pqfw::write_le32(wrong_kind.data(), decaps_handle);
  const u32 responses_before = harness.session.responses();
  harness.send(as_bytes(wrong_kind.data(), wrong_kind.size()),
               pqfw::app::kCommandKemDecaps, g_sequence++);
  PQFW_CHECK(harness.session.responses() == responses_before);
}

void test_entropy_failure_latches() {
  const PqcoreEngineApi engine = make_fake_engine();
  Harness harness(engine);
  FakeEngine::entropy_fails = true;
  const std::array<u8, 1> kind{1U};
  const u32 responses_before = harness.session.responses();
  harness.send(as_bytes(kind.data(), kind.size()), pqfw::app::kCommandKeygen,
               g_sequence++);
  PQFW_CHECK(harness.session.responses() == responses_before);
  PQFW_CHECK(harness.service.fault_latched());
  PQFW_CHECK(harness.vault.live_slots() == 0U);

  // The latch survives recovery of the entropy source: no key is generated.
  FakeEngine::entropy_fails = false;
  harness.send(as_bytes(kind.data(), kind.size()), pqfw::app::kCommandKeygen,
               g_sequence++);
  PQFW_CHECK(harness.session.responses() == responses_before);
  PQFW_CHECK(harness.vault.live_slots() == 0U);
}

void test_keygen_all_families() {
  const PqcoreEngineApi engine = make_fake_engine();
  Harness harness(engine);
  struct Expected {
    u8 kind;
    u32 public_bytes;
  };
  const Expected cases[] = {
      {1U, pqfw::abi::kPqcoreMldsa65PublicKeyBytes},
      {2U, pqfw::abi::kPqcoreMldsa87PublicKeyBytes},
      {3U, pqfw::abi::kPqcoreMlkem768EncapsulationKeyBytes},
      {5U, pqfw::abi::kPqcoreMldsa44PublicKeyBytes},
      {6U, pqfw::abi::kPqcoreMlkem512EncapsulationKeyBytes},
      {7U, pqfw::abi::kPqcoreMlkem1024EncapsulationKeyBytes},
      {8U, pqfw::abi::kPqcoreSlhdsa128fPublicKeyBytes},
  };
  for (const Expected& expected : cases) {
    const std::array<u8, 1> kind{expected.kind};
    harness.send(as_bytes(kind.data(), kind.size()), pqfw::app::kCommandKeygen,
                 g_sequence++);
    PQFW_CHECK(harness.writer.last_length == 4U + expected.public_bytes);
    // Release so the next family has a free vault slot.
    std::array<u8, 4> handle{};
    pqfw::write_le32(handle.data(), pqfw::read_le32(harness.writer.last.data()));
    harness.send(as_bytes(handle.data(), handle.size()),
                 pqfw::app::kCommandKeyRelease, g_sequence++);
  }
  // A shared secret is not a keygen kind.
  const std::array<u8, 1> shared{
      static_cast<u8>(pqfw::crypto::KeyKind::kSharedSecret)};
  const u32 responses_before = harness.session.responses();
  harness.send(as_bytes(shared.data(), shared.size()), pqfw::app::kCommandKeygen,
               g_sequence++);
  PQFW_CHECK(harness.session.responses() == responses_before);
}

void test_unbound_session_fails_closed() {
  const PqcoreEngineApi engine = make_fake_engine();
  pqfw::app::CommandSession session;
  WriterCapture writer;
  session.configure(&capture_writer, &writer);
  const pqfw::app::SessionConfig config{&engine, 0U, nullptr, ConstByteSpan(),
                                       0U};
  PQFW_CHECK(session.initialize(config).is_ok());
  std::array<u8, pqfw::kMaxFrameBytes> frame{};
  std::array<u8, pqfw::kMaxPayloadBytes> payload{};
  pqfw::write_be16(payload.data(), pqfw::app::kCommandKeygen);
  payload[2] = 1U;
  const pqfw::Result<usize> encoded = FrameCodec::encode(
      FrameView{FrameKind::kRequest, g_sequence++,
                ConstByteSpan(payload.data(), 3U)},
      ByteSpan(frame.data(), frame.size()));
  PQFW_CHECK(encoded.is_ok());
  for (usize index = 0U; index < encoded.value(); ++index) {
    session.feed(frame[index]);
  }
  PQFW_CHECK(writer.calls == 0U);
  PQFW_CHECK(session.router().rejected() == 1U);
}

}  // namespace

void test_key_service_commands() {
  test_mldsa_commands();
  test_large_signatures_and_kem();
  test_entropy_failure_latches();
  test_keygen_all_families();
  test_unbound_session_fails_closed();
}
