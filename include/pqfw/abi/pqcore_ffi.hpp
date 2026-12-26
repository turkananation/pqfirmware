#ifndef PQFW_ABI_PQCORE_FFI_HPP
#define PQFW_ABI_PQCORE_FFI_HPP

#include <cstddef>
#include <cstdint>

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

// C ABI mirror of the symbols exported by the selected PQCore binding.
//
// This header mirrors the authoritative PQCore C ABI (`pqcore/include/pqcore.h`,
// ABI version 1, 97 symbols). The freestanding RV32 shim exports the same
// symbol names and struct layouts; the host engine test binds the real
// pqcore-ffi C symbols through this same table. Only the name and the
// selected link-time binding change between host and target.

namespace pqfw {
namespace abi {

using PqcoreStatus = i32;
using PqcoreModule = u64;

inline constexpr PqcoreStatus kPQCORE_OK = 0;
inline constexpr PqcoreStatus kPQCORE_INVALID_ARGUMENT = -1;
inline constexpr PqcoreStatus kPQCORE_INVALID_LENGTH = -2;
inline constexpr PqcoreStatus kPQCORE_OUT_OF_RANGE = -3;
inline constexpr PqcoreStatus kPQCORE_OVERFLOW = -4;
inline constexpr PqcoreStatus kPQCORE_UNSUPPORTED = -5;
inline constexpr PqcoreStatus kPQCORE_NOT_INITIALIZED = -6;
inline constexpr PqcoreStatus kPQCORE_INVALID_STATE = -7;
inline constexpr PqcoreStatus kPQCORE_SELF_TEST_FAILED = -8;
inline constexpr PqcoreStatus kPQCORE_INTEGRITY_FAILED = -9;
inline constexpr PqcoreStatus kPQCORE_ENTROPY_FAILURE = -10;
inline constexpr PqcoreStatus kPQCORE_AUTHENTICATION_FAILED = -11;
inline constexpr PqcoreStatus kPQCORE_INTERNAL = -12;
inline constexpr u32 kPQCORE_ABI_VERSION = 1U;
inline constexpr u32 kPQCORE_STATE_UNINITIALIZED = 0U;
inline constexpr u32 kPQCORE_STATE_SELF_TESTING = 1U;
inline constexpr u32 kPQCORE_STATE_OPERATIONAL = 2U;
inline constexpr u32 kPQCORE_STATE_ERROR = 3U;
inline constexpr u32 kPQCORE_ENTROPY_CLASS_OS_CSPRNG = 0U;
inline constexpr u32 kPQCORE_ENTROPY_CLASS_HARDWARE_TRNG = 1U;
inline constexpr u32 kPQCORE_ENTROPY_CLASS_QRNG = 2U;
inline constexpr u32 kPQCORE_ENTROPY_CLASS_HYBRID = 3U;
inline constexpr u32 kPQCORE_ENTROPY_CLASS_TEST_MOCK = 4U;
inline constexpr u32 kPQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES = 800U;
inline constexpr u32 kPQCORE_MLKEM512_DECAPSULATION_KEY_BYTES = 1632U;
inline constexpr u32 kPQCORE_MLKEM512_CIPHERTEXT_BYTES = 768U;
inline constexpr u32 kPQCORE_MLKEM768_ENCAPSULATION_KEY_BYTES = 1184U;
inline constexpr u32 kPQCORE_MLKEM768_DECAPSULATION_KEY_BYTES = 2400U;
inline constexpr u32 kPQCORE_MLKEM768_CIPHERTEXT_BYTES = 1088U;
inline constexpr u32 kPQCORE_MLKEM1024_ENCAPSULATION_KEY_BYTES = 1568U;
inline constexpr u32 kPQCORE_MLKEM1024_DECAPSULATION_KEY_BYTES = 3168U;
inline constexpr u32 kPQCORE_MLKEM1024_CIPHERTEXT_BYTES = 1568U;
inline constexpr u32 kPQCORE_MLKEM_SHARED_SECRET_BYTES = 32U;
inline constexpr u32 kPQCORE_MLDSA44_PUBLIC_KEY_BYTES = 1312U;
inline constexpr u32 kPQCORE_MLDSA44_SECRET_KEY_BYTES = 2560U;
inline constexpr u32 kPQCORE_MLDSA44_SIGNATURE_BYTES = 2420U;
inline constexpr u32 kPQCORE_MLDSA65_PUBLIC_KEY_BYTES = 1952U;
inline constexpr u32 kPQCORE_MLDSA65_SECRET_KEY_BYTES = 4032U;
inline constexpr u32 kPQCORE_MLDSA65_SIGNATURE_BYTES = 3309U;
inline constexpr u32 kPQCORE_MLDSA87_PUBLIC_KEY_BYTES = 2592U;
inline constexpr u32 kPQCORE_MLDSA87_SECRET_KEY_BYTES = 4896U;
inline constexpr u32 kPQCORE_MLDSA87_SIGNATURE_BYTES = 4627U;

// Legacy constant names (kept for existing consumers).
inline constexpr PqcoreStatus kPqcoreOk = kPQCORE_OK;
inline constexpr PqcoreStatus kPqcoreInvalidArgument = kPQCORE_INVALID_ARGUMENT;
inline constexpr PqcoreStatus kPqcoreInvalidLength = kPQCORE_INVALID_LENGTH;
inline constexpr PqcoreStatus kPqcoreOutOfRange = kPQCORE_OUT_OF_RANGE;
inline constexpr PqcoreStatus kPqcoreOverflow = kPQCORE_OVERFLOW;
inline constexpr PqcoreStatus kPqcoreUnsupported = kPQCORE_UNSUPPORTED;
inline constexpr PqcoreStatus kPqcoreNotInitialized = kPQCORE_NOT_INITIALIZED;
inline constexpr PqcoreStatus kPqcoreInvalidState = kPQCORE_INVALID_STATE;
inline constexpr PqcoreStatus kPqcoreSelfTestFailed = kPQCORE_SELF_TEST_FAILED;
inline constexpr PqcoreStatus kPqcoreIntegrityFailed = kPQCORE_INTEGRITY_FAILED;
inline constexpr PqcoreStatus kPqcoreEntropyFailure = kPQCORE_ENTROPY_FAILURE;
inline constexpr PqcoreStatus kPqcoreAuthenticationFailed = kPQCORE_AUTHENTICATION_FAILED;
inline constexpr PqcoreStatus kPqcoreInternal = kPQCORE_INTERNAL;
inline constexpr u32 kPqcoreAbiVersion = kPQCORE_ABI_VERSION;
inline constexpr u8 kPqcoreEntropyClassOsCsprng = static_cast<u8>(kPQCORE_ENTROPY_CLASS_OS_CSPRNG);
inline constexpr u8 kPqcoreEntropyClassHardwareTrng = static_cast<u8>(kPQCORE_ENTROPY_CLASS_HARDWARE_TRNG);
inline constexpr u8 kPqcoreEntropyClassQrng = static_cast<u8>(kPQCORE_ENTROPY_CLASS_QRNG);
inline constexpr u8 kPqcoreEntropyClassHybrid = static_cast<u8>(kPQCORE_ENTROPY_CLASS_HYBRID);
inline constexpr u8 kPqcoreEntropyClassTestMock = static_cast<u8>(kPQCORE_ENTROPY_CLASS_TEST_MOCK);


// Legacy size constant names.
inline constexpr u32 kPqcoreMlkem512EncapsulationKeyBytes = kPQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES;
inline constexpr u32 kPqcoreMlkem512DecapsulationKeyBytes = kPQCORE_MLKEM512_DECAPSULATION_KEY_BYTES;
inline constexpr u32 kPqcoreMlkem512CiphertextBytes = kPQCORE_MLKEM512_CIPHERTEXT_BYTES;
inline constexpr u32 kPqcoreMlkem768EncapsulationKeyBytes = kPQCORE_MLKEM768_ENCAPSULATION_KEY_BYTES;
inline constexpr u32 kPqcoreMlkem768DecapsulationKeyBytes = kPQCORE_MLKEM768_DECAPSULATION_KEY_BYTES;
inline constexpr u32 kPqcoreMlkem768CiphertextBytes = kPQCORE_MLKEM768_CIPHERTEXT_BYTES;
inline constexpr u32 kPqcoreMlkem1024EncapsulationKeyBytes = kPQCORE_MLKEM1024_ENCAPSULATION_KEY_BYTES;
inline constexpr u32 kPqcoreMlkem1024DecapsulationKeyBytes = kPQCORE_MLKEM1024_DECAPSULATION_KEY_BYTES;
inline constexpr u32 kPqcoreMlkem1024CiphertextBytes = kPQCORE_MLKEM1024_CIPHERTEXT_BYTES;
inline constexpr u32 kPqcoreMlkemSharedSecretBytes = kPQCORE_MLKEM_SHARED_SECRET_BYTES;
inline constexpr u32 kPqcoreMldsa44PublicKeyBytes = kPQCORE_MLDSA44_PUBLIC_KEY_BYTES;
inline constexpr u32 kPqcoreMldsa44SecretKeyBytes = kPQCORE_MLDSA44_SECRET_KEY_BYTES;
inline constexpr u32 kPqcoreMldsa44SignatureBytes = kPQCORE_MLDSA44_SIGNATURE_BYTES;
inline constexpr u32 kPqcoreMldsa65PublicKeyBytes = kPQCORE_MLDSA65_PUBLIC_KEY_BYTES;
inline constexpr u32 kPqcoreMldsa65SecretKeyBytes = kPQCORE_MLDSA65_SECRET_KEY_BYTES;
inline constexpr u32 kPqcoreMldsa65SignatureBytes = kPQCORE_MLDSA65_SIGNATURE_BYTES;
inline constexpr u32 kPqcoreMldsa87PublicKeyBytes = kPQCORE_MLDSA87_PUBLIC_KEY_BYTES;
inline constexpr u32 kPqcoreMldsa87SecretKeyBytes = kPQCORE_MLDSA87_SECRET_KEY_BYTES;
inline constexpr u32 kPqcoreMldsa87SignatureBytes = kPQCORE_MLDSA87_SIGNATURE_BYTES;
// SLH-DSA (FIPS 205) sizes. SHA2 and SHAKE variants share the same sizes.
inline constexpr u32 kPqcoreSlhdsa128sPublicKeyBytes = 32U;
inline constexpr u32 kPqcoreSlhdsa128sSecretKeyBytes = 64U;
inline constexpr u32 kPqcoreSlhdsa128sSignatureBytes = 7856U;
inline constexpr u32 kPqcoreSlhdsa128fPublicKeyBytes = 32U;
inline constexpr u32 kPqcoreSlhdsa128fSecretKeyBytes = 64U;
inline constexpr u32 kPqcoreSlhdsa128fSignatureBytes = 17088U;
inline constexpr u32 kPqcoreSlhdsa192sPublicKeyBytes = 48U;
inline constexpr u32 kPqcoreSlhdsa192sSecretKeyBytes = 96U;
inline constexpr u32 kPqcoreSlhdsa192sSignatureBytes = 16224U;
inline constexpr u32 kPqcoreSlhdsa192fPublicKeyBytes = 48U;
inline constexpr u32 kPqcoreSlhdsa192fSecretKeyBytes = 96U;
inline constexpr u32 kPqcoreSlhdsa192fSignatureBytes = 35664U;
inline constexpr u32 kPqcoreSlhdsa256sPublicKeyBytes = 64U;
inline constexpr u32 kPqcoreSlhdsa256sSecretKeyBytes = 128U;
inline constexpr u32 kPqcoreSlhdsa256sSignatureBytes = 29792U;
inline constexpr u32 kPqcoreSlhdsa256fPublicKeyBytes = 64U;
inline constexpr u32 kPqcoreSlhdsa256fSecretKeyBytes = 128U;
inline constexpr u32 kPqcoreSlhdsa256fSignatureBytes = 49856U;

// FN-DSA (FIPS 206 draft, non-approved here) sizes.
inline constexpr u32 kPqcoreFndsa512PublicKeyBytes = 897U;
inline constexpr u32 kPqcoreFndsa512SecretKeyBytes = 1281U;
inline constexpr u32 kPqcoreFndsa512SignatureBytes = 666U;
inline constexpr u32 kPqcoreFndsa1024PublicKeyBytes = 1793U;
inline constexpr u32 kPqcoreFndsa1024SecretKeyBytes = 2305U;
inline constexpr u32 kPqcoreFndsa1024SignatureBytes = 1280U;

// HQC (non-approved here) sizes.
inline constexpr u32 kPqcoreHqc128EncapsulationKeyBytes = 2241U;
inline constexpr u32 kPqcoreHqc128DecapsulationKeyBytes = 32U;
inline constexpr u32 kPqcoreHqc128CiphertextBytes = 4433U;
inline constexpr u32 kPqcoreHqc192EncapsulationKeyBytes = 4514U;
inline constexpr u32 kPqcoreHqc192DecapsulationKeyBytes = 32U;
inline constexpr u32 kPqcoreHqc192CiphertextBytes = 8978U;
inline constexpr u32 kPqcoreHqc256EncapsulationKeyBytes = 7237U;
inline constexpr u32 kPqcoreHqc256DecapsulationKeyBytes = 32U;
inline constexpr u32 kPqcoreHqc256CiphertextBytes = 14421U;
inline constexpr u32 kPqcoreHqcSharedSecretBytes = 32U;

// Detail codes (mirrors pqcore-ffi).
inline constexpr u32 kPqcoreDetailNullPointer = 0x1001U;
inline constexpr u32 kPqcoreDetailBufferLength = 0x1301U;
inline constexpr u32 kPqcoreDetailBufferReserved = 0x1302U;
inline constexpr u32 kPqcoreDetailEntropyClass = 0x1303U;
inline constexpr u32 kPqcoreDetailPrehash = 0x1305U;
inline constexpr u32 kPqcoreDetailEntropyDescriptor = 0x1201U;

struct PqcoreError {
  PqcoreStatus code;
  u32 detail;
};

struct PqcoreServiceOutput {
  u8 indicator;
  u8 reserved[3];
  u32 written;
};

struct PqcoreBuffer {
  u8* data;
  u32 len;
  u32 reserved;
};

struct PqcoreConstBuffer {
  const u8* data;
  u32 len;
  u32 reserved;
};

struct PqcoreEntropyCallbackDescriptor {
  void* context;
  i32 (*fill)(void*, u8*, usize);
};

inline constexpr PqcoreError kPqcoreOkError = {kPQCORE_OK, 0U};

constexpr bool pqcore_error_is_ok(const PqcoreError& error) {
  return error.code == kPQCORE_OK;
}

inline PqcoreError pqcore_ok() {
  return kPqcoreOkError;
}

inline constexpr PqcoreError pqcore_error(PqcoreStatus code, u32 detail = 0U) {
  return PqcoreError{code, detail};
}

inline constexpr Error pqcore_error_to_error(const PqcoreError& error) {
  switch (error.code) {
    case kPQCORE_OK:
      return Error::kNone;
    case kPQCORE_INVALID_ARGUMENT:
      return Error::kInvalidArgument;
    case kPQCORE_INVALID_LENGTH:
      return Error::kInvalidLength;
    case kPQCORE_OUT_OF_RANGE:
      return Error::kOutOfRange;
    case kPQCORE_OVERFLOW:
      return Error::kOverflow;
    case kPQCORE_UNSUPPORTED:
      return Error::kUnsupported;
    case kPQCORE_NOT_INITIALIZED:
      return Error::kNotInitialized;
    case kPQCORE_INVALID_STATE:
      return Error::kInvalidState;
    case kPQCORE_SELF_TEST_FAILED:
      return Error::kSelfTestFailed;
    case kPQCORE_INTEGRITY_FAILED:
      return Error::kIntegrityFailed;
    case kPQCORE_ENTROPY_FAILURE:
      return Error::kEntropyFailure;
    case kPQCORE_AUTHENTICATION_FAILED:
      return Error::kAuthenticationFailed;
    case kPQCORE_INTERNAL:
    default:
      return Error::kInternal;
  }
}

extern "C" {
u32 pqcore_abi_version(void);
PqcoreError pqcore_module_create(PqcoreModule *out);
PqcoreError pqcore_module_destroy(PqcoreModule handle);
PqcoreError pqcore_module_state(PqcoreModule handle, u8 *out);
PqcoreError pqcore_module_integrity_check(PqcoreModule handle, const u8 *image, u32 image_len, const u8 *expected_digest);
PqcoreError pqcore_module_integrity_check_embedded(PqcoreModule handle);
PqcoreError pqcore_module_self_test(PqcoreModule handle);
PqcoreError pqcore_module_instantiate_drbg(PqcoreModule handle, const u8 *seed_material, u32 seed_len);
PqcoreError pqcore_module_finalize(PqcoreModule handle);
PqcoreError pqcore_module_declare_entropy_source(PqcoreModule handle, u8 source_class, u16 assessed_min_entropy_bits);
PqcoreError pqcore_module_sha256(PqcoreModule handle, const u8 *input_data, u32 input_len, u8 *digest_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_module_sha3_256(PqcoreModule handle, const u8 *input_data, u32 input_len, u8 *digest_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_module_shake128(PqcoreModule handle, const u8 *input_data, u32 input_len, u8 *output_data, u32 output_len, PqcoreServiceOutput *service_out);
PqcoreError pqcore_module_shake256(PqcoreModule handle, const u8 *input_data, u32 input_len, u8 *output_data, u32 output_len, PqcoreServiceOutput *service_out);
PqcoreError pqcore_module_keccak_permute(PqcoreModule handle, u64 *states, u32 state_count, PqcoreServiceOutput *service_out);
PqcoreError pqcore_module_set_entropy_callback(PqcoreModule handle, const PqcoreEntropyCallbackDescriptor *descriptor);
PqcoreError pqcore_module_random_bytes(PqcoreModule handle, u8 *out, u32 out_len, PqcoreServiceOutput *service_out);
PqcoreError pqcore_module_reseed(PqcoreModule handle, const u8 *seed_material, u32 seed_len, PqcoreServiceOutput *service_out);
PqcoreError pqcore_module_zeroize(PqcoreModule handle);
PqcoreError pqcore_module_last_error(PqcoreModule handle, PqcoreError *out);
PqcoreError pqcore_fndsa512_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_fndsa512_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_fndsa512_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_fndsa1024_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_fndsa1024_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_fndsa1024_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_hqc128_keygen(PqcoreModule handle, PqcoreBuffer encapsulation_key_out, PqcoreBuffer decapsulation_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_hqc128_encaps(PqcoreModule handle, PqcoreConstBuffer encapsulation_key, PqcoreBuffer ciphertext_out, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_hqc128_decaps(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreConstBuffer ciphertext, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_hqc192_keygen(PqcoreModule handle, PqcoreBuffer encapsulation_key_out, PqcoreBuffer decapsulation_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_hqc192_encaps(PqcoreModule handle, PqcoreConstBuffer encapsulation_key, PqcoreBuffer ciphertext_out, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_hqc192_decaps(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreConstBuffer ciphertext, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_hqc256_keygen(PqcoreModule handle, PqcoreBuffer encapsulation_key_out, PqcoreBuffer decapsulation_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_hqc256_encaps(PqcoreModule handle, PqcoreConstBuffer encapsulation_key, PqcoreBuffer ciphertext_out, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_hqc256_decaps(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreConstBuffer ciphertext, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_lms_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_hss_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_hss_public_key_levels(const u8 *public_key, u32 public_key_len, u32 *levels_out);
PqcoreError pqcore_mldsa44_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mldsa44_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mldsa44_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mldsa65_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mldsa65_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mldsa65_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mldsa87_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mldsa87_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mldsa87_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mlkem512_keygen(PqcoreModule handle, PqcoreBuffer encapsulation_key_out, PqcoreBuffer decapsulation_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mlkem512_encaps(PqcoreModule handle, PqcoreConstBuffer encapsulation_key, PqcoreBuffer ciphertext_out, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mlkem512_decaps(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreConstBuffer ciphertext, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mlkem768_keygen(PqcoreModule handle, PqcoreBuffer encapsulation_key_out, PqcoreBuffer decapsulation_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mlkem768_encaps(PqcoreModule handle, PqcoreConstBuffer encapsulation_key, PqcoreBuffer ciphertext_out, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mlkem768_decaps(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreConstBuffer ciphertext, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mlkem1024_keygen(PqcoreModule handle, PqcoreBuffer encapsulation_key_out, PqcoreBuffer decapsulation_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mlkem1024_encaps(PqcoreModule handle, PqcoreConstBuffer encapsulation_key, PqcoreBuffer ciphertext_out, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mlkem1024_decaps(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreConstBuffer ciphertext, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mlkem512_export_public(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreBuffer encapsulation_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mlkem768_export_public(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreBuffer encapsulation_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_mlkem1024_export_public(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreBuffer encapsulation_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa128s_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa128s_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa128s_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa128f_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa128f_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa128f_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa192s_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa192s_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa192s_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa192f_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa192f_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa192f_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa256s_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa256s_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa256s_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa256f_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa256f_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa256f_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake128s_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake128s_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake128s_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake128f_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake128f_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake128f_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake192s_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake192s_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake192s_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake192f_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake192f_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake192f_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake256s_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake256s_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake256s_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake256f_keygen(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake256f_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa_shake256f_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa128f_hash_sign(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, u8 prehash_oid_last, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out);
PqcoreError pqcore_slhdsa128f_hash_verify(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, u8 prehash_oid_last, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out);

// Shim-only extension hashes (no authoritative PQCore C ABI entry).
PqcoreError pqfw_shim_sha384(PqcoreModule handle, const u8* data, u32 len, u8* digest_out, PqcoreServiceOutput* service_out);
PqcoreError pqfw_shim_sha512(PqcoreModule handle, const u8* data, u32 len, u8* digest_out, PqcoreServiceOutput* service_out);
PqcoreError pqfw_shim_sha3_384(PqcoreModule handle, const u8* data, u32 len, u8* digest_out, PqcoreServiceOutput* service_out);
PqcoreError pqfw_shim_sha3_512(PqcoreModule handle, const u8* data, u32 len, u8* digest_out, PqcoreServiceOutput* service_out);
} // extern "C"

// Engine table bound to either the real pqcore-ffi (host) or the RV32 shim.
struct PqcoreEngineApi {
  u32 (*abi_version)(void) = nullptr;
  PqcoreError (*module_create)(PqcoreModule *out) = nullptr;
  PqcoreError (*module_destroy)(PqcoreModule handle) = nullptr;
  PqcoreError (*module_state)(PqcoreModule handle, u8 *out) = nullptr;
  PqcoreError (*module_integrity_check)(PqcoreModule handle, const u8 *image, u32 image_len, const u8 *expected_digest) = nullptr;
  PqcoreError (*module_integrity_check_embedded)(PqcoreModule handle) = nullptr;
  PqcoreError (*module_self_test)(PqcoreModule handle) = nullptr;
  PqcoreError (*module_instantiate_drbg)(PqcoreModule handle, const u8 *seed_material, u32 seed_len) = nullptr;
  PqcoreError (*module_finalize)(PqcoreModule handle) = nullptr;
  PqcoreError (*module_declare_entropy_source)(PqcoreModule handle, u8 source_class, u16 assessed_min_entropy_bits) = nullptr;
  PqcoreError (*module_sha256)(PqcoreModule handle, const u8 *input_data, u32 input_len, u8 *digest_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*module_sha3_256)(PqcoreModule handle, const u8 *input_data, u32 input_len, u8 *digest_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*module_shake128)(PqcoreModule handle, const u8 *input_data, u32 input_len, u8 *output_data, u32 output_len, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*module_shake256)(PqcoreModule handle, const u8 *input_data, u32 input_len, u8 *output_data, u32 output_len, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*module_keccak_permute)(PqcoreModule handle, u64 *states, u32 state_count, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*module_set_entropy_callback)(PqcoreModule handle, const PqcoreEntropyCallbackDescriptor *descriptor) = nullptr;
  PqcoreError (*module_random_bytes)(PqcoreModule handle, u8 *out, u32 out_len, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*module_reseed)(PqcoreModule handle, const u8 *seed_material, u32 seed_len, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*module_zeroize)(PqcoreModule handle) = nullptr;
  PqcoreError (*module_last_error)(PqcoreModule handle, PqcoreError *out) = nullptr;
  PqcoreError (*fndsa512_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*fndsa512_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*fndsa512_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*fndsa1024_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*fndsa1024_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*fndsa1024_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*hqc128_keygen)(PqcoreModule handle, PqcoreBuffer encapsulation_key_out, PqcoreBuffer decapsulation_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*hqc128_encaps)(PqcoreModule handle, PqcoreConstBuffer encapsulation_key, PqcoreBuffer ciphertext_out, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*hqc128_decaps)(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreConstBuffer ciphertext, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*hqc192_keygen)(PqcoreModule handle, PqcoreBuffer encapsulation_key_out, PqcoreBuffer decapsulation_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*hqc192_encaps)(PqcoreModule handle, PqcoreConstBuffer encapsulation_key, PqcoreBuffer ciphertext_out, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*hqc192_decaps)(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreConstBuffer ciphertext, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*hqc256_keygen)(PqcoreModule handle, PqcoreBuffer encapsulation_key_out, PqcoreBuffer decapsulation_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*hqc256_encaps)(PqcoreModule handle, PqcoreConstBuffer encapsulation_key, PqcoreBuffer ciphertext_out, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*hqc256_decaps)(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreConstBuffer ciphertext, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*lms_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*hss_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*hss_public_key_levels)(const u8 *public_key, u32 public_key_len, u32 *levels_out) = nullptr;
  PqcoreError (*mldsa44_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mldsa44_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mldsa44_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mldsa65_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mldsa65_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mldsa65_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mldsa87_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mldsa87_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mldsa87_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mlkem512_keygen)(PqcoreModule handle, PqcoreBuffer encapsulation_key_out, PqcoreBuffer decapsulation_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mlkem512_encaps)(PqcoreModule handle, PqcoreConstBuffer encapsulation_key, PqcoreBuffer ciphertext_out, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mlkem512_decaps)(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreConstBuffer ciphertext, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mlkem768_keygen)(PqcoreModule handle, PqcoreBuffer encapsulation_key_out, PqcoreBuffer decapsulation_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mlkem768_encaps)(PqcoreModule handle, PqcoreConstBuffer encapsulation_key, PqcoreBuffer ciphertext_out, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mlkem768_decaps)(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreConstBuffer ciphertext, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mlkem1024_keygen)(PqcoreModule handle, PqcoreBuffer encapsulation_key_out, PqcoreBuffer decapsulation_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mlkem1024_encaps)(PqcoreModule handle, PqcoreConstBuffer encapsulation_key, PqcoreBuffer ciphertext_out, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mlkem1024_decaps)(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreConstBuffer ciphertext, PqcoreBuffer shared_secret_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mlkem512_export_public)(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreBuffer encapsulation_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mlkem768_export_public)(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreBuffer encapsulation_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*mlkem1024_export_public)(PqcoreModule handle, PqcoreConstBuffer decapsulation_key, PqcoreBuffer encapsulation_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa128s_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa128s_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa128s_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa128f_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa128f_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa128f_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa192s_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa192s_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa192s_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa192f_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa192f_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa192f_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa256s_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa256s_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa256s_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa256f_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa256f_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa256f_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake128s_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake128s_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake128s_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake128f_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake128f_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake128f_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake192s_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake192s_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake192s_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake192f_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake192f_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake192f_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake256s_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake256s_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake256s_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake256f_keygen)(PqcoreModule handle, PqcoreBuffer public_key_out, PqcoreBuffer secret_key_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake256f_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa_shake256f_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa128f_hash_sign)(PqcoreModule handle, PqcoreConstBuffer secret_key, PqcoreConstBuffer message, PqcoreConstBuffer context, u8 prehash_oid_last, PqcoreBuffer signature_out, PqcoreServiceOutput *service_out) = nullptr;
  PqcoreError (*slhdsa128f_hash_verify)(PqcoreModule handle, PqcoreConstBuffer public_key, PqcoreConstBuffer message, PqcoreConstBuffer context, u8 prehash_oid_last, PqcoreConstBuffer signature, PqcoreServiceOutput *service_out) = nullptr;
};

}  // namespace abi
}  // namespace pqfw

#endif  // PQFW_ABI_PQCORE_FFI_HPP
