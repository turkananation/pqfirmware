//! Host-only generator for the RV32 LMS/HSS signed-boot test vector.
//!
//! Builds a throwaway LMS key (h=10, LM-OTS w=8, SHA-256) and a two-level HSS
//! key (h=5 per level), signs one deterministic boot image with each and emits
//! a C++ header containing only public data. The seeds and ids below are test
//! values, never production key material, and are not written to the output.
//!
//! Run from this crate directory:
//!   cargo run --release > ../../bsp/qemu_riscv32/signed_test_image_lms.hpp

use pqcore_hash::Sha3_256;
use pqcore_lms::hss::{self, HssSpec, MAX_LEVELS};
use pqcore_lms::kernel::PortableLmsKernel;
use pqcore_lms::lms;
use pqcore_lms::params::{LmOtsParams, LmsHash, LmsSpec};
use pqcore_types::traits::Rbg;
use pqcore_types::Result;

// Test-only values. None of this is a production key.
const TEST_ID_LMS: [u8; 16] = *b"PQFW-TEST-LMS-01";
const TEST_SEED_LMS: [u8; 32] = [0x4C; 32]; // 'L'
const TEST_ID_HSS: [[u8; 16]; MAX_LEVELS] = [
    *b"PQFW-TEST-HSS-01",
    *b"PQFW-TEST-HSS-02",
    [0; 16],
    [0; 16],
    [0; 16],
    [0; 16],
    [0; 16],
    [0; 16],
];
const TEST_SEED_HSS: [[u8; 32]; MAX_LEVELS] = [
    [0x48; 32], // 'H' top level
    [0x68; 32], // 'h' bottom level
    [0; 32],
    [0; 32],
    [0; 32],
    [0; 32],
    [0; 32],
    [0; 32],
];

const HEADER_BYTES: usize = 256;
const PAYLOAD_BYTES: usize = 64;
const SVN: u32 = 3;
const SKU: u32 = 1;
const SIG_ALGO_LMS: u32 = 3;
const SIG_ALGO_HSS: u32 = 4;
const DESCRIPTOR_MAGIC: u32 = 0x5349_4731; // "SIG1"
const CRC32C_POLYNOMIAL: u32 = 0x82F6_3B78;

/// Deterministic byte source for the LMS/HSS randomizer.
struct CountingRbg(u8);

impl Rbg for CountingRbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        for byte in out.iter_mut() {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in bytes {
        let mut value = crc ^ u32::from(byte);
        for _ in 0..8 {
            value = if value & 1 != 0 {
                (value >> 1) ^ CRC32C_POLYNOMIAL
            } else {
                value >> 1
            };
        }
        crc = value;
    }
    !crc
}

fn sha3_256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new().expect("SHA3-256 construction");
    hasher.update(bytes).expect("SHA3-256 update");
    let digest = hasher.digest().expect("SHA3-256 digest");
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn payload() -> [u8; PAYLOAD_BYTES] {
    let mut data = [0_u8; PAYLOAD_BYTES];
    for (index, byte) in data.iter_mut().enumerate() {
        *byte = ((index * 7 + 3) & 0xFF) as u8;
    }
    data
}

fn put_be32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

/// Builds the header prefix (0x00..0x37) exactly like ImageHeader does.
fn header_prefix(sig_algo: u32, payload: &[u8]) -> [u8; 0x38] {
    let mut prefix = [0_u8; 0x38];
    put_be32(&mut prefix, 0x00, 0x5051_4657); // "PQFW"
    put_be32(&mut prefix, 0x04, 1); // header version
    put_be32(&mut prefix, 0x08, SVN);
    put_be32(&mut prefix, 0x0C, SKU);
    put_be32(&mut prefix, 0x10, payload.len() as u32);
    put_be32(&mut prefix, 0x14, sig_algo);
    prefix[0x18..0x38].copy_from_slice(&sha3_256(payload));
    prefix
}

/// Assembles header || payload || detached signature with a SIG1 descriptor.
fn assemble(sig_algo: u32, signature: &[u8]) -> Vec<u8> {
    let payload = payload();
    let prefix = header_prefix(sig_algo, &payload);
    let mut image = vec![0_u8; HEADER_BYTES + payload.len() + signature.len()];

    image[..0x38].copy_from_slice(&prefix);
    put_be32(&mut image, 0x38, crc32c(&prefix));
    // Signature descriptor in the 196-byte signature field.
    put_be32(&mut image, 0x3C, DESCRIPTOR_MAGIC);
    put_be32(&mut image, 0x40, sig_algo);
    put_be32(&mut image, 0x44, (HEADER_BYTES + payload.len()) as u32);
    put_be32(&mut image, 0x48, signature.len() as u32);
    image[HEADER_BYTES..HEADER_BYTES + payload.len()].copy_from_slice(&payload);
    image[HEADER_BYTES + payload.len()..].copy_from_slice(signature);
    image
}

fn emit_array(name: &str, bytes: &[u8]) {
    println!("inline constexpr std::array<u8, {}U> {} = {{", bytes.len(), name);
    for chunk in bytes.chunks(12) {
        print!("    ");
        for byte in chunk {
            print!("0x{byte:02X}U,");
        }
        println!();
    }
    println!("}};");
    println!();
}

fn main() {
    let kernel = PortableLmsKernel::new();

    // Single-level LMS, h=10, w=8, SHA-256.
    let lms_spec = LmsSpec {
        ots: LmOtsParams::new(LmsHash::Sha256, 8),
        ots_typecode: 4,
        lms_typecode: 6,
        height: 10,
    };
    let mut lms_public = [0_u8; 56];
    lms::encode_public_key(&kernel, lms_spec, &TEST_ID_LMS, &TEST_SEED_LMS, &mut lms_public)
        .expect("LMS public key");
    let payload = payload();
    let prefix = header_prefix(SIG_ALGO_LMS, &payload);
    let mut message = Vec::with_capacity(prefix.len() + payload.len());
    message.extend_from_slice(&prefix);
    message.extend_from_slice(&payload);
    let mut lms_signature = [0_u8; 1452]; // 4 + (4 + 32*35) + 4 + 10*32
    lms::sign(
        &kernel,
        lms_spec,
        &TEST_ID_LMS,
        &TEST_SEED_LMS,
        1,
        &[0x5A; 32],
        &message,
        &mut lms_signature,
    )
    .expect("LMS sign");
    let lms_image = assemble(SIG_ALGO_LMS, &lms_signature);

    // Two-level HSS, h=5 per level, w=8, SHA-256.
    let level = LmsSpec {
        ots: LmOtsParams::new(LmsHash::Sha256, 8),
        ots_typecode: 4,
        lms_typecode: 5,
        height: 5,
    };
    let hss_spec = HssSpec::new(&[level, level]).expect("HSS spec");
    let mut hss_public = vec![0_u8; hss_spec.public_key_bytes().expect("HSS key length")];
    hss::public_key(&kernel, &hss_spec, &TEST_ID_HSS[0], &TEST_SEED_HSS[0], &mut hss_public)
        .expect("HSS public key");
    let prefix = header_prefix(SIG_ALGO_HSS, &payload);
    let mut message = Vec::with_capacity(prefix.len() + payload.len());
    message.extend_from_slice(&prefix);
    message.extend_from_slice(&payload);
    let seed_refs: [&[u8]; MAX_LEVELS] = [
        &TEST_SEED_HSS[0],
        &TEST_SEED_HSS[1],
        &TEST_SEED_HSS[2],
        &TEST_SEED_HSS[3],
        &TEST_SEED_HSS[4],
        &TEST_SEED_HSS[5],
        &TEST_SEED_HSS[6],
        &TEST_SEED_HSS[7],
    ];
    let mut hss_signature = vec![0_u8; hss::signature_bytes(&hss_spec).expect("HSS sig length")];
    hss::sign(
        &kernel,
        &hss_spec,
        &TEST_ID_HSS,
        &seed_refs,
        &[1, 2, 0, 0, 0, 0, 0, 0],
        &mut CountingRbg(0),
        &message,
        &mut hss_signature,
    )
    .expect("HSS sign");
    let hss_image = assemble(SIG_ALGO_HSS, &hss_signature);

    println!("// Generated by rust/pqcore_boot_vector_gen. Do not edit by hand.");
    println!("//");
    println!("// LMS and HSS signed boot-image test vectors for the RV32 secure-boot");
    println!("// bring-up. Public data only: the test keys were generated from");
    println!("// throwaway seeds inside the generator and no secret is stored here.");
    println!("// LMS: single level, h=10, LM-OTS w=8, SHA-256.");
    println!("// HSS: two levels, h=5 each, LM-OTS w=8, SHA-256.");
    println!();
    println!("#ifndef PQFW_BSP_QEMU_RISCV32_SIGNED_TEST_IMAGE_LMS_HPP");
    println!("#define PQFW_BSP_QEMU_RISCV32_SIGNED_TEST_IMAGE_LMS_HPP");
    println!();
    println!("#include <array>");
    println!();
    println!("#include \"pqfw/core/types.hpp\"");
    println!();
    println!("namespace pqfw {{");
    println!("namespace bsp {{");
    println!();
    emit_array("kRv32LmsTestPublicKey", &lms_public);
    emit_array("kRv32LmsSignedImage", &lms_image);
    println!("inline constexpr u32 kRv32LmsSignedImageSvn = {SVN}U;");
    println!("inline constexpr u32 kRv32LmsSignedImageSku = {SKU}U;");
    println!();
    emit_array("kRv32HssTestPublicKey", &hss_public);
    emit_array("kRv32HssSignedImage", &hss_image);
    println!("inline constexpr u32 kRv32HssSignedImageSvn = {SVN}U;");
    println!("inline constexpr u32 kRv32HssSignedImageSku = {SKU}U;");
    println!();
    println!("}}  // namespace bsp");
    println!("}}  // namespace pqfw");
    println!();
    println!("#endif  // PQFW_BSP_QEMU_RISCV32_SIGNED_TEST_IMAGE_LMS_HPP");
}
