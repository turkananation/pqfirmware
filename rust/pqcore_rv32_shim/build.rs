// Build script for the no_std PQCore shim.
//
// The stack-budget guard in src/stack.rs must use the same declared platform
// budget as the C++ firmware and the linker scripts. config/stack_budgets.txt
// is the single source of truth (ADR 0008); this script reads it and exports
// the selected row as a compile-time constant. The platform is chosen by the
// build configuration (PQFW_STACK_PLATFORM, set by Makefile.pqfw) and falls
// back to the target architecture.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let table_path = manifest.join("../../config/stack_budgets.txt");
    println!("cargo:rerun-if-changed={}", table_path.display());
    println!("cargo:rerun-if-env-changed=PQFW_STACK_PLATFORM");

    let table = fs::read_to_string(&table_path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", table_path.display()));
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let platform = env::var("PQFW_STACK_PLATFORM").ok().unwrap_or_else(|| {
        match arch.as_str() {
            "riscv32" => "qemu_riscv32",
            "riscv64" => "qemu_riscv64",
            "arm" => "qemu_arm_mps2",
            _ => "host_sim",
        }
        .to_string()
    });

    let mut selected = None;
    for raw in table.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (name, _id, budget) = match (parts.next(), parts.next(), parts.next()) {
            (Some(name), Some(id), Some(budget)) => (name, id, budget),
            _ => panic!("malformed row in {}: {raw}", table_path.display()),
        };
        if name == platform {
            selected = Some(budget.parse::<usize>().unwrap_or_else(|_| {
                panic!(
                    "bad budget for {name} in {}: {budget}",
                    table_path.display()
                )
            }));
        }
    }
    let budget = selected
        .unwrap_or_else(|| panic!("platform {platform:?} is not in {}", table_path.display()));
    if budget < 65_536 {
        panic!("platform {platform} declares {budget} B, below the 64 KiB floor");
    }
    println!("cargo:rustc-env=PQFW_STACK_BUDGET_BYTES={budget}");
    println!("cargo:rustc-env=PQFW_STACK_PLATFORM_NAME={platform}");
}
