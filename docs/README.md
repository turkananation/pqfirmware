# pqfirmware documentation index

Start with the repository [README](../README.md) for status, build entry
points and the claim boundary. Nothing in these documents is a MISRA, FIPS,
CC or EUCC compliance result.

## Start here

| Document | What it answers |
| --- | --- |
| [CAPABILITIES.md](CAPABILITIES.md) | A readable inventory of what the firmware can do today and what backs it |
| [SETUP.md](SETUP.md) | Host tools, build commands for both trees, cross toolchains, PQCore sibling, sanity checks |
| [PLATFORMS.md](PLATFORMS.md) | Every boot target and emulator, what each proves, and what QEMU does not model |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Layer dependency matrix, interface style, BSP seams, build entry points |
| [ROADMAP.md](ROADMAP.md) | Owner-locked decisions and phase gates |
| [FIRMWARE_REQUIREMENTS.md](FIRMWARE_REQUIREMENTS.md) | Functional requirements, key hierarchy, memory budget, LMS/XMSS state storage, FPGA/ASIC mapping |

## Technical contracts

| Document | What it specifies |
| --- | --- |
| [PROTOCOL.md](PROTOCOL.md) | UART framing, CRC, commands, quote request, replay rules, error codes |
| [ATTESTATION.md](ATTESTATION.md) | The signed quote: fields, nonce, SVN, measurement digest, verifier rules |
| [AB_UPDATE.md](AB_UPDATE.md) | Two-copy update metadata, trial boot, recovery, SVN floor, power-loss states |
| [NVM_JOURNAL.md](NVM_JOURNAL.md) | Stateful-signature journal layout, MAC, reserve-before-sign, recovery |
| [KEY_HIERARCHY.md](KEY_HIERARCHY.md) | Key slots, wrapping, CSP rules, lifetime, zeroization |
| [ENTROPY_DRBG.md](ENTROPY_DRBG.md) | Entropy declaration, health policy, DRBG instantiation, reseed and failure rules |
| [ABI_AUDIT.md](ABI_AUDIT.md) | Cross-repo C ABI inventory (pqcore, pqforge_hal, pqfoundry, pqverify, firmware) and the owner-approved export list |

## Boot, simulation and hardware evidence

| Document | What it covers |
| --- | --- |
| [BOOT_AND_SIMULATION.md](BOOT_AND_SIMULATION.md) | Boot image format, verification flow, PQCore integration, recorded host and QEMU results per target |
| [POST_BOOT_IMPLEMENTATION.md](POST_BOOT_IMPLEMENTATION.md) | Items 1-8: secure boot, traps, state journal, DRBG, attestation, A/B update, transport, lifecycle |
| [RTL_COSIM_AND_ACCELERATION.md](RTL_COSIM_AND_ACCELERATION.md) | Items 9-12: firmware/RTL co-simulation contract, rings, PMP, power-loss matrix |
| [MEMORY_MAP.md](MEMORY_MAP.md) | Linker regions, stack budget, no-heap assertions, MMIO window |
| [HARDWARE_EVIDENCE.md](HARDWARE_EVIDENCE.md) | What hardware evidence is blocked and what would unblock it |
| [HIL_PLAN.md](HIL_PLAN.md) | The hardware-in-the-loop plan and acceptance criteria (not executed) |

## Developer guides

| Document | What it covers |
| --- | --- |
| [API.md](API.md) | Layered interface reference with ownership and usage examples |
| [PORTING.md](PORTING.md) | How to add a new BSP/platform |
| [IMAGE_SIGNING.md](IMAGE_SIGNING.md) | How a signed boot image is produced and verified |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Build rules, code rules and the evidence-first contribution policy |
| [CI.md](CI.md) | Every firmware CI job: what it proves, what it does not, artifacts, toolchains, runtime budget and local commands |
| [../SECURITY.md](../SECURITY.md) | Vulnerability reporting and scope |
| [../CHANGELOG.md](../CHANGELOG.md) | Milestones in Keep-a-Changelog form |

## Security and compliance boundary

| Document | What it covers |
| --- | --- |
| [FIPS_BOUNDARY.md](FIPS_BOUNDARY.md) | Lifecycle FSM, dual-rail state encoding, service indicator, boundary notes |
| [FAULT_MODEL.md](FAULT_MODEL.md) | Fault sources, responses, CFI chaining, canary, MPU policy, fault-injection tests |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, adversaries, trust boundaries, mitigations and hardware-blocked gaps |

## Architecture decision records

| Document | Decision |
| --- | --- |
| [adr/0001-two-build-trees.md](adr/0001-two-build-trees.md) | Why the repository keeps two separately built trees |
| [adr/0002-64kib-stack-budget.md](adr/0002-64kib-stack-budget.md) | Why 64 KiB is the normative stack budget |
| [adr/0003-injected-pqcore-engine.md](adr/0003-injected-pqcore-engine.md) | Why PQCore is injected as a function table instead of linked into every image |
| [adr/0004-nvm-tree-storage.md](adr/0004-nvm-tree-storage.md) | Journal as state authority, separate authenticated node store for tree material |
| [adr/0005-monotonic-floor.md](adr/0005-monotonic-floor.md) | OTP block floor plus hardware monotonic counter as the anti-rollback floor |
| [adr/0006-stateful-engine-and-accelerator.md](adr/0006-stateful-engine-and-accelerator.md) | The Stateful Signature Engine block and the shared accelerator bindings |
| [adr/0007-key-hierarchy-and-wrapping.md](adr/0007-key-hierarchy-and-wrapping.md) | Root, KEK, wrapped keys, handle and zeroization rules |
| [adr/0008-per-platform-stack-budget.md](adr/0008-per-platform-stack-budget.md) | Per-platform stack budget with a 64 KiB floor (amends 0002) |

## Deep design plans

| Document | What it covers |
| --- | --- |
| [plans/STATEFUL_TREE_STORAGE.md](plans/STATEFUL_TREE_STORAGE.md) | LMS/XMSS/HSS tree storage in hardware NVM: tiers, arithmetic, traversal strategies, layouts, wear and power-loss recovery, hardware/software split |
| [plans/HARDWARE_INTEGRATION.md](plans/HARDWARE_INTEGRATION.md) | Stateful Signature Engine, additive register map, ring/DMA/mailbox path, Keccak/NTT datapath, bring-up stages and phase acceptance criteria |
| [plans/KEY_MANAGEMENT.md](plans/KEY_MANAGEMENT.md) | Key hierarchy, slots and vault, wrapping, lifecycle, provisioning and FIPS-boundary implications |

## MISRA-oriented baseline

| Document | What it covers |
| --- | --- |
| [misra.md](misra.md) | MISRA C++:2023 status and why no compliance is claimed |
| [MISRA_BASELINE.md](MISRA_BASELINE.md) | Generated baseline findings |
| [MISRA_DEVIATIONS.md](MISRA_DEVIATIONS.md) | Recorded deviations, not approved deviations |
