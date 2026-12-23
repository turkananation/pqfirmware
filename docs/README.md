# pqfirmware documentation index

Start with the repository [README](../README.md) for status, build entry
points, and the claim boundary. Nothing in these documents is a MISRA, FIPS,
CC, or EUCC compliance result.

## Start here

| Document | What it answers |
| --- | --- |
| [SETUP.md](SETUP.md) | Host tools, build commands for both trees, cross toolchains, PQCore sibling, sanity checks |
| [PLATFORMS.md](PLATFORMS.md) | Every boot target and emulator, what each proves, and what QEMU does not model |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Layer dependency matrix, interface style, BSP seams, build entry points |
| [ROADMAP.md](ROADMAP.md) | Owner-locked decisions and phase gates |
| [FIRMWARE_REQUIREMENTS.md](FIRMWARE_REQUIREMENTS.md) | Functional requirements, key hierarchy, memory budget, LMS/XMSS state storage |

## Boot, simulation and hardware evidence

| Document | What it covers |
| --- | --- |
| [BOOT_AND_SIMULATION.md](BOOT_AND_SIMULATION.md) | Boot image format, verification flow, PQCore integration, recorded host and QEMU results per target |
| [MEMORY_MAP.md](MEMORY_MAP.md) | Linker regions, stack budget, no-heap assertions, MMIO window |
| [HARDWARE_EVIDENCE.md](HARDWARE_EVIDENCE.md) | What hardware evidence is blocked and what would unblock it |

## Security and compliance boundary

| Document | What it covers |
| --- | --- |
| [FIPS_BOUNDARY.md](FIPS_BOUNDARY.md) | Lifecycle FSM, dual-rail state encoding, service indicator, boundary notes |
| [FAULT_MODEL.md](FAULT_MODEL.md) | Fault sources, responses, CFI chaining, canary, MPU policy, fault-injection tests |

## MISRA-oriented baseline

| Document | What it covers |
| --- | --- |
| [misra.md](misra.md) | MISRA C++:2023 status and why no compliance is claimed |
| [MISRA_BASELINE.md](MISRA_BASELINE.md) | Generated baseline findings |
| [MISRA_DEVIATIONS.md](MISRA_DEVIATIONS.md) | Recorded deviations, not approved deviations |
