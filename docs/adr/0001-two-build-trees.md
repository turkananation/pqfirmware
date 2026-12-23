# ADR 0001: Keep two separately built trees in one repository

- Status: accepted (recorded from the existing documentation)
- Date: not recorded in the source
- Owners: repository owner

## Context

The repository contains two related but separately built code bases:

| Tree | Location | Build entry point |
| --- | --- | --- |
| Original host-simulation tree | `include/pqfirmware/`, `src/*.cpp`, `tests/*.cpp` | root `Makefile`, root `CMakeLists.txt` |
| Layered firmware foundation | `include/pqfw/`, `src/{core,hal,abi,crypto,fips,protocol,boot,fault,app}/`, `bsp/`, `linker/`, `tests/unit/` | `Makefile.pqfw`, `cmake/pqfw/CMakeLists.txt` |

They share a repository but not a build (`README.md`, "Two trees in one
repository"; `docs/PLATFORMS.md` section 4; `docs/SETUP.md` section 2). The
layered build was deliberately kept in its own Makefile so that the host-sim
work owned by another change is never modified (`Makefile.pqfw`, top comment).

## Decision

Keep both trees and both build entry points. New firmware work happens in the
layered tree; the original host-simulation tree remains for compatibility
(`README.md`). Do not merge them into one build as part of ordinary work.

## Consequences

- Contributors must keep both trees green: `make test` and
  `make -f Makefile.pqfw test` (`CONTRIBUTING.md`, "Build and test").
- There are two test binaries, two test registries
  (`tests/main.cpp` and `tests/unit/main.cpp`) and two CMake projects.
- The layered checks (`scripts/check_layer_deps.py`, the no-heap and stack
  checks) apply to the layered firmware tree; the original tree has its own
  Makefile and CMake configuration.
- `include/` is shared by both trees, so an include added for one tree is
  visible to the other.

## Alternatives

- **Merge both trees into one build.** Not done; the layered build was
  explicitly kept separate (`Makefile.pqfw` top comment) and the original tree
  is described as retained for compatibility. The source does not record a
  further evaluation of this option.
- **Delete the original tree.** Not done: `README.md` says it remains for
  compatibility while new work happens in the layered tree.

## Sources

`README.md`; `docs/ARCHITECTURE.md` (introduction and section 4);
`docs/PLATFORMS.md` section 4; `docs/SETUP.md` section 2; `Makefile`;
`Makefile.pqfw`; `CMakeLists.txt`; `cmake/pqfw/CMakeLists.txt`.
