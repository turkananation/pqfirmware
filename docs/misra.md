# MISRA C++:2023 status

Status: **not assessed, not compliant.** No MISRA C++ checker has been run
against this code.

## Target

The integration roadmap recommends C++17 with **MISRA C++:2023** plus
**MISRA Compliance:2020** for the deviation process. That is a target, not a
result. The revision must be confirmed at `misra.org.uk` and recorded in the
firmware charter before the first compliance claim.

## What exists

- A `.clang-tidy` configuration with CERT C++, C++ Core Guidelines, bugprone,
  performance, and readability checks. `clang-tidy` does not implement MISRA
  C++, so this is a supplemental baseline only.
- Compiler flags in the `Makefile` and `CMakeLists.txt` that enforce the
  language subset: C++17, `-fno-exceptions`, `-fno-rtti`, and conversion
  warnings as errors.
- Coding rules applied by review: no dynamic allocation, no exceptions across
  any boundary, no RTTI, no recursion, fixed loop bounds over fixed-capacity
  containers, no `goto`, no hidden copies of key material, and bounded
  arithmetic on every external length or offset.

## clang-tidy baseline (2026-12-22)

This is a **baseline record, not a MISRA finding list and not a compliance
claim**.

- Tools: clang-tidy 18.1.3 (LLVM/Ubuntu), cppcheck 2.13.0.
- Compilation database: `cmake -S . -B build-cmake -G Ninja` (the project sets
  `CMAKE_EXPORT_COMPILE_COMMANDS ON`).
- Command:
  `clang-tidy -p build-cmake src/*.cpp tests/*.cpp`
- Scope: all four library translation units and all six test translation
  units, with `HeaderFilterRegex: 'include/pqfirmware/[a-z_]+\.hpp'`. The
  vendored generated `pqforge_hal_regs.hpp` is excluded because it is
  generated in another repository.

Result: 136 warnings, 0 errors. Counts by check (a warning may name two
aliased checks):

| Check | Count |
| --- | ---: |
| `cppcoreguidelines-avoid-magic-numbers` / `readability-magic-numbers` | 45 |
| `misc-include-cleaner` | 32 |
| `misc-const-correctness` | 13 |
| `readability-convert-member-functions-to-static` | 10 |
| `misc-non-private-member-variables-in-classes` | 8 |
| `performance-enum-size` | 6 |
| `bugprone-easily-swappable-parameters` | 6 |
| `cppcoreguidelines-pro-type-member-init` | 4 |
| `cppcoreguidelines-init-variables` | 4 |
| `readability-make-member-function-const` | 2 |
| `cppcoreguidelines-avoid-c-arrays` | 2 |
| `readability-simplify-boolean-expr` | 1 |
| `readability-function-cognitive-complexity` | 1 |
| `cppcoreguidelines-avoid-non-const-global-variables` | 1 |
| `cppcoreguidelines-avoid-const-or-ref-data-members` | 1 |

Baseline interpretation:

- The magic-number findings are dominated by ABI bit values, register offsets
  (all sourced from the generated header), and test vectors.
- `misc-non-private-member-variables-in-classes` and
  `cppcoreguidelines-pro-type-member-init` are accepted for the plain ABI
  value structs (`Descriptor`, `Completion`) that must stay aggregate,
  standard-layout types.
- `cppcoreguidelines-avoid-const-or-ref-data-members` covers the HAL reference
  held by the engine/router; the objects are non-copyable and the reference is
  fixed for their lifetime.
- `cppcoreguidelines-init-variables` is a known false positive on
  `const X y = f();` declarations.
- `bugprone-infinite-loop` findings are suppressed inline with justification
  where the bound is a fixed constant.

cppcheck 2.13.0 with
`--project=build-cmake/compile_commands.json --enable=warning,performance,portability --suppress=missingIncludeSystem`
reports **0 findings**.

## What a compliance claim would require

1. A qualified MISRA C++:2023 checker and its version.
2. The exact rule configuration and every unapplied guideline.
3. A per-rule findings report.
4. A deviation record for every deviation, approved under MISRA
   Compliance:2020, with a justification and a risk assessment.
5. A review of the final report by someone other than the author.

None of items 1-5 exists. The words "MISRA compliant" must not appear on this
directory, its binaries, or any product material until they do.

## Deviation log (template, currently empty)

| Rule | Location | Category | Justification | Approved by |
| --- | --- | --- | --- | --- |
| _none recorded_ | | | | |
