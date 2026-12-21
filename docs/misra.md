# MISRA C++:2023 status

Status: **not assessed, not compliant.** No MISRA C++ checker has been run
against this code.

## Target

The integration roadmap recommends C++17 with **MISRA C++:2023** plus
**MISRA Compliance:2020** for the deviation process. That is a target, not a
result. The revision must be confirmed at `misra.org.uk` and recorded in the
firmware charter before the first compliance claim.

## What exists

- A `.clang-tidy` configuration with CERT C++ and C++ Core Guidelines checks.
  `clang-tidy` does not implement MISRA C++, so this is a supplemental
  baseline only.
- Compiler flags in the `Makefile` and `CMakeLists.txt` that enforce the
  language subset: C++17, `-fno-exceptions`, `-fno-rtti`, and conversion
  warnings as errors.
- Coding rules applied by review: no dynamic allocation, no exceptions across
  any boundary, no RTTI, no recursion, fixed loop bounds over fixed-capacity
  containers, no `goto`, no hidden copies of key material, and bounded
  arithmetic on every external length or offset.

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
