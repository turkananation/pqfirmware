# Contributing

Thanks for helping. This project values small, reviewable changes backed by
recorded evidence over large unverified ones.

## Before you start

- Read [README.md](README.md), [docs/SETUP.md](docs/SETUP.md) and
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- For a security issue, follow [SECURITY.md](SECURITY.md) instead of opening
  an issue.
- Check existing issues and the roadmap in [docs/ROADMAP.md](docs/ROADMAP.md).

## Build and test

Every change must keep both trees green:

```sh
make test
make -f Makefile.pqfw test
make -f Makefile.pqfw test-sanitize
make -f Makefile.pqfw run-firmware
make -f Makefile.pqfw run-firmware-riscv32
```

Add the specific target you touched (for example `run-firmware-riscv64` or
`test-pqcore`). Recorded platform results are in
[docs/BOOT_AND_SIMULATION.md](docs/BOOT_AND_SIMULATION.md).

## Code rules

- C++17, freestanding where the image is freestanding: no exceptions, no RTTI,
  no heap, 64 KiB stack.
- Warnings are errors (`-Wconversion -Wsign-conversion -Wshadow ...`).
- Layers may include only what `docs/ARCHITECTURE.md` allows;
  `scripts/check_layer_deps.py` enforces it.
- No secret material in logs, traces or exported JSON.
- Hardware contracts go in `include/pqfw/hal/`; board specifics in
  `bsp/<target>/`.
- No new third-party dependency without a recorded decision.
- Never weaken a check to make a test pass. If evidence is missing, say so.

## Evidence and documentation

- Every behavior change comes with a test and a recorded command/result.
- Document limits explicitly: what the test proves and what it does not.
- Registry-style status stays `draft`; no certification claim is made.
- Update the relevant document (and [docs/README.md](docs/README.md)) in the
  same change. Documentation is a deliverable, not an afterthought.

## Commits and pull requests

- One logical change per commit, with a clear conventional-style subject and a
  body explaining the why, the evidence and the non-claims.
- Keep the diff reviewable; split unrelated refactors out.
- Describe the commands you ran and their results in the pull request.
