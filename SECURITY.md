# Security policy

## Supported versions

This is pre-release firmware. Only the `main` branch is maintained; there are
no supported release versions yet.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: the repository's **Security**
tab, then **Report a vulnerability**. Do not open a public issue for a
suspected vulnerability.

There is no bug bounty and no guaranteed response time. Reports are read,
triaged, and either fixed or documented with a reason.

## Scope

In scope:

- firmware code in this repository (boot, FIPS lifecycle, crypto service,
  protocol, fault handling, HAL, BSP models);
- a wrong security check, a fail-open path, a secret leak into logs or
  memory, or a stateful-signature index reuse.

Out of scope:

- the cryptographic boundary itself - it is `pqcore-module` in
  [PQCore](https://github.com/turkananation/pqcore); report algorithm or
  module issues there;
- host EDA tools, QEMU or compilers;
- physical-access attacks that are already documented as out of the current
  evidence set in [docs/HARDWARE_EVIDENCE.md](docs/HARDWARE_EVIDENCE.md);
- the absence of certification: this project explicitly makes no FIPS 140-3,
  CC or EUCC claim.

## What to include

- affected file and commit;
- the platform or command (for example `make -f Makefile.pqfw run-firmware-riscv32`);
- what you expected and what happened;
- a minimal reproducer if one exists;
- whether secrets or index reuse are involved.

## Handling

A confirmed issue is fixed on `main` with a regression test, and the report is
credited unless you ask to stay anonymous. Hardware-dependent reports are
documented as blocked until a device exists.
