# Vendored pqforge_hal register contract

`pqforge_hal_regs.hpp` is a **verbatim copy** of the generated C++ register
header from the sibling `pqforge_hal` repository:

- Source: `pqforge_hal/include/pqforge_hal_regs.hpp` at commit
  **`86799c4c29104966d7c4f47a9ef9b7bcf7b07ae2`**
- Source schema: `pqforge_hal/register_schema.toml`, `schema_version = 1`
- SHA-256 of the vendored header:
  `09c24b2f504b539fc52e8929e2bc07a2f2072fc253166633ad13d6345c1675d0`
- SHA-256 of the schema at copy time:
  `3a0800bc9bbd25b7aa0aa97d1cb32ee0d55cec046b3a66f6cb112aa9e665e5c8`

The machine-readable record is [`PROVENANCE`](PROVENANCE); the sync script
writes and checks it, including the source commit SHA (an immutable identity
that does not depend on local tags being fetched in CI).

It is copied rather than included from the sibling repository so pqfirmware
builds standalone. Do not edit it by hand. Re-sync with:

    scripts/sync-pqforge-hal-regs.sh
    scripts/sync-pqforge-hal-regs.sh --check

## Schema-1 extension (additive inside ABI 1)

The schema now also defines the security lifecycle registers that were
previously absent:

- `CSR.TAMPER_STATUS` (0x024, write-one-to-clear),
- `CSR.ZEROIZE_TRIGGER` (0x028, write-only, magic `0xDEAD55AA`),
- `CSR.WATCHDOG_KICK` (0x02C, write-only, windowed alternating sequence),
- `CSR.FAULT_INJECT_DIAG` (0x030, non-production diagnostic, refused when the
  production lock is set),
- `CSR.H2D_HEAD_DOORBELL` / `CSR.H2D_TAIL_DOORBELL` (0x034 / 0x038),
- `MAILBOX.D2H_HEAD_DOORBELL` / `MAILBOX.D2H_TAIL_DOORBELL` (0xC00 / 0xC04).

Every existing register offset, window size, ring geometry, and block size is
unchanged; the new registers occupy previously reserved words. That makes the
change additive within ABI 1 rather than a major bump. The header is vendored
from `pqforge_hal` commit `86799c4c29104966d7c4f47a9ef9b7bcf7b07ae2`, so it
does not track an uncommitted working tree.
