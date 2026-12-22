# Vendored pqforge_hal register contract

`pqforge_hal_regs.hpp` is a **verbatim copy** of the generated C++ register
header from the sibling `pqforge_hal` repository:

- Source: `pqforge_hal/include/pqforge_hal_regs.hpp` at tag **`v0.2.0`**
  (commit `4984197`)
- Source schema: `pqforge_hal/register_schema.toml`, `schema_version = 1`
- SHA-256 of the vendored header:
  `4b466746e0f3e93932ea7aeac3e207720c607b2a2e1c6f6de1f1d8c3e076411e`
- SHA-256 of the schema at copy time:
  `1e8006158408d8022145705c5a8518c11a396d242d816892a5c59ff5f2c10161`

The machine-readable record is [`PROVENANCE`](PROVENANCE); the sync script
writes and checks it, including the source tag.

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
change additive within ABI 1 rather than a major bump. The header is now
vendored from the tagged `pqforge_hal` `v0.2.0` release, so it no longer tracks
an uncommitted working tree.
