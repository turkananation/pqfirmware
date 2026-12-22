#!/usr/bin/env bash
# Sync the generated pqforge_hal C++ register header into pqfirmware.
#
#   scripts/sync-pqforge-hal-regs.sh          copy the sibling header
#   scripts/sync-pqforge-hal-regs.sh --check  fail on drift, copy nothing
#
# The sibling repository is only read, never modified. Provenance is recorded
# in include/pqfirmware/vendor/PROVENANCE as the source tag plus SHA-256
# digests of the vendored header and of the schema that generated it.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
hal_root="${PQFORGE_HAL_ROOT:-$root/../pqforge_hal}"
source_header="${PQFORGE_HAL_REGS_HEADER:-$hal_root/include/pqforge_hal_regs.hpp}"
source_schema="${PQFORGE_HAL_SCHEMA:-$hal_root/register_schema.toml}"
destination="$root/include/pqfirmware/vendor/pqforge_hal_regs.hpp"
provenance="$root/include/pqfirmware/vendor/PROVENANCE"

if [[ ! -f "$source_header" ]]; then
  echo "generated header not found: $source_header" >&2
  exit 1
fi

source_tag="unknown"
if git -C "$hal_root" rev-parse --git-dir >/dev/null 2>&1; then
  source_tag="$(git -C "$hal_root" describe --tags --always --dirty 2>/dev/null || echo unknown)"
fi

expected_provenance() {
  sha256sum "$source_header" | sed "s|$source_header|include/pqfirmware/vendor/pqforge_hal_regs.hpp|"
  if [[ -f "$source_schema" ]]; then
    sha256sum "$source_schema" | sed "s|$source_schema|../pqforge_hal/register_schema.toml|"
  fi
}

if [[ "${1:-}" == "--check" ]]; then
  status=0
  if ! diff -u "$source_header" "$destination"; then
    echo "pqforge_hal register header has drifted; run scripts/sync-pqforge-hal-regs.sh" >&2
    status=1
  fi
  expected="$(expected_provenance)"
  recorded="$(grep -v '^#' "$provenance" 2>/dev/null || true)"
  if [[ "$expected" != "$recorded" ]]; then
    echo "pqforge_hal provenance has drifted; run scripts/sync-pqforge-hal-regs.sh" >&2
    status=1
  fi
  recorded_tag="$(sed -n 's|^# source-tag: ||p' "$provenance" 2>/dev/null || true)"
  if [[ "$recorded_tag" != "$source_tag" ]]; then
    echo "pqforge_hal source tag drifted ($recorded_tag != $source_tag)" >&2
    status=1
  fi
  if [[ "$status" -eq 0 ]]; then
    echo "pqforge_hal register header and provenance are in sync ($source_tag)"
  fi
  exit "$status"
fi

cp "$source_header" "$destination"
{
  echo "# Provenance of the vendored pqforge_hal register contract."
  echo "# source-tag: $source_tag"
  echo "# Format: sha256  path-relative-to-pqfirmware"
  echo "# Regenerate with scripts/sync-pqforge-hal-regs.sh after pqforge_hal changes."
  expected_provenance
} > "$provenance"
cat "$provenance"
