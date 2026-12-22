#!/usr/bin/env python3
"""ABI drift gate against the sibling repositories.

Checks, in order:
  1. The vendored pqforge_hal register header is byte-identical to
     pqforge_hal/include/pqforge_hal_regs.hpp.
  2. The pqfw abi mirror of pqforge_hal compiles (its static assertions pin
     the window, ring, and slot geometry).
  3. The pqfw pqcore mirror compiles together with the real pqcore.h; its
     static assertions compare every mirrored constant and struct layout.
  4. The pqfw pqfoundry mirror compiles together with the real pqfoundry.h.

Sibling locations can be overridden with PQCORE_ROOT, PQFORGE_HAL_ROOT and
PQFOUNDRY_ROOT. A missing sibling is a failure: sync cannot be claimed
without the source header.
"""

from __future__ import annotations

import filecmp
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CXX = os.environ.get("CXX", "g++")

PQCORE_ROOT = Path(os.environ.get("PQCORE_ROOT", ROOT.parent / "pqcore"))
PQFORGE_HAL_ROOT = Path(os.environ.get("PQFORGE_HAL_ROOT", ROOT.parent / "pqforge_hal"))
PQFOUNDRY_ROOT = Path(os.environ.get("PQFOUNDRY_ROOT", ROOT.parent / "pqfoundry"))


def compile_check(label: str, source: str, include_dirs: list[Path], defines: list[str]) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "abi_check.cpp"
        path.write_text(source, encoding="utf-8")
        command = [CXX, "-std=c++17", "-fsyntax-only", f"-I{ROOT / 'include'}"]
        for directory in include_dirs:
            command.append(f"-I{directory}")
        for define in defines:
            command.append(f"-D{define}")
        command.append(str(path))
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            print(f"ABI CHECK FAIL: {label}")
            print("  " + " ".join(command))
            for line in (result.stderr or result.stdout).splitlines()[:40]:
                print(f"  {line}")
            return False
        print(f"ABI CHECK PASS: {label}")
        return True


def main() -> int:
    failures = 0

    # 1. Generated pqforge_hal register header.
    sibling_regs = PQFORGE_HAL_ROOT / "include" / "pqforge_hal_regs.hpp"
    vendored_regs = ROOT / "include" / "pqfirmware" / "vendor" / "pqforge_hal_regs.hpp"
    if not sibling_regs.exists():
        print(f"ABI CHECK FAIL: pqforge_hal header missing: {sibling_regs}")
        failures += 1
    elif not vendored_regs.exists():
        print(f"ABI CHECK FAIL: vendored header missing: {vendored_regs}")
        failures += 1
    elif filecmp.cmp(sibling_regs, vendored_regs, shallow=False):
        print("ABI CHECK PASS: pqforge_hal register header is byte-identical")
    else:
        print("ABI CHECK FAIL: pqforge_hal register header drifted "
              "(run scripts/sync-pqforge-hal-regs.sh)")
        failures += 1

    # 2. pqforge abi mirror (static assertions only).
    if not compile_check(
        "pqforge_hal abi mirror",
        '#include "pqfw/abi/pqforge_hal_regs.hpp"\nint main() { return 0; }\n',
        [],
        [],
    ):
        failures += 1

    # 3. pqcore mirror against the real generated header.
    if not (PQCORE_ROOT / "include" / "pqcore.h").exists():
        print(f"ABI CHECK FAIL: pqcore.h missing under {PQCORE_ROOT}")
        failures += 1
    elif not compile_check(
        "pqcore C ABI mirror",
        '#include "pqfw/abi/pqcore_ffi.hpp"\nint main() { return 0; }\n',
        [PQCORE_ROOT / "include"],
        ["PQFW_ABI_HAVE_PQCORE"],
    ):
        failures += 1

    # 4. pqfoundry mirror against the real generated header.
    if not (PQFOUNDRY_ROOT / "include" / "pqfoundry.h").exists():
        print(f"ABI CHECK FAIL: pqfoundry.h missing under {PQFOUNDRY_ROOT}")
        failures += 1
    elif not compile_check(
        "pqfoundry C ABI mirror",
        '#include "pqfw/abi/pqfoundry_wire.hpp"\nint main() { return 0; }\n',
        [PQFOUNDRY_ROOT / "include"],
        ["PQFW_ABI_HAVE_PQFOUNDRY"],
    ):
        failures += 1

    if failures:
        print(f"check_abi_sync: FAIL ({failures} check(s))")
        return 1
    print("check_abi_sync: PASS (pqcore.h, pqforge_hal_regs.hpp, pqfoundry.h)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
