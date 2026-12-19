#!/usr/bin/env python3
"""2026-11-19 boot-time fixes (idempotent, backs up originals once).

1. product/etc/init/init.miui.opconfig.rc: drop the `wait`/`mount` of the opconfig partition.
   It exists on the donor (Xiaomi 18 Pro) but not on munch, so init timed out for 5 s every boot.
2. Precompiled SELinux policy (saves ~8.6 s of secilc at boot): delegated to
   scripts/build_precompiled_sepolicy.py, which needs the phone on adb.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

WORK = Path(__file__).resolve().parents[1]
ROM = WORK / "port" / "ROM"
BACKUP = WORK / "backups" / "boot-speed-20261119"
OPCONFIG_RC = ROM / "product/etc/init/init.miui.opconfig.rc"
MARK = "# KiProject: no opconfig partition on munch (avoids 5 s wait timeout)"
TARGETS = (
    "    wait ${ro.miui.block_device_path}/opconfig",
    "    mount ext4  ${ro.miui.block_device_path}/opconfig  /opconfig ro noatime nosuid nodev barrier=1",
)


def patch_opconfig() -> None:
    text = OPCONFIG_RC.read_text(encoding="utf-8")
    if MARK in text:
        print("[SKIP] opconfig rc already patched")
        return
    dst = BACKUP / OPCONFIG_RC.relative_to(ROM)
    if not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(OPCONFIG_RC, dst)
    lines = text.splitlines()
    for t in TARGETS:
        assert lines.count(t) == 1, t
    out = []
    for line in lines:
        if line == TARGETS[0]:
            out.append("    " + MARK)
        out.append("    # " + line.strip() if line in TARGETS else line)
    OPCONFIG_RC.write_text("\n".join(out) + "\n", encoding="utf-8")
    print("[OK] patched", OPCONFIG_RC.relative_to(ROM))


def main() -> None:
    patch_opconfig()
    subprocess.run([sys.executable, str(WORK / "scripts/build_precompiled_sepolicy.py")], check=True)


if __name__ == "__main__":
    main()
