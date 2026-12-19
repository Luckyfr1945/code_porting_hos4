#!/usr/bin/env python3
"""Hide Wallpaper Carousel (lockscreen_magazine) from Lock screen Settings & Search
by making LockscreenDisplayHelper.getWallpaperIntent(Context) return null.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import sys
import tempfile
import zipfile

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import dex_mutator as dm  # noqa: E402
from apply_freestyle_cc_20261123 import verify_apk  # noqa: E402
from apply_island_glow_toggle_20261201 import rewrite_apk_preserving_sigblock  # noqa: E402

WORK = Path("/home/kiki/port-rom/work")
SETTINGS_APK = WORK / "port/ROM/system_ext/priv-app/Settings/Settings.apk"
BACKUP_APK = WORK / "backups/hide-wallpaper-carousel-20261206/Settings.apk"


def main() -> None:
    BACKUP_APK.parent.mkdir(parents=True, exist_ok=True)
    if not BACKUP_APK.exists():
        shutil.copy2(SETTINGS_APK, BACKUP_APK)

    overrides: dict[str, bytes] = {}
    with zipfile.ZipFile(SETTINGS_APK, "r") as zf:
        for dex_name in sorted(n for n in zf.namelist() if n.endswith(".dex")):
            d = dm.DexMutator(zf.read(dex_name))
            try:
                entry = d._find_method_entry(
                    "Lcom/android/settings/helper/LockscreenDisplayHelper;",
                    "getWallpaperIntent",
                    "Landroid/content/Intent;",
                    ("Landroid/content/Context;",),
                )
            except KeyError:
                continue
            code_off = entry[2]
            if not code_off:
                continue
            ci = d.code_by_off[code_off].clone()
            # const/4 v0, 0 (0x0012); return-object v0 (0x0011)
            if ci.units != [0x0012, 0x0011] or ci.registers_size != 2 or ci.tries:
                ci.registers_size = 2
                ci.ins_size = 1
                ci.outs_size = 0
                ci.tries = []
                ci.handlers = []
                ci.debug_info_off = 0
                ci.units = [0x0012, 0x0011]
                k = -(len(d.edited_codes) + 1)
                d.edited_codes[k] = {"code": ci, "prefix": [], "replace": 0, "at_u": 0, "drop_debug": True}
                entry[2] = k
                new_dex = d.build()
                dm.verify_dex_strict(new_dex)
                overrides[dex_name] = new_dex
                print(f"Patched {dex_name} getWallpaperIntent -> return null")
            else:
                print(f"Already patched in {dex_name}")

    if overrides:
        with tempfile.TemporaryDirectory(prefix="ki-carousel-patch-") as td:
            tmp_apk = Path(td) / "Settings.apk"
            rewrite_apk_preserving_sigblock(SETTINGS_APK, tmp_apk, overrides)
            shutil.copyfile(tmp_apk, SETTINGS_APK)
            os.chmod(SETTINGS_APK, 0o644)
        shutil.rmtree(SETTINGS_APK.parent / "oat", ignore_errors=True)
        fsv = SETTINGS_APK.with_name(SETTINGS_APK.name + ".fsv_meta")
        if fsv.exists():
            fsv.unlink()
        os.utime(SETTINGS_APK.parent, None)

    verify_apk(SETTINGS_APK)
    print("verify_apk OK")


if __name__ == "__main__":
    main()
