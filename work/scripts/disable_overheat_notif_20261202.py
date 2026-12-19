#!/usr/bin/env python3
"""Disable Xiaomi system overheat notification and full-screen lockout window
inside product/priv-app/MIUISecurityCenterGlobal/MIUISecurityCenterGlobal.apk (classes3.dex)
while keeping hardware CPU/GPU thermal throttling (mi_thermald) and charger/USB-C safety intact:
1. Loh/x;->d0(Landroid/content/Context;)V
   - Suppresses the "Your device is overheated" / "Can't use hotspots now" persistent notification
     (resource 0x7f1212e2 / pc_high_temp_protection_noti_tile) triggered on temp_state million_value == 2.
2. Leh/f;->J(Z)V (HighTempWindowHelper.showHighTempWindow)
   - Suppresses the full-screen overheat window overlay and disableRecentAndStatusBar()
     (which locked Home/Back/Recents/StatusBar at 51C / temp_state 12500001).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import zipfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import dex_mutator as dm  # noqa: E402
from apply_freestyle_cc_20261123 import verify_apk  # noqa: E402
from apply_island_glow_toggle_20261201 import rewrite_apk_preserving_sigblock  # noqa: E402

WORK = Path("/home/kiki/port-rom/work")
ROM = WORK / "port" / "ROM"
BACKUP_DIR = WORK / "backups" / "overheat-notif-20261202"
REPORT_PATH = WORK / "reports" / "overheat-notif-20261202.json"

SC_APK = ROM / "product" / "priv-app" / "MIUISecurityCenterGlobal" / "MIUISecurityCenterGlobal.apk"

TARGETS = [
    ("Loh/x;", "d0", "V", ("Landroid/content/Context;",)),
    ("Leh/f;", "J", "V", ("Z",)),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def backup_once(src: Path, name: str) -> Path:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    dst = BACKUP_DIR / name
    if not dst.exists():
        shutil.copy2(src, dst)
    return dst


def main() -> None:
    assert SC_APK.is_file(), f"Missing APK: {SC_APK}"
    bkp = backup_once(SC_APK, "MIUISecurityCenterGlobal.apk")

    with zipfile.ZipFile(bkp, "r") as z:
        orig_c3 = z.read("classes3.dex")

    mut = dm.DexMutator(orig_c3)
    patched = []
    for cls_desc, mname, ret_desc, params in TARGETS:
        entry = mut._find_method_entry(cls_desc, mname, ret_desc, params)
        ci = mut.code_by_off[entry[2]]
        assert ci.units and ci.units[0] != 0x000E, f"Unexpected already-noop {cls_desc}->{mname}"
        mut.patch_method_at(
            cls_desc,
            mname,
            ret_desc,
            params,
            [0x000E],  # return-void at pc=0; remap_and_relocate_code shifts branches/tries cleanly
            at_u=0,
            replace_units=0,
        )
        patched.append(f"{cls_desc}->{mname}{params}{ret_desc}")

    new_c3 = mut.build()
    dm.verify_dex_strict(new_c3)

    # Sanity-check patched methods in rebuilt DEX start with return-void and have valid try ranges
    chk = dm.DexMutator(new_c3)
    for cls_desc, mname, ret_desc, params in TARGETS:
        entry = chk._find_method_entry(cls_desc, mname, ret_desc, params)
        ci = chk.code_by_off[entry[2]]
        assert ci.units[0] == 0x000E, f"Patch missing return-void in {cls_desc}->{mname}"
        for t in ci.tries:
            assert 0 <= t.start_addr and t.start_addr + t.insn_count <= len(ci.units)

    rewrite_apk_preserving_sigblock(bkp, SC_APK, {"classes3.dex": new_c3})

    shutil.rmtree(SC_APK.parent / "oat", ignore_errors=True)
    fsv = SC_APK.with_name(SC_APK.name + ".fsv_meta")
    if fsv.exists():
        fsv.unlink()
    os.utime(SC_APK.parent, None)

    vinfo = verify_apk(SC_APK)
    assert vinfo["has_v2_sig_block"] and vinfo["misaligned_stored"] == 0, f"APK verify failed: {vinfo}"

    report = {
        "apk": str(SC_APK),
        "backup": str(bkp),
        "sha256": sha256_file(SC_APK),
        "patched_methods": patched,
        "classes3_bytes": len(new_c3),
        "verify": vinfo,
        "left_intact": [
            "vendor/etc/thermal-*.conf & mi_thermald hardware throttling",
            "Loh/y;->J & Loh/y;->L USB-C / wireless charger port overheat alerts",
        ],
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
