#!/usr/bin/env python3
"""Round 4 ROM optimizations (2026-11-30, kernel untouched):
1. Memory / direct-reclaim stall reduction (fixes 221k allocstalls & 482s full memory PSI):
   - system/system/etc/init/hw/init.rc: set /proc/sys/vm/watermark_scale_factor 80
   - product/etc/build.prop: vendor.watermark_scale_factor=80 (init.rc:1697 trigger)
     and persist.sys.umms.selfcheck_interval_ms 100 -> 500
2. Silence PowerInsight & foreground framework debug/info logcat spam in system_ext/etc/build.prop.
3. Sync rebuilt LunarisDolby.apk (with upstream crdroid 86edc469 applySavedState crash recovery)
   into system_ext/priv-app/LunarisDolby/LunarisDolby.apk (preserving MiSound & keys).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil

ROOT = Path("/home/kiki/port-rom/work")
ROM = ROOT / "port/ROM"
BACKUP = ROOT / "backups/rom-r4-20261130"
BUILT_DOLBY = ROOT / "munch-assets/lunaris-dolby-build/LunarisDolby.apk"

BEGIN_PROD = "# begin ki-rom-r4-20261130"
END_PROD = "# end ki-rom-r4-20261130"
BEGIN_LOG = "# begin ki-rom-r4-log-silence-20261130"
END_LOG = "# end ki-rom-r4-log-silence-20261130"


def backup_once(rel: str) -> Path:
    src = ROM / rel
    dst = BACKUP / rel
    if not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return src


def patch_init_rc() -> dict:
    p = backup_once("system/system/etc/init/hw/init.rc")
    txt = p.read_text(encoding="utf-8")
    dirty = False
    early_target = "    write /dev/memcg/memory.swappiness 60\n    write /proc/sys/vm/watermark_scale_factor 80"
    if early_target not in txt:
        old = "    write /dev/memcg/memory.swappiness 60\n"
        assert old in txt, "Expected /dev/memcg/memory.swappiness 60 line in init.rc"
        txt = txt.replace(old, early_target + "\n", 1)
        dirty = True
    # init.qcom.post_boot.sh resets wsf to 10 before setting vendor.post_boot.parsed=1
    post_boot_hook = (
        "on property:vendor.watermark_scale_factor=*\n"
        "    write /proc/sys/vm/watermark_scale_factor ${vendor.watermark_scale_factor}\n"
        "on property:vendor.post_boot.parsed=1 && property:vendor.watermark_scale_factor=*\n"
        "    write /proc/sys/vm/watermark_scale_factor ${vendor.watermark_scale_factor}"
    )
    if post_boot_hook not in txt:
        old_hook = (
            "on property:vendor.watermark_scale_factor=*\n"
            "    write /proc/sys/vm/watermark_scale_factor ${vendor.watermark_scale_factor}"
        )
        assert old_hook in txt, "Expected vendor.watermark_scale_factor trigger in init.rc"
        txt = txt.replace(old_hook, post_boot_hook, 1)
        dirty = True
    if dirty:
        p.write_text(txt, encoding="utf-8")
    return {"init_rc_watermark_scale_factor": 80, "post_boot_reapply": True}


def patch_product_prop() -> dict:
    p = backup_once("product/etc/build.prop")
    txt = p.read_text(encoding="utf-8")
    assert re.search(r"(?m)^persist\.sys\.umms\.selfcheck_interval_ms=.*$", txt)
    txt = re.sub(
        r"(?m)^persist\.sys\.umms\.selfcheck_interval_ms=.*$",
        "persist.sys.umms.selfcheck_interval_ms=500",
        txt,
    )
    txt = re.sub(rf"\n?{re.escape(BEGIN_PROD)}.*?{re.escape(END_PROD)}\n?", "\n", txt, flags=re.DOTALL)
    txt = re.sub(r"(?m)^vendor\.watermark_scale_factor=.*\n?", "", txt)
    block = "\n".join([
        BEGIN_PROD,
        "# Widen free-memory cushion (7.6MB -> ~61MB) via init.rc property trigger",
        "vendor.watermark_scale_factor=80",
        END_PROD,
    ])
    txt = txt.rstrip("\n") + "\n\n" + block + "\n"
    p.write_text(txt, encoding="utf-8")
    return {"umms_selfcheck_ms": 500, "vendor.watermark_scale_factor": 80}


def patch_sysext_logs() -> dict:
    p = backup_once("system_ext/etc/build.prop")
    txt = p.read_text(encoding="utf-8")
    tags = [
        ("log.tag.PowerInsight_ThermalCollector", "W"),
        ("log.tag.PowerInsight_DisplayCollector", "W"),
        ("log.tag.PowerInsight_AudioCollector", "W"),
        ("log.tag.PowerInsight_SubsystemCollector", "W"),
        ("log.tag.PowerInsight_PowerInterface", "W"),
        ("log.tag.PowerInsightServer_CommonUtils", "W"),
        ("log.tag.ResourceControl", "W"),
        ("log.tag.EventHandler", "W"),
        ("log.tag.MiuiDecorationController", "W"),
        ("log.tag.FastPlayerJni", "W"),
        ("log.tag.MiuiRefreshRatePolicy", "W"),
    ]
    txt = re.sub(rf"\n?{re.escape(BEGIN_LOG)}.*?{re.escape(END_LOG)}\n?", "\n", txt, flags=re.DOTALL)
    for k, _ in tags:
        txt = re.sub(rf"(?m)^{re.escape(k)}=.*\n?", "", txt)
    block = [BEGIN_LOG, "# Silence PowerInsight and UI framework debug/info logcat chatter", *(f"{k}={v}" for k, v in tags), END_LOG]
    txt = txt.rstrip("\n") + "\n\n" + "\n".join(block) + "\n"
    p.write_text(txt, encoding="utf-8")
    return {"silenced_r4_tags": len(tags)}


def sync_lunaris_dolby_apk() -> dict:
    assert BUILT_DOLBY.is_file(), f"Missing built APK: {BUILT_DOLBY}"
    dst = backup_once("system_ext/priv-app/LunarisDolby/LunarisDolby.apk")
    changed = dst.read_bytes() != BUILT_DOLBY.read_bytes()
    if changed:
        shutil.copyfile(BUILT_DOLBY, dst)
    # PackageCacher validates cluster dir mtime, not inner APK overwrite mtime
    dir_touched = False
    if changed or dst.parent.stat().st_mtime < dst.stat().st_mtime:
        os.utime(dst.parent, None)
        dir_touched = True
    return {"apk_bytes": dst.stat().st_size, "updated": changed, "dir_touched": dir_touched}


def patch_zram_8gb() -> dict:
    pconf = backup_once("system_ext/etc/perfinit.conf")
    pdata = json.loads(pconf.read_text(encoding="utf-8"))
    pdata["common"]["zram_size"]["8"] = 8192
    pconf.write_text(json.dumps(pdata, indent=4) + "\n", encoding="utf-8")

    zconf = backup_once("system_ext/etc/perfinit_bdsize_zram.conf")
    zdata = json.loads(zconf.read_text(encoding="utf-8"))
    buckets = 0
    for bucket in zdata["auto_zram"]:
        if "auto_zram_ram_8G" in bucket:
            bucket["auto_zram_ram_8G"] = {
                "def_bdsize": 0.0,
                "4.0": 8192,
                "6.0": 8192,
                "8.0": 8192,
            }
            buckets += 1
    assert buckets >= 3
    zconf.write_text(json.dumps(zdata, indent=4) + "\n", encoding="utf-8")
    return {"zram_8g_mb": 8192, "bdsize": 0.0, "buckets": buckets}


def main() -> None:
    BACKUP.mkdir(parents=True, exist_ok=True)
    res = {
        "init_rc": patch_init_rc(),
        "product_prop": patch_product_prop(),
        "zram_8gb": patch_zram_8gb(),
        "sysext_logs": patch_sysext_logs(),
        "lunaris_dolby": sync_lunaris_dolby_apk(),
    }
    for k, v in res.items():
        print(f"[OK] {k}: {v}")


if __name__ == "__main__":
    main()
