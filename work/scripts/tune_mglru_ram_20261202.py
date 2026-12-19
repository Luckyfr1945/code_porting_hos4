#!/usr/bin/env python3
"""Tune MGLRU and RAM management for POCO F4 (munch, 8GB RAM, Universal Kernel):
1. system/system/etc/init/hw/init.rc:
   - Stop Xiaomi's SmartCacheEnable=true trigger from writing 0 to /sys/kernel/mm/lru_gen/enabled.
   - Assert MGLRU bitmask 7 (core + mm_walk + nonleaf_young) at boot and boot_completed
     (fails harmlessly with ENOENT on non-MGLRU kernels like RE404; allowed via sysfs_lru_gen_enabled).
   - Set /proc/sys/vm/page-cluster 0 in early-init for zero swap-in readahead overhead on ZRAM.
2. product/etc/build.prop:
   - Set persist.sys.stability.SmartCacheEnable=false (no /sys/kernel/smart_cache on custom kernels).
3. system_ext/etc/perfinit.conf:
   - Set page_cluster=0 so system_perf_init keeps swap readahead disabled across all kernels.
4. vendor/build.prop:
   - Switch lmkd from legacy fixed minfree mode (ro.lmk.use_minfree_levels=true) to modern
     PSI + thrashing strategy (use_minfree_levels=false, use_new_strategy=true,
     kill_timeout_ms=100, thrashing_limit=50) calibrated for 8GB RAM + MGLRU.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import shutil

ROOT = Path("/home/kiki/port-rom/work")
ROM = ROOT / "port/ROM"
BACKUP = ROOT / "backups/mglru-ram-20261202"
REPORT = ROOT / "reports/mglru-ram-20261202.json"

BEGIN_LMK = "# begin ki-mglru-ram-20261202"
END_LMK = "# end ki-mglru-ram-20261202"


def backup_once(rel: str) -> Path:
    src = ROM / rel
    assert src.is_file(), f"Missing target file: {src}"
    dst = BACKUP / rel
    if not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return src


def patch_init_rc() -> dict:
    p = backup_once("system/system/etc/init/hw/init.rc")
    txt = p.read_text(encoding="utf-8")

    # 1. Early page-cluster=0 right after watermark_scale_factor 80 (init has proc_page_cluster allow)
    pc_line = "    write /proc/sys/vm/page-cluster 0\n"
    if pc_line not in txt:
        anchor = "    write /proc/sys/vm/watermark_scale_factor 80\n"
        assert anchor in txt, "Expected watermark_scale_factor 80 line in init.rc"
        txt = txt.replace(anchor, anchor + pc_line, 1)

    # 2. Replace SmartCacheEnable MGLRU kill-switch with MGLRU enable=7 (safe ENOENT on non-MGLRU)
    new_mglru = (
        "# MIUI ADD: Kernel_SmartCache (disabled for MGLRU; keep 7 = core + mm_walk + nonleaf_young if supported)\n"
        "on boot\n"
        "    write /sys/kernel/mm/lru_gen/enabled 7\n"
        "\n"
        "on property:sys.boot_completed=1\n"
        "    write /sys/kernel/mm/lru_gen/enabled 7\n"
        "# END Kernel_SmartCache"
    )
    if new_mglru not in txt:
        old_mglru = (
            "# MIUI ADD: Kernel_SmartCache\n"
            "on property:persist.sys.stability.SmartCacheEnable=true\n"
            "    write /sys/kernel/mm/lru_gen/enabled 0\n"
            "# END Kernel_SmartCache"
        )
        assert old_mglru in txt, "Expected Kernel_SmartCache MGLRU trigger in init.rc"
        txt = txt.replace(old_mglru, new_mglru, 1)

    p.write_text(txt, encoding="utf-8")
    final = p.read_text(encoding="utf-8")
    assert "write /sys/kernel/mm/lru_gen/enabled 0" not in final
    assert final.count("write /sys/kernel/mm/lru_gen/enabled 7") == 2
    assert pc_line in final
    return {"lru_gen_enabled": 7, "page_cluster": 0, "smartcache_kill_removed": True}


def patch_product_prop() -> dict:
    p = backup_once("product/etc/build.prop")
    txt = p.read_text(encoding="utf-8")
    if not re.search(r"(?m)^persist\.sys\.stability\.SmartCacheEnable=false$", txt):
        assert re.search(r"(?m)^persist\.sys\.stability\.SmartCacheEnable=true$", txt), (
            "Expected SmartCacheEnable=true in product/etc/build.prop"
        )
        txt = re.sub(
            r"(?m)^persist\.sys\.stability\.SmartCacheEnable=true$",
            "persist.sys.stability.SmartCacheEnable=false",
            txt,
            count=1,
        )
        p.write_text(txt, encoding="utf-8")
    final = p.read_text(encoding="utf-8")
    assert re.search(r"(?m)^persist\.sys\.stability\.SmartCacheEnable=false$", final)
    return {"persist.sys.stability.SmartCacheEnable": "false"}


def patch_perfinit_conf() -> dict:
    p = backup_once("system_ext/etc/perfinit.conf")
    data = json.loads(p.read_text(encoding="utf-8"))
    data["common"]["page_cluster"] = 0
    p.write_text(json.dumps(data, indent=4) + "\n", encoding="utf-8")
    reloaded = json.loads(p.read_text(encoding="utf-8"))
    assert reloaded["common"]["page_cluster"] == 0
    assert reloaded["common"]["extm_on"] == 0
    return {"page_cluster": 0, "extm_on": reloaded["common"]["extm_on"]}


def patch_vendor_lmkd() -> dict:
    p = backup_once("vendor/build.prop")
    txt = p.read_text(encoding="utf-8")

    # Strip any prior block from this script so repeated runs stay idempotent
    txt = re.sub(rf"\n?{re.escape(BEGIN_LMK)}.*?{re.escape(END_LMK)}\n?", "\n", txt, flags=re.DOTALL)

    old_block = (
        "#Enable ULMK properties\n"
        "ro.lmk.use_minfree_levels=true\n"
        "ro.lmk.kill_heaviest_task=true\n"
        "ro.lmk.kill_timeout_ms=15"
    )
    new_block = "\n".join([
        BEGIN_LMK,
        "# Enable modern PSI + thrashing LMKD strategy for 8GB RAM + MGLRU",
        "ro.lmk.use_minfree_levels=false",
        "ro.lmk.use_new_strategy=true",
        "ro.lmk.kill_heaviest_task=true",
        "ro.lmk.kill_timeout_ms=100",
        "ro.lmk.thrashing_limit=50",
        END_LMK,
    ])
    if old_block in txt:
        txt = txt.replace(old_block, new_block, 1)
    else:
        for k in (
            "ro.lmk.use_minfree_levels",
            "ro.lmk.use_new_strategy",
            "ro.lmk.kill_heaviest_task",
            "ro.lmk.kill_timeout_ms",
            "ro.lmk.thrashing_limit",
        ):
            txt = re.sub(rf"(?m)^{re.escape(k)}=.*\n?", "", txt)
        txt = txt.rstrip("\n") + "\n\n" + new_block + "\n"

    p.write_text(txt, encoding="utf-8")
    final = p.read_text(encoding="utf-8")
    for expected in (
        "ro.lmk.use_minfree_levels=false",
        "ro.lmk.use_new_strategy=true",
        "ro.lmk.kill_heaviest_task=true",
        "ro.lmk.kill_timeout_ms=100",
        "ro.lmk.thrashing_limit=50",
    ):
        assert len(re.findall(rf"(?m)^{re.escape(expected)}$", final)) == 1, f"Check failed for {expected}"
    return {
        "ro.lmk.use_minfree_levels": False,
        "ro.lmk.use_new_strategy": True,
        "ro.lmk.kill_heaviest_task": True,
        "ro.lmk.kill_timeout_ms": 100,
        "ro.lmk.thrashing_limit": 50,
    }


def main() -> None:
    report = {
        "init_rc": patch_init_rc(),
        "product_prop": patch_product_prop(),
        "perfinit_conf": patch_perfinit_conf(),
        "vendor_lmkd": patch_vendor_lmkd(),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
