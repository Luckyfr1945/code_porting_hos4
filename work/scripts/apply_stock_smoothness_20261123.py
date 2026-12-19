#!/usr/bin/env python3
"""
Align KiProject HyperOS 4 (POCO F4 / munch) display, SurfaceFlinger, scheduler,
and Dolphin behavior with Stock F4 / Reference HOS4 smoothness (2026-11-23):

1. Revert Batch-1 SurfaceFlinger WorkDuration / backpressure regressions:
   - product/etc/build.prop:
       debug.sf.disable_backpressure=1
       ro.surface_flinger.set_idle_timer_ms=2147483647
       ro.surface_flinger.set_touch_timer_ms=2147483647
       ro.surface_flinger.set_display_power_timer_ms=2147483647
       ro.miui.affinity.sfui=4-6
       ro.miui.affinity.sfre=4-6
       ro.miui.affinity.sfuireset=0-6
       persist.sys.enhance_vkpipelinecache.enable=false
       ro.sf.support_privacy_shield=false
       persist.sys.precache.enable=false
       ro.min_pointer_dur=8
       ro.max.fling_velocity=12000
       windowsmgr.max_events_per_sec=120
       dalvik.vm.image-dex2oat-filter=speed
       dalvik.vm.heapmaxfree=8m
   - vendor/build.prop:
       debug.sf.latch_unsignaled=1
       debug.sf.predict_hwc_composition_strategy=0
       ro.surface_flinger.set_idle_timer_ms=2147483647
       ro.surface_flinger.set_touch_timer_ms=2147483647
       debug.sf.high_fps_late_app_phase_offset_ns=1000000
       debug.sf.high_fps_late_sf_phase_offset_ns=-4000000
       debug.sf.high_fps_early_phase_offset_ns=-4000000
       debug.sf.high_fps_early_gl_phase_offset_ns=-4000000
       remove debug.sf.use_phase_offsets_as_durations & custom *.duration props
   - system/system/build.prop:
       debug.sf.latch_unsignaled=1

2. Keep Prime core 7 dedicated to UI / RenderThread bursts:
   - system/system/etc/init/hw/init.rc:
       /dev/cpuset/misf/cpus -> 4-6 (instead of 4-7) while keeping /dev/cpuctl/display/cpu.shares 4096

3. Remove 1000ms TouchTimer clamp in system_ext/lib64/libmisurfaceflinger.so:
   - Restore original instructions at 0x564b4..0x564e4 from pre-Batch-1 backup
     so 2147483647 timers stop mode-switching to 60Hz between touches.

4. Stop SurfaceFlinger main-thread 1s perf-hal retry loop in libdolphin.so:
   - At 0x1d610 (dolphinInit): branch past dead AIDL PerfProxy::perfHint(4254)
     directly to 0x1d658 (FeatureManager check -> mark initialized once).

Note: Does not touch SELinux .cil files; preserves kernel, /data, and Magisk modules.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
from pathlib import Path

WORK = Path("/home/kiki/port-rom/work")
ROM = WORK / "port/ROM"
BACKUP = WORK / "backups/stock-smoothness-20261123"
SF_ORIG_BACKUP = WORK / "backups/sf-optimization-20261122"
REPORT = WORK / "reports/stock-smoothness-20261123.json"


def backup_once(rel: str) -> Path:
    src = ROM / rel
    dst = BACKUP / rel
    assert src.exists(), f"Missing ROM file: {src}"
    if not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return dst


def update_prop_file(
    rel: str,
    updates: dict[str, str],
    removes: set[str] | None = None,
) -> dict:
    backup_once(rel)
    path = ROM / rel
    lines = path.read_text(encoding="utf-8").splitlines()
    removes = removes or set()
    seen: set[str] = set()
    out: list[str] = []
    removed_list: list[str] = []

    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.partition("=")[0].strip()
            if key in removes:
                removed_list.append(stripped)
                continue
            if key in updates:
                if key not in seen:
                    out.append(f"{key}={updates[key]}")
                    seen.add(key)
                continue
        out.append(line)

    missing = [k for k in updates if k not in seen]
    out.extend(f"{k}={updates[k]}" for k in missing)

    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return {"updated": updates, "removed": removed_list, "added": missing}


def restore_misf_touch_timer() -> str:
    rel = "system_ext/lib64/libmisurfaceflinger.so"
    backup_once(rel)
    path = ROM / rel
    orig_ref = SF_ORIG_BACKUP / rel
    assert orig_ref.exists(), f"Missing pre-SF-opt backup: {orig_ref}"

    off = 0x564B4
    orig_words = (
        0xB98002A8,  # ldrsw x8, [x21]
        0xF942C269,  # ldr x9, [x19, #0x580]
        0xD503201F,  # nop
        0x30EA85E1,  # adr x1, 0x2b57d
        0xD0FFFEA2,  # adrp x2, 0x2c000
        0x911D4442,  # add x2, x2, #0x751
        0xB90D2668,  # str w8, [x19, #0xd24]
        0xF951A529,  # ldr x9, [x9, #0x2348]
        0x913C2129,  # add x9, x9, #0xf08
        0xC89FFD28,  # stlr x8, [x9]
        0xB94002A3,  # ldr w3, [x21]
        0x1400009E,  # b 0x56758
    )
    orig_bytes = b"".join(struct.pack("<I", w) for w in orig_words)

    patch_words = (
        0xB98002A8,
        0xD2807D0A,
        0xEB0A011F,
        0x9A88C148,
        0xB90D2668,
        0xF942C269,
        0xF951A529,
        0x913C2129,
        0xC89FFD28,
        0x140000A2,
        0xD503201F,
        0xD503201F,
    )
    patch_bytes = b"".join(struct.pack("<I", w) for w in patch_words)

    ref_data = orig_ref.read_bytes()
    assert ref_data[off : off + len(orig_bytes)] == orig_bytes, "Unexpected bytes in sf-optimization backup"

    data = bytearray(path.read_bytes())
    cur = bytes(data[off : off + len(orig_bytes)])
    if cur == orig_bytes:
        return f"already unpatched ({hashlib.sha256(data).hexdigest()[:16]}...)"
    assert cur == patch_bytes, f"Unexpected bytes at {off:#x}: {cur.hex()}"
    data[off : off + len(orig_bytes)] = orig_bytes
    path.write_bytes(data)
    return f"restored unpatched {rel} ({hashlib.sha256(data).hexdigest()[:16]}...)"


def patch_libdolphin_retry() -> str:
    """Skip unsupported AIDL perfHint(4254) retry loop in dolphinInit (0x1d610 -> b 0x1d658)."""
    rel = "system_ext/lib64/libdolphin.so"
    backup_once(rel)
    path = ROM / rel
    off = 0x1D610
    orig_word = 0x9400D0BC   # bl 0x51900 <PerfProxy::getInstance()>
    patch_word = 0x14000012  # b 0x1d658 <FeatureManager::getInstance()>

    data = bytearray(path.read_bytes())
    cur = struct.unpack_from("<I", data, off)[0]
    if cur == patch_word:
        return f"already patched ({hashlib.sha256(data).hexdigest()[:16]}...)"
    assert cur == orig_word, f"Unexpected instruction at 0x1d610: 0x{cur:08x}"
    struct.pack_into("<I", data, off, patch_word)
    path.write_bytes(data)
    return f"patched {rel} 0x1d610 -> b 0x1d658 ({hashlib.sha256(data).hexdigest()[:16]}...)"


def tune_init_misf_cpuset() -> str:
    rel = "system/system/etc/init/hw/init.rc"
    backup_once(rel)
    p = ROM / rel
    txt = p.read_text(encoding="utf-8")
    old_block = (
        "    mkdir /dev/cpuset/misf\n"
        "    copy /dev/cpuset/cpus /dev/cpuset/misf/cpus\n"
        "    write /dev/cpuset/misf/cpus 4-7\n"
    )
    new_block = (
        "    mkdir /dev/cpuset/misf\n"
        "    copy /dev/cpuset/cpus /dev/cpuset/misf/cpus\n"
        "    write /dev/cpuset/misf/cpus 4-6\n"
    )
    if new_block in txt:
        return "misf cpus already set to 4-6"
    assert txt.count(old_block) == 1, "misf cpuset block not unique in init.rc"
    p.write_text(txt.replace(old_block, new_block, 1), encoding="utf-8")
    return "updated /dev/cpuset/misf/cpus 4-7 -> 4-6"


def update_packager_metadata() -> str:
    pkg_py = WORK / "scripts/package_hongkong_release.py"
    txt = pkg_py.read_text(encoding="utf-8")
    txt = re.sub(r'^REVISION = ".*"$', 'REVISION = "20261123-HONGKONG-F4-STOCK-SMOOTH"', txt, flags=re.M)
    old_readme = '        "- Optimasi SurfaceFlinger penuh:'
    new_readme = (
        '        "- Smoothness setara Stock F4: SF backpressure off (disable_backpressure=1, latch_unsignaled=1, predict_hwc=0) dengan high-FPS phase offset stock SM8250, timer refresh 120Hz tetap (2147483647), sfui/sfre & cpuset misf di Gold core 4-6 (Prime core 7 bebas untuk UI/RenderThread), input/Dex2Oat speed-profile, dan loop perf-hal libdolphin dihapus.\\n"\n'
    )
    if "Smoothness setara Stock F4:" not in txt:
        lines = txt.splitlines(keepends=True)
        replaced = False
        for i, l in enumerate(lines):
            if l.startswith(old_readme):
                lines[i] = new_readme
                replaced = True
                break
        if replaced:
            txt = "".join(lines)
    pkg_py.write_text(txt, encoding="utf-8")
    return "updated package_hongkong_release.py"


def main() -> None:
    BACKUP.mkdir(parents=True, exist_ok=True)
    props_res = {
        "product": update_prop_file(
            "product/etc/build.prop",
            {
                "debug.sf.disable_backpressure": "1",
                "ro.surface_flinger.set_idle_timer_ms": "2147483647",
                "ro.surface_flinger.set_touch_timer_ms": "2147483647",
                "ro.surface_flinger.set_display_power_timer_ms": "2147483647",
                "ro.miui.affinity.sfui": "4-6",
                "ro.miui.affinity.sfre": "4-6",
                "ro.miui.affinity.sfuireset": "0-6",
                "persist.sys.enhance_vkpipelinecache.enable": "false",
                "ro.sf.support_privacy_shield": "false",
                "persist.sys.precache.enable": "false",
                "ro.min_pointer_dur": "8",
                "ro.max.fling_velocity": "12000",
                "windowsmgr.max_events_per_sec": "120",
                "dalvik.vm.image-dex2oat-filter": "speed",
                "dalvik.vm.heapmaxfree": "8m",
            },
        ),
        "vendor": update_prop_file(
            "vendor/build.prop",
            {
                "debug.sf.latch_unsignaled": "1",
                "debug.sf.predict_hwc_composition_strategy": "0",
                "ro.surface_flinger.set_idle_timer_ms": "2147483647",
                "ro.surface_flinger.set_touch_timer_ms": "2147483647",
                "debug.sf.high_fps_late_app_phase_offset_ns": "1000000",
                "debug.sf.high_fps_late_sf_phase_offset_ns": "-4000000",
                "debug.sf.high_fps_early_phase_offset_ns": "-4000000",
                "debug.sf.high_fps_early_gl_phase_offset_ns": "-4000000",
            },
            removes={
                "debug.sf.use_phase_offsets_as_durations",
                "debug.sf.late.sf.duration",
                "debug.sf.late.app.duration",
                "debug.sf.early.sf.duration",
                "debug.sf.early.app.duration",
                "debug.sf.earlyGl.sf.duration",
                "debug.sf.earlyGl.app.duration",
                "debug.sf.hwc.min.duration",
            },
        ),
        "system": update_prop_file(
            "system/system/build.prop",
            {
                "debug.sf.latch_unsignaled": "1",
            },
        ),
    }

    report = {
        "props": props_res,
        "libmisurfaceflinger": restore_misf_touch_timer(),
        "libdolphin": patch_libdolphin_retry(),
        "init_misf": tune_init_misf_cpuset(),
        "packager": update_packager_metadata(),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
