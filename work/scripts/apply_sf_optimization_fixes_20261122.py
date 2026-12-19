#!/usr/bin/env python3
"""
Apply KiProject HyperOS 4 (POCO F4 / munch) SurfaceFlinger & Display Scheduling Fixes (2026-11-22):
1. Fix Backpressure + Latch Buffer Stuffing:
   - product/etc/build.prop: debug.sf.disable_backpressure=0 (matches its own comment)
   - product/vendor/system build.prop: debug.sf.latch_unsignaled=0 (uses AutoSingleLayer default)
   - vendor/build.prop: debug.sf.predict_hwc_composition_strategy=1
2. Switch legacy PhaseOffsets -> modern WorkDuration VSync pipeline (60/90/120 Hz):
   - Remove legacy debug.sf.high_fps_*_phase_offset_ns props from vendor/build.prop
     (mandatory: WorkDuration::__android_log_assert aborts SF if any phase_offset_ns remains set)
   - Enable debug.sf.use_phase_offsets_as_durations=1 with 60/90/120 Hz tuned durations
     (late 5.5/10.5ms, early 6.5/9.5ms, earlyGl 7.5/8.5ms, hwc.min 0ns)
3. Fix CPU scheduling, cgroups, affinity, core_ctl & game FPS cap:
   - system/system/etc/init/hw/init.rc: raise /dev/cpuctl/display/cpu.shares 1024 -> 4096
   - system/system/etc/init/surfaceflinger.rc: replace dead mi_mem_engine/metis writes with /dev/cpuset/misf/tasks
   - vendor/etc/init/vendor.qti.hardware.display.composer-service.rc: move HWC to /dev/cpuset/misf/tasks & /dev/cpuctl/display/tasks
   - system/system/etc/task_profiles.json: move SFMainPolicy & SFRenderEnginePolicy from system-background (0-3) -> misf (4-7)
   - product/etc/build.prop: expand ro.miui.affinity.sfui/sfre/sfuireset -> 4-7 (allow Prime core 7)
   - vendor/bin/init.qcom.post_boot.sh (kona): cpu4/core_ctl/min_cpus 2 -> 3, cpu7 busy_up/down 60/30 -> 45/20
   - system/system/build.prop: ro.surface_flinger.game_default_frame_rate_override 60 -> 120 (match reference)
   - system_ext/etc/build.prop: log.tag.SurfaceFlinger=I (silence per-frame D makePassBlurBetterDownShader spam)
4. Cap MIUI runtime TouchTimer override in system_ext/lib64/libmisurfaceflinger.so:
   - In MiSurfaceFlingerImpl::updateScene (0x564b4, scene 0x3e5): clamp requested timer to min(val, 1000)
     so ro.surface_flinger.set_touch_timer_ms=1000 is not inflated to 3000 ms after unlock.

Note: Does not touch any SELinux .cil file so vendor/etc/selinux/precompiled_sepolicy stays in sync offline.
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
BACKUP = WORK / "backups/sf-optimization-20261122"
REPORT = WORK / "reports/sf-optimization-20261122.json"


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
    insert_before_key: tuple[str, list[str]] | None = None,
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
    if missing:
        if insert_before_key is not None and out and out[-1].strip() == insert_before_key[0]:
            pass
        out.extend(f"{k}={updates[k]}" for k in missing)

    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return {"updated": updates, "removed": removed_list}


def patch_misf_touch_timer() -> str:
    rel = "system_ext/lib64/libmisurfaceflinger.so"
    backup_once(rel)
    path = ROM / rel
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
        0xB98002A8,  # 564b4: ldrsw x8, [x21]
        0xD2807D0A,  # 564b8: mov x10, #1000
        0xEB0A011F,  # 564bc: cmp x8, x10
        0x9A88C148,  # 564c0: csel x8, x10, x8, gt  (cap TouchTimer at <= 1000 ms)
        0xB90D2668,  # 564c4: str w8, [x19, #0xd24]
        0xF942C269,  # 564c8: ldr x9, [x19, #0x580]
        0xF951A529,  # 564cc: ldr x9, [x9, #0x2348]
        0x913C2129,  # 564d0: add x9, x9, #0xf08
        0xC89FFD28,  # 564d4: stlr x8, [x9]
        0x140000A2,  # 564d8: b 0x56760 (epilogue after LOGD)
        0xD503201F,  # 564dc: nop
        0xD503201F,  # 564e0: nop
    )
    patch_bytes = b"".join(struct.pack("<I", w) for w in patch_words)

    data = bytearray(path.read_bytes())
    cur = bytes(data[off : off + len(orig_bytes)])
    if cur == patch_bytes:
        return f"already patched ({hashlib.sha256(data).hexdigest()[:16]}...)"
    assert cur == orig_bytes, f"Unexpected bytes at {off:#x}: {cur.hex()}"
    data[off : off + len(patch_bytes)] = patch_bytes
    path.write_bytes(data)
    return f"patched {rel} ({hashlib.sha256(data).hexdigest()[:16]}...)"


def patch_init_files_and_profiles() -> dict:
    res = {}

    # 1. system/system/etc/init/hw/init.rc -> /dev/cpuctl/display/cpu.shares 4096
    rel_init = "system/system/etc/init/hw/init.rc"
    backup_once(rel_init)
    init_p = ROM / rel_init
    init_txt = init_p.read_text(encoding="utf-8")
    target = "    chmod 0664 /dev/cpuctl/display/cgroup.procs\n"
    addition = "    write /dev/cpuctl/display/cpu.shares 4096\n"
    if addition in init_txt:
        res["init_rc"] = "display cpu.shares=4096 already present"
    else:
        assert init_txt.count(target) == 1, "display cgroup block not unique in init.rc"
        init_p.write_text(init_txt.replace(target, target + addition, 1), encoding="utf-8")
        res["init_rc"] = "added write /dev/cpuctl/display/cpu.shares 4096"

    # 2. system/system/etc/init/surfaceflinger.rc -> replace nonexistent metis/mi_mem_engine with /dev/cpuset/misf/tasks
    rel_sf_rc = "system/system/etc/init/surfaceflinger.rc"
    backup_once(rel_sf_rc)
    sf_p = ROM / rel_sf_rc
    sf_txt = sf_p.read_text(encoding="utf-8")
    old_wp = "    writepid /proc/mi_mem_engine/sf_pid /sys/module/metis/parameters/common_persist_vip_task"
    new_wp = "    writepid /dev/cpuset/misf/tasks"
    if new_wp in sf_txt and old_wp not in sf_txt:
        res["surfaceflinger_rc"] = "already updated writepid -> /dev/cpuset/misf/tasks"
    else:
        assert old_wp in sf_txt, "old writepid line not found in surfaceflinger.rc"
        sf_p.write_text(sf_txt.replace(old_wp, new_wp, 1), encoding="utf-8")
        res["surfaceflinger_rc"] = "replaced dead metis/mi_mem_engine writepid with /dev/cpuset/misf/tasks"

    # 3. vendor/etc/init/vendor.qti.hardware.display.composer-service.rc -> move to misf + display
    rel_hwc = "vendor/etc/init/vendor.qti.hardware.display.composer-service.rc"
    backup_once(rel_hwc)
    hwc_p = ROM / rel_hwc
    hwc_txt = hwc_p.read_text(encoding="utf-8")
    old_hwc = "    writepid /dev/cpuset/foreground/tasks"
    new_hwc = "    writepid /dev/cpuset/misf/tasks /dev/cpuctl/display/tasks"
    if new_hwc in hwc_txt:
        res["composer_rc"] = "already using misf + display cgroups"
    else:
        assert old_hwc in hwc_txt, "old writepid line not found in composer-service.rc"
        hwc_p.write_text(hwc_txt.replace(old_hwc, new_hwc, 1), encoding="utf-8")
        res["composer_rc"] = "moved composer-service to /dev/cpuset/misf/tasks + /dev/cpuctl/display/tasks"

    # 4. system/system/etc/task_profiles.json -> SFMainPolicy & SFRenderEnginePolicy: system-background -> misf
    rel_tp = "system/system/etc/task_profiles.json"
    backup_once(rel_tp)
    tp_p = ROM / rel_tp
    tp_txt = tp_p.read_text(encoding="utf-8")
    pattern = re.compile(
        r'("Name": "SF(?:Main|RenderEngine)Policy",\s*"Actions": \[\s*\{\s*"Name": "JoinCgroup",\s*"Params":\s*\{\s*"Controller": "cpuset",\s*"Path": )"system-background"(\s*\})',
        re.MULTILINE,
    )
    matches = len(pattern.findall(tp_txt))
    if matches == 2:
        tp_p.write_text(pattern.sub(r'\1"misf"\2', tp_txt), encoding="utf-8")
        res["task_profiles"] = "updated SFMainPolicy & SFRenderEnginePolicy -> cpuset/misf"
    else:
        already = re.compile(r'"Name": "SF(?:Main|RenderEngine)Policy".*?"Path": "misf"', re.S)
        assert len(already.findall(tp_txt)) == 2, f"Unexpected SF policy match count in task_profiles.json: {matches}"
        res["task_profiles"] = "already set to cpuset/misf"

    # 5. vendor/bin/init.qcom.post_boot.sh (kona core_ctl tuning)
    rel_pb = "vendor/bin/init.qcom.post_boot.sh"
    backup_once(rel_pb)
    pb_p = ROM / rel_pb
    pb_txt = pb_p.read_text(encoding="utf-8")
    kona_hdr = (
        '\t"kona")\n'
        '\trev=`cat /sys/devices/soc0/revision`\n'
        '\tddr_type=`od -An -tx /proc/device-tree/memory/ddr_device_type`\n'
        '\tddr_type4="07"\n'
        '\tddr_type5="08"\n\n'
    )
    old_kona_ctl = (
        kona_hdr +
        '\t# Core control parameters for gold\n'
        '\techo 2 > /sys/devices/system/cpu/cpu4/core_ctl/min_cpus\n'
        '\techo 60 > /sys/devices/system/cpu/cpu4/core_ctl/busy_up_thres\n'
        '\techo 30 > /sys/devices/system/cpu/cpu4/core_ctl/busy_down_thres\n'
        '\techo 100 > /sys/devices/system/cpu/cpu4/core_ctl/offline_delay_ms\n'
        '\techo 3 > /sys/devices/system/cpu/cpu4/core_ctl/task_thres\n\n'
        '\t# Core control parameters for gold+\n'
        '\techo 0 > /sys/devices/system/cpu/cpu7/core_ctl/min_cpus\n'
        '\techo 60 > /sys/devices/system/cpu/cpu7/core_ctl/busy_up_thres\n'
        '\techo 30 > /sys/devices/system/cpu/cpu7/core_ctl/busy_down_thres'
    )
    new_kona_ctl = (
        kona_hdr +
        '\t# Core control parameters for gold (keep all 3 Gold cores ready for SF/RenderEngine)\n'
        '\techo 3 > /sys/devices/system/cpu/cpu4/core_ctl/min_cpus\n'
        '\techo 50 > /sys/devices/system/cpu/cpu4/core_ctl/busy_up_thres\n'
        '\techo 25 > /sys/devices/system/cpu/cpu4/core_ctl/busy_down_thres\n'
        '\techo 100 > /sys/devices/system/cpu/cpu4/core_ctl/offline_delay_ms\n'
        '\techo 3 > /sys/devices/system/cpu/cpu4/core_ctl/task_thres\n\n'
        '\t# Core control parameters for gold+\n'
        '\techo 0 > /sys/devices/system/cpu/cpu7/core_ctl/min_cpus\n'
        '\techo 45 > /sys/devices/system/cpu/cpu7/core_ctl/busy_up_thres\n'
        '\techo 20 > /sys/devices/system/cpu/cpu7/core_ctl/busy_down_thres'
    )
    if new_kona_ctl in pb_txt:
        res["post_boot_kona_core_ctl"] = "already tuned"
    else:
        assert pb_txt.count(old_kona_ctl) == 1, "kona core_ctl block not found cleanly"
        pb_p.write_text(pb_txt.replace(old_kona_ctl, new_kona_ctl, 1), encoding="utf-8")
        res["post_boot_kona_core_ctl"] = "tuned kona core_ctl (cpu4 min_cpus=3, cpu7 45/20)"

    return res


def update_packager_metadata() -> str:
    pkg_py = WORK / "scripts/package_hongkong_release.py"
    txt = pkg_py.read_text(encoding="utf-8")
    txt = re.sub(r'^REVISION = ".*"$', 'REVISION = "20261122-HONGKONG-F4-SF-OPT"', txt, flags=re.M)
    lim_line = (
        '            "SurfaceFlinger optimized for SM8250 (munch): backpressure active (disable_backpressure=0, latch_unsignaled=0 AutoSingleLayer, predict_hwc_composition_strategy=1), modern WorkDuration VSync timing for 60/90/120Hz (late 5.5/10.5ms, early 6.5/9.5ms, earlyGl 7.5/8.5ms), display cpu.shares raised to 4096, SurfaceFlinger & HWC composer pinned to /dev/cpuset/misf (4-7) with all 3 Gold cores active and Prime core 7 allowed, MIUI 3000ms TouchTimer capped to <=1000ms in libmisurfaceflinger, game_default_frame_rate_override restored to 120, and per-frame blur debug log spam silenced.",'
    )
    if "modern WorkDuration VSync timing" not in txt:
        txt = txt.replace(
            '        ],\n    }',
            f'{lim_line}\n        ],\n    }}',
            1,
        )
    readme_line = (
        '        "- Optimasi SurfaceFlinger penuh: backpressure aktif + AutoSingleLayer, prediksi strategi HWC aktif, pipeline VSync WorkDuration (60/90/120Hz), display cpu.shares 4096 + cpuset misf (4-7) untuk SF & HWC, semua 3 Gold core aktif (core 7 bantu burst), cap TouchTimer 3000ms -> 1000ms, game default FPS 120, dan log spam blur dibungkam.\\n"\n'
    )
    if "Optimasi SurfaceFlinger penuh" not in txt:
        target_cf = '        "Cara Flash:\\n"'
        assert target_cf in txt, "Cara Flash anchor not found in package_hongkong_release.py"
        txt = txt.replace(target_cf, f'{readme_line}        "\\n"\n{target_cf}', 1)
    pkg_py.write_text(txt, encoding="utf-8")
    return "updated package_hongkong_release.py"


def main() -> None:
    BACKUP.mkdir(parents=True, exist_ok=True)
    props_res = {
        "product": update_prop_file(
            "product/etc/build.prop",
            {
                "debug.sf.disable_backpressure": "0",
                "ro.miui.affinity.sfui": "4-7",
                "ro.miui.affinity.sfre": "4-7",
                "ro.miui.affinity.sfuireset": "4-7",
            },
        ),
        "vendor": update_prop_file(
            "vendor/build.prop",
            {
                "debug.sf.latch_unsignaled": "0",
                "debug.sf.predict_hwc_composition_strategy": "1",
                "debug.sf.use_phase_offsets_as_durations": "1",
                "debug.sf.late.sf.duration": "5500000",
                "debug.sf.late.app.duration": "10500000",
                "debug.sf.early.sf.duration": "6500000",
                "debug.sf.early.app.duration": "9500000",
                "debug.sf.earlyGl.sf.duration": "7500000",
                "debug.sf.earlyGl.app.duration": "8500000",
                "debug.sf.hwc.min.duration": "0",
            },
            removes={
                "debug.sf.high_fps_late_app_phase_offset_ns",
                "debug.sf.high_fps_late_sf_phase_offset_ns",
                "debug.sf.high_fps_early_phase_offset_ns",
                "debug.sf.high_fps_early_gl_phase_offset_ns",
            },
        ),
        "system": update_prop_file(
            "system/system/build.prop",
            {
                "debug.sf.latch_unsignaled": "0",
                "ro.surface_flinger.game_default_frame_rate_override": "120",
            },
        ),
        "system_ext": update_prop_file(
            "system_ext/etc/build.prop",
            {
                "log.tag.SurfaceFlinger": "I",
            },
        ),
    }
    misf_res = patch_misf_touch_timer()
    init_res = patch_init_files_and_profiles()
    pkg_res = update_packager_metadata()

    report = {
        "revision": "20261122-HONGKONG-F4-SF-OPT",
        "props": props_res,
        "libmisurfaceflinger": misf_res,
        "init_and_profiles": init_res,
        "packager": pkg_res,
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
