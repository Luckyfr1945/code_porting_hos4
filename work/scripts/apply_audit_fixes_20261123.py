#!/usr/bin/env python3
"""Apply 2026-11-23 ROM audit bug fixes & improvements (non-kernel userspace only)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

WORK = Path("/home/kiki/port-rom/work")
ROM = WORK / "port" / "ROM"
BACKUP = WORK / "backups" / "audit-fixes-20261123"
REPORT = WORK / "reports" / "audit-fixes-20261123.json"

EDIT_FILES = [
    "system_ext/etc/schedboost_config.xml",
    "system_ext/etc/permissions/vendor.qti.hardware.c2pa-V1-java.xml",
    "product/etc/removable_apk_info.xml",
    "vendor/etc/init/vendor.xiaomi.hardware.vibratorfeature@1.0-service.rc",
    "vendor/etc/init/init.munch.rc",
    "vendor/etc/init/vendor_flash_recovery.rc",
    "vendor/etc/init/vendor.qti.power.pasrmanager@1.0-service.rc",
    "vendor/etc/init/init.vendor.qti.spu@1.0-service.rc",
    "vendor/etc/init/android.hardware.drm@1.1-service.wfdhdcp.rc",
    "vendor/etc/init/wfdvndservice.rc",
    "vendor/etc/init/tloc_daemon.rc",
    "vendor/etc/init/hw/init.qcom.rc",
    "system_ext/etc/init/init.miui.ext.rc",
    "system/system/build.prop",
    "system_ext/etc/build.prop",
    "product/etc/build.prop",
    "vendor/build.prop",
    "product/etc/device_features/munch.xml",
]

REMOVE_FILES = [
    "product/etc/permissions/vendor.qti.hardware.data.connectionaidl-V1-java.xml",
    "product/etc/permissions/vendor.qti.hardware.data.connection-V1.0-java.xml",
    "product/etc/permissions/vendor.qti.hardware.data.connection-V1.1-java.xml",
    "system_ext/etc/init.offline.log.rc",
]

REMOVE_DIRS = [
    "product/etc/pipeline_infos",
]


def ensure_backups() -> None:
    """Back up every untouched target file/directory once before modifying ROM."""
    for rel in EDIT_FILES + REMOVE_FILES:
        src = ROM / rel
        dst = BACKUP / rel
        if not dst.exists():
            if not src.exists():
                raise FileNotFoundError(f"Missing target file to back up: {src}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
    for rel in REMOVE_DIRS:
        src = ROM / rel
        dst = BACKUP / rel
        if not dst.exists():
            if not src.exists():
                raise FileNotFoundError(f"Missing target dir to back up: {src}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(src, dst)


def read_backup_text(rel: str) -> tuple[str, str]:
    raw = (BACKUP / rel).read_bytes()
    eol = "\r\n" if b"\r\n" in raw else "\n"
    return raw.decode("utf-8").replace("\r\n", "\n"), eol


def write_rom_text(rel: str, text: str, eol: str) -> None:
    target = ROM / rel
    mode = (BACKUP / rel).stat().st_mode
    out = text if eol == "\n" else text.replace("\n", "\r\n")
    target.write_bytes(out.encode("utf-8"))
    target.chmod(mode & 0o7777)


def fix_schedboost() -> dict:
    rel = "system_ext/etc/schedboost_config.xml"
    txt, eol = read_backup_text(rel)

    c_max = txt.count("0x40804300")
    c_min = txt.count("0x40800300")
    c_gpu = txt.count('<param key="0x42804000">7</param>')
    assert c_max == 2, f"Expected 2 occurrences of 0x40804300, got {c_max}"
    assert c_min == 3, f"Expected 3 occurrences of 0x40800300, got {c_min}"
    assert c_gpu == 1, f"Expected 1 occurrence of GPU pwrlevel 7, got {c_gpu}"

    txt = txt.replace("0x40804300", "0x40804200")
    txt = txt.replace("0x40800300", "0x40800200")
    txt = txt.replace('<param key="0x42804000">7</param>', '<param key="0x42804000">4</param>')
    ET.fromstring(txt)
    write_rom_text(rel, txt, eol)
    return {
        "prime_max_cluster_3_to_2": c_max,
        "prime_min_cluster_3_to_2": c_min,
        "default_gpu_min_pwrlevel": "7 -> 4",
    }


def fix_xml_permissions_and_removable() -> dict:
    # 1. Fix XML version 2.0 -> 1.0 on c2pa permission
    c2pa_rel = "system_ext/etc/permissions/vendor.qti.hardware.c2pa-V1-java.xml"
    c2pa_txt, c2pa_eol = read_backup_text(c2pa_rel)
    old_decl = '<?xml version="2.0" encoding="utf-8"?>'
    new_decl = '<?xml version="1.0" encoding="utf-8"?>'
    assert c2pa_txt.count(old_decl) == 1, f"Expected XML 2.0 decl once in {c2pa_rel}"
    c2pa_txt = c2pa_txt.replace(old_decl, new_decl, 1)
    ET.fromstring(c2pa_txt)
    write_rom_text(c2pa_rel, c2pa_txt, c2pa_eol)

    # 2. Remove dead data.connection XMLs whose jars do not exist
    removed = []
    for rel in REMOVE_FILES[:3]:
        p = ROM / rel
        if p.exists():
            p.unlink()
        removed.append(rel)

    # 3. Clean stale com.xiaomi.logmaster / LogMaster_T entry from product/etc/removable_apk_info.xml
    rem_rel = "product/etc/removable_apk_info.xml"
    rem_txt, rem_eol = read_backup_text(rem_rel)
    old_pkg = "    <item>com.xiaomi.logmaster</item>\n"
    old_apk = "    <item>/product/data-app/LogMaster_T/LogMaster_T.apk</item>\n"
    assert rem_txt.count(old_pkg) == 1, f"Expected {old_pkg!r} once"
    assert rem_txt.count(old_apk) == 1, f"Expected {old_apk!r} once"
    rem_txt = rem_txt.replace(old_pkg, "", 1).replace(old_apk, "", 1)
    # Validate both arrays individually keep equal item count (5 each)
    arrays = ET.fromstring(f"<root>\n{rem_txt}\n</root>").findall("string-array")
    assert len(arrays) == 2 and len(arrays[0].findall("item")) == 5 and len(arrays[1].findall("item")) == 5
    write_rom_text(rem_rel, rem_txt, rem_eol)

    return {
        "c2pa_xml_version": "2.0 -> 1.0",
        "removed_dead_permission_xmls": removed,
        "removable_apk_info_items_remaining": 5,
    }


def add_disabled_to_service_block(txt: str, header: str, indent: str = "    ") -> str:
    """Insert disabled inside the named service block immediately after its header."""
    lines = txt.splitlines()
    trailing = "\n" if txt.endswith("\n") else ""
    out = []
    matched = 0
    i = 0
    while i < len(lines):
        if lines[i].strip() == header:
            matched += 1
            out.append(lines[i])
            j = i + 1
            block = []
            while j < len(lines) and (lines[j].startswith((" ", "\t")) or lines[j].strip() == ""):
                if lines[j].strip() == "" and j + 1 < len(lines) and not lines[j + 1].startswith((" ", "\t")):
                    break
                block.append(lines[j])
                j += 1
            if not any(b.strip() == "disabled" for b in block):
                out.append(f"{indent}disabled")
            out.extend(block)
            i = j
            continue
        out.append(lines[i])
        i += 1
    assert matched == 1, f"Expected header {header!r} once, found {matched}"
    return "\n".join(out) + trailing


def fix_init_services() -> dict:
    # Remove duplicate unimported system_ext/etc/init.offline.log.rc
    dup_rc = ROM / "system_ext/etc/init.offline.log.rc"
    if dup_rc.exists():
        dup_rc.unlink()

    disabled_services = []
    simple_specs = [
        ("vendor/etc/init/vendor.xiaomi.hardware.vibratorfeature@1.0-service.rc",
         "service vibratorfeature-hal-1-0 /vendor/bin/hw/vendor.xiaomi.hardware.vibratorfeature@1.0-service", "    "),
        ("vendor/etc/init/init.munch.rc",
         "service factory_err_check /system/bin/check_factory_err.sh", "    "),
        ("vendor/etc/init/vendor_flash_recovery.rc",
         "service vendor_flash_recovery /vendor/bin/install-recovery.sh", "    "),
        ("vendor/etc/init/vendor.qti.power.pasrmanager@1.0-service.rc",
         "service pasr-hal-1-0 /vendor/bin/hw/vendor.qti.power.pasrmanager@1.0-service", "    "),
        ("vendor/etc/init/android.hardware.drm@1.1-service.wfdhdcp.rc",
         "service wfdhdcphalservice /vendor/bin/wfdhdcphalservice", "    "),
        ("vendor/etc/init/wfdvndservice.rc",
         "service wfdvndservice /vendor/bin/wfdvndservice", "  "),
        ("vendor/etc/init/tloc_daemon.rc",
         "service vendor.tlocd /vendor/bin/tloc_daemon", "    "),
    ]
    for rel, hdr, indent in simple_specs:
        txt, eol = read_backup_text(rel)
        txt = add_disabled_to_service_block(txt, hdr, indent)
        write_rom_text(rel, txt, eol)
        disabled_services.append(f"{rel}: {hdr.split()[1]}")

    # spu@1.0-service.rc: comment out start spu_service + disable service
    spu_rel = "vendor/etc/init/init.vendor.qti.spu@1.0-service.rc"
    spu_txt, spu_eol = read_backup_text(spu_rel)
    assert spu_txt.count("    start spu_service") == 1
    spu_txt = spu_txt.replace("    start spu_service", "    # disabled (missing binary): start spu_service", 1)
    spu_txt = add_disabled_to_service_block(spu_txt, "service spu_service /vendor/bin/hw/vendor.qti.spu@1.0-service", "    ")
    write_rom_text(spu_rel, spu_txt, spu_eol)
    disabled_services.append(f"{spu_rel}: spu_service")

    # vendor/etc/init/hw/init.qcom.rc
    qcom_rel = "vendor/etc/init/hw/init.qcom.rc"
    qcom_txt, qcom_eol = read_backup_text(qcom_rel)
    for cmd in (
        "    exec u:r:vendor_qti_init_shell:s0 -- /vendor/bin/init.qti.can.sh",
        "    exec u:r:vendor_qti_init_shell:s0 -- /vendor/bin/init.xiaomi.early_boot.sh",
    ):
        assert qcom_txt.count(cmd) == 1, f"Expected {cmd!r} once in {qcom_rel}"
        qcom_txt = qcom_txt.replace(cmd, f"    # disabled (missing script): {cmd.strip()}", 1)
    qcom_txt = add_disabled_to_service_block(qcom_txt, "service ssgqmigd /vendor/bin/ssgqmigd", "    ")
    qcom_txt = add_disabled_to_service_block(qcom_txt, "service qvop-daemon /vendor/bin/qvop-daemon", "    ")
    write_rom_text(qcom_rel, qcom_txt, qcom_eol)
    disabled_services.extend([f"{qcom_rel}: ssgqmigd", f"{qcom_rel}: qvop-daemon", f"{qcom_rel}: init.qti.can.sh/early_boot.sh"])

    # system_ext/etc/init/init.miui.ext.rc
    miui_rel = "system_ext/etc/init/init.miui.ext.rc"
    miui_txt, miui_eol = read_backup_text(miui_rel)
    miui_txt = add_disabled_to_service_block(miui_txt, "service mqsasd /system_ext/xbin/mqsasd daemon", "    ")
    miui_txt = add_disabled_to_service_block(miui_txt, "service su_daemon /system/xbin/su --daemon", "    ")
    write_rom_text(miui_rel, miui_txt, miui_eol)
    disabled_services.extend([f"{miui_rel}: mqsasd", f"{miui_rel}: su_daemon"])

    return {
        "removed_duplicate_rc": "system_ext/etc/init.offline.log.rc",
        "disabled_missing_binary_services": disabled_services,
    }


def remove_donor_shader_cache() -> dict:
    p = ROM / "product/etc/pipeline_infos"
    b = BACKUP / "product/etc/pipeline_infos"
    files = [x for x in b.rglob("*") if x.is_file()]
    bytes_freed = sum(x.stat().st_size for x in files)
    if p.exists():
        shutil.rmtree(p)
    return {"removed_dir": "product/etc/pipeline_infos", "files_removed": len(files), "bytes_removed": bytes_freed}


def dedup_and_update_props(text: str, updates: dict[str, str], removals: list[str] | None = None) -> tuple[str, dict]:
    """Deduplicate keys (last wins for duplicates unless overridden) and apply updates/removals."""
    remove_set = set(removals or [])
    trailing = text.endswith("\n")
    raw_lines = text.splitlines()

    # Determine last occurrence line index of every key
    last_idx: dict[str, int] = {}
    first_val: dict[str, str] = {}
    dup_counts: dict[str, int] = {}
    for i, line in enumerate(raw_lines):
        s = line.strip()
        if "=" in line and not s.startswith("#"):
            k, v = line.split("=", 1)
            dup_counts[k] = dup_counts.get(k, 0) + 1
            if k not in first_val:
                first_val[k] = v
            last_idx[k] = i

    out_lines = []
    applied_updates = {}
    removed_dups = []
    removed_keys = []
    emitted = set()

    for i, line in enumerate(raw_lines):
        s = line.strip()
        if "=" in line and not s.startswith("#"):
            k, v = line.split("=", 1)
            if k in remove_set:
                removed_keys.append(f"{k}={v}")
                continue
            if i != last_idx[k]:
                removed_dups.append(f"{k}={v}")
                continue
            emitted.add(k)
            if k in updates:
                applied_updates[k] = f"{v} -> {updates[k]}"
                out_lines.append(f"{k}={updates[k]}")
            else:
                out_lines.append(line)
            continue
        out_lines.append(line)

    for k, new_v in updates.items():
        if k not in emitted:
            applied_updates[k] = f"added ({new_v})"
            out_lines.append(f"{k}={new_v}")

    # Assert zero remaining duplicate keys
    check_keys = set()
    for line in out_lines:
        s = line.strip()
        if "=" in line and not s.startswith("#"):
            k = line.split("=", 1)[0]
            assert k not in check_keys, f"Duplicate key survived: {k}"
            check_keys.add(k)

    out = "\n".join(out_lines) + ("\n" if trailing or out_lines else "")
    return out, {
        "updates": applied_updates,
        "removed_duplicates_count": len(removed_dups),
        "removed_keys": removed_keys,
    }


def fix_build_props() -> dict:
    specs = {
        "vendor/build.prop": (
            {
                "aaudio.mmap_policy": "2",
                "ro.surface_flinger.enable_frame_rate_override": "true",
                "dalvik.vm.heapstartsize": "16m",
                "dalvik.vm.heapminfree": "2m",
                "dalvik.vm.heapmaxfree": "16m",
            },
            [],
        ),
        "product/etc/build.prop": (
            {
                "ro.config.ringtone": "MiRemix.ogg",
                "ro.config.notification_sound": "Bubble.ogg",
                "dalvik.vm.heapmaxfree": "16m",
                "persist.sys.usap_pool_enabled": "true",
            },
            ["sys.sched_ext.support"],
        ),
        "system/system/build.prop": (
            {
                "dalvik.vm.usap_pool_enabled": "true",
            },
            [],
        ),
        "system_ext/etc/build.prop": (
            {
                "persist.vendor.dpm.feature": "1",
            },
            [],
        ),
    }
    res = {}
    for rel, (updates, removals) in specs.items():
        txt, eol = read_backup_text(rel)
        out, info = dedup_and_update_props(txt, updates, removals)
        write_rom_text(rel, out, eol)
        res[rel] = info
    return res


def fix_munch_xml() -> dict:
    rel = "product/etc/device_features/munch.xml"
    txt, eol = read_backup_text(rel)

    dup_face_block = (
        "    <!--These region support face unlock-->\n"
        '    <string-array name="support_face_unlock_region_global">\n'
        "        <item>ALL</item>\n"
        "    </string-array>\n"
    )
    assert txt.count(dup_face_block) == 2, f"Expected 2 support_face_unlock_region_global blocks, got {txt.count(dup_face_block)}"
    # Remove the second occurrence only
    first_idx = txt.index(dup_face_block)
    second_idx = txt.index(dup_face_block, first_idx + len(dup_face_block))
    txt = txt[:second_idx] + txt[second_idx + len(dup_face_block):]

    dup_fp_block = (
        "    <!-- is support fingerprint tap-->\n"
        '    <bool name="is_support_fingerprint_tap">true</bool>\n'
    )
    assert txt.count(dup_fp_block) == 2, f"Expected 2 is_support_fingerprint_tap blocks, got {txt.count(dup_fp_block)}"
    first_fp = txt.index(dup_fp_block)
    second_fp = txt.index(dup_fp_block, first_fp + len(dup_fp_block))
    txt = txt[:second_fp] + txt[second_fp + len(dup_fp_block):]

    dup_vgpaper = '    <bool name="remove_vgpaper">true</bool>\n'
    assert txt.count(dup_vgpaper) == 2, f"Expected 2 remove_vgpaper lines, got {txt.count(dup_vgpaper)}"
    first_vg = txt.index(dup_vgpaper)
    second_vg = txt.index(dup_vgpaper, first_vg + len(dup_vgpaper))
    txt = txt[:second_vg] + txt[second_vg + len(dup_vgpaper):]

    old_sun = '<integer name="threashold_sunlight_brightness">1000</integer>'
    new_sun = '<integer name="threashold_sunlight_brightness">500</integer>'
    assert txt.count(old_sun) == 1, f"Expected {old_sun!r} once"
    txt = txt.replace(old_sun, new_sun, 1)

    ET.fromstring(txt)
    write_rom_text(rel, txt, eol)
    return {
        "removed_duplicates": [
            "support_face_unlock_region_global",
            "is_support_fingerprint_tap",
            "remove_vgpaper",
        ],
        "threashold_sunlight_brightness": "1000 -> 500",
    }


def maybe_apply_selinux() -> dict:
    adb = subprocess.run(["adb", "devices"], capture_output=True, text=True)
    connected = any("d6c799dc" in line and "\tdevice" in line for line in adb.stdout.splitlines())
    if not connected:
        return {
            "status": "skipped_device_disconnected",
            "reason": "d6c799dc not connected on ADB; keeping .cil untouched so precompiled_sepolicy remains in sync",
            "deferred_rules": [
                "(dontaudit swapboost_native sysfs_memory (dir (search)))",
                "(dontaudit system_server vendor_wlan_logs_prop_ro (file (read open getattr map)))",
                "(dontaudit system_server vendor_default_prop (property_service (set)))",
                "(dontaudit bluetooth vendor_bluetooth_prop (property_service (set)))",
                "(dontaudit mediaserver vendor_turbosched_prop (file (read open getattr map)))",
            ],
        }
    cil = ROM / "system_ext/etc/selinux/system_ext_sepolicy.cil"
    cil_bak = BACKUP / "system_ext/etc/selinux/system_ext_sepolicy.cil"
    if not cil_bak.exists():
        cil_bak.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cil, cil_bak)
    raw = cil_bak.read_text(encoding="utf-8")
    start_tag = "; BEGIN_KIPROJECT_AUDIT_20261123"
    end_tag = "; END_KIPROJECT_AUDIT_20261123"
    block = "\n".join([
        start_tag,
        "(dontaudit swapboost_native sysfs_memory (dir (search)))",
        "(dontaudit system_server vendor_wlan_logs_prop_ro (file (read open getattr map)))",
        "(dontaudit system_server vendor_default_prop (property_service (set)))",
        "(dontaudit bluetooth vendor_bluetooth_prop (property_service (set)))",
        "(dontaudit mediaserver vendor_turbosched_prop (file (read open getattr map)))",
        end_tag,
    ])
    if start_tag in raw:
        pre, _, rest = raw.partition(start_tag)
        _, _, post = rest.partition(end_tag)
        raw = (pre.rstrip() + "\n" + post.lstrip()).strip() + "\n"
    cil.write_text(raw.rstrip() + "\n\n" + block + "\n", encoding="utf-8")
    subprocess.run(["python3", str(WORK / "scripts/build_precompiled_sepolicy.py")], check=True)
    return {"status": "applied_and_recompiled", "rules": 5}


def main() -> None:
    ensure_backups()
    report = {
        "schedboost": fix_schedboost(),
        "xml_and_permissions": fix_xml_permissions_and_removable(),
        "init_services": fix_init_services(),
        "shader_cache": remove_donor_shader_cache(),
        "build_props": fix_build_props(),
        "munch_xml": fix_munch_xml(),
        "selinux": maybe_apply_selinux(),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
