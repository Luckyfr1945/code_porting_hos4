#!/usr/bin/env python3
"""Apply Option 1 HyperOS 4 blur props and ROM-side anti-heat optimizations (no kernel edits)."""

from pathlib import Path
import re
import shutil
import xml.etree.ElementTree as ET

ROOT = Path("/home/kiki/port-rom/work")
ROM = ROOT / "port/ROM"
BACKUP = ROOT / "backups/rom-blur-thermal-20261129"

BEGIN_MARKER = "# begin ki-rom-blur-thermal-20261129"
END_MARKER = "# end ki-rom-blur-thermal-20261129"


def backup_once(rel: str) -> Path:
    src = ROM / rel
    dst = BACKUP / rel
    if not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return src


def strip_managed_block(text: str) -> str:
    pattern = re.compile(rf"\n?{re.escape(BEGIN_MARKER)}.*?{re.escape(END_MARKER)}\n?", re.DOTALL)
    return pattern.sub("\n", text).rstrip("\n") + "\n"


def upsert_prop_in_place(text: str, key: str, value: str) -> str:
    # Replace active assignments to avoid duplicating keys across partitions/files.
    pat = re.compile(rf"(?m)^{re.escape(key)}=.*$")
    assert pat.search(text), f"Expected existing property {key} not found"
    return pat.sub(f"{key}={value}", text)


def append_managed_block(text: str, props: list[tuple[str, str]], header_comment: str) -> str:
    text = strip_managed_block(text)
    for k, _ in props:
        # Remove any stray active line matching k before appending to managed block.
        text = re.sub(rf"(?m)^{re.escape(k)}=.*\n?", "", text)
    block = [BEGIN_MARKER, f"# {header_comment}", *(f"{k}={v}" for k, v in props), END_MARKER]
    return text.rstrip("\n") + "\n\n" + "\n".join(block) + "\n"


def patch_system_build_prop() -> dict:
    p = backup_once("system/system/build.prop")
    txt = p.read_text(encoding="utf-8")
    txt = txt.replace("# Disable blur on app launch\nro.launcher.blur.appLaunch=0",
                      "# Enable blur on app launch (HyperOS 4 Option 1 visual)\nro.launcher.blur.appLaunch=1")
    txt = upsert_prop_in_place(txt, "ro.launcher.blur.appLaunch", "1")
    txt = upsert_prop_in_place(txt, "persist.vendor.ssr.enable_ramdumps", "0")
    p.write_text(txt, encoding="utf-8")
    return {"appLaunch": "1", "ssr_ramdumps": "0"}


def patch_product_build_prop() -> dict:
    p = backup_once("product/etc/build.prop")
    txt = p.read_text(encoding="utf-8")
    txt = upsert_prop_in_place(txt, "persist.sys.powmillet.enable", "false")
    managed = [
        ("persist.sys.background_blur_supported", "true"),
        ("persist.sys.background_blur_supported_overlay", "true"),
        ("persist.sys.advanced_visual_release", "4"),
        ("persist.sys.background_blur_status_default", "true"),
        ("persist.sys.bionic_material_supported", "true"),
        ("persist.sys.greeze.motion_detector", "false"),
        ("persist.sys.perfdebug.monitor.enable", "0"),
        ("persist.sys.debug.app.mtbf_test", "false"),
    ]
    txt = append_managed_block(txt, managed, "Option 1 Blur/Bionic Glass + Greeze/Debug power cleanup")
    p.write_text(txt, encoding="utf-8")
    return dict(managed)


def patch_system_ext_build_prop() -> dict:
    p = backup_once("system_ext/etc/build.prop")
    txt = p.read_text(encoding="utf-8")
    managed = [
        ("log.tag.SatelliteController", "I"),
        ("log.tag.SlotStrategyCore", "I"),
        ("log.tag.SlotStrategyService", "I"),
        ("log.tag.PerfShielderService", "W"),
        ("log.tag.MiEvent", "W"),
        ("log.tag.MiSightJni", "S"),
        ("persist.log.tag.misight", "W"),
        ("log.tag.CCodec", "W"),
        ("log.tag.CCodecConfig", "W"),
        ("log.tag.CCodecBufferChannel", "W"),
        ("log.tag.CCodecBuffers", "W"),
        ("log.tag.MediaCodec", "W"),
        ("log.tag.sensors-hal", "W"),
        ("log.tag.QC2GrallocBuffer", "W"),
    ]
    txt = append_managed_block(txt, managed, "Silence high-rate telephony/codec/sensor/MiSight logcat spam")
    p.write_text(txt, encoding="utf-8")
    return {"silenced_tags": len(managed)}


def patch_vendor_build_prop() -> dict:
    p = backup_once("vendor/build.prop")
    txt = p.read_text(encoding="utf-8")
    txt = upsert_prop_in_place(txt, "persist.vendor.ssr.enable_ramdumps", "0")
    txt = upsert_prop_in_place(txt, "debug.sensors.diag_buffer_log", "false")
    txt = upsert_prop_in_place(txt, "persist.sys.powmillet.enable", "false")
    managed = [
        ("vendor.qc2.log.msg", "0"),
    ]
    txt = append_managed_block(txt, managed, "Reduce Qualcomm C2 verbose message logging")
    p.write_text(txt, encoding="utf-8")
    return {"ssr_ramdumps": "0", "diag_buffer_log": "false", "powmillet": "false", "qc2_log_msg": "0"}


def patch_post_boot_sh() -> dict:
    p = backup_once("vendor/bin/init.qcom.post_boot.sh")
    txt = p.read_text(encoding="utf-8")
    old_block = (
        "\t# Core control parameters for gold (keep all 3 Gold cores ready for SF/RenderEngine)\n"
        "\techo 3 > /sys/devices/system/cpu/cpu4/core_ctl/min_cpus\n"
        "\techo 50 > /sys/devices/system/cpu/cpu4/core_ctl/busy_up_thres\n"
        "\techo 25 > /sys/devices/system/cpu/cpu4/core_ctl/busy_down_thres\n"
        "\techo 100 > /sys/devices/system/cpu/cpu4/core_ctl/offline_delay_ms\n"
        "\techo 3 > /sys/devices/system/cpu/cpu4/core_ctl/task_thres\n\n"
        "\t# Core control parameters for gold+\n"
        "\techo 0 > /sys/devices/system/cpu/cpu7/core_ctl/min_cpus\n"
        "\techo 45 > /sys/devices/system/cpu/cpu7/core_ctl/busy_up_thres\n"
        "\techo 20 > /sys/devices/system/cpu/cpu7/core_ctl/busy_down_thres"
    )
    new_block = (
        "\t# Core control parameters for gold (balanced: keep 2 Gold cores ready, allow 3rd Gold core to idle)\n"
        "\techo 2 > /sys/devices/system/cpu/cpu4/core_ctl/min_cpus\n"
        "\techo 60 > /sys/devices/system/cpu/cpu4/core_ctl/busy_up_thres\n"
        "\techo 30 > /sys/devices/system/cpu/cpu4/core_ctl/busy_down_thres\n"
        "\techo 100 > /sys/devices/system/cpu/cpu4/core_ctl/offline_delay_ms\n"
        "\techo 3 > /sys/devices/system/cpu/cpu4/core_ctl/task_thres\n\n"
        "\t# Core control parameters for gold+\n"
        "\techo 0 > /sys/devices/system/cpu/cpu7/core_ctl/min_cpus\n"
        "\techo 60 > /sys/devices/system/cpu/cpu7/core_ctl/busy_up_thres\n"
        "\techo 30 > /sys/devices/system/cpu/cpu7/core_ctl/busy_down_thres"
    )
    if new_block not in txt:
        assert old_block in txt, "Expected kona core_ctl block not found in init.qcom.post_boot.sh"
        txt = txt.replace(old_block, new_block, 1)
        p.write_text(txt, encoding="utf-8")
    return {"cpu4_min_cpus": 2, "cpu4_thres": "60/30", "cpu7_thres": "60/30"}


def patch_perfboostsconfig_xml() -> dict:
    p = backup_once("vendor/etc/perf/perfboostsconfig.xml")
    txt = p.read_text(encoding="utf-8")

    # Drop GPU min_pwrlevel floor (, 0x42804000, 3) only on routine Prefling (0x1080 Type=4)
    # and Drag (0x1087 Type=1) configs; keep 0x42804000, 2 on app launch/resume configs.
    config_pat = re.compile(
        r'(<Config\s+Id="(?:0x00001080"\s+Type="4"|0x00001087"\s+Type="1")[^>]*?Resources="[^"]*?)'
        r',\s*0x42804000,\s*3'
        r'("[^>]*/?>)',
        re.DOTALL,
    )
    already_pat = re.compile(r'Id="(?:0x00001080"\s+Type="4"|0x00001087"\s+Type="1")')
    new_txt, removed = config_pat.subn(r"\1\2", txt)
    if removed:
        p.write_text(new_txt, encoding="utf-8")
        txt = new_txt

    ET.fromstring(txt)
    assert len(already_pat.findall(txt)) == 8
    remaining_scroll_gpu = re.findall(
        r'<Config\s+Id="(?:0x00001080"\s+Type="4"|0x00001087"\s+Type="1")[^>]*0x42804000[^>]*>',
        txt,
        re.DOTALL,
    )
    assert not remaining_scroll_gpu, f"Unexpected GPU floor remaining on scroll/drag: {remaining_scroll_gpu}"
    launch_gpu = len(re.findall(r'0x42804000,\s*2', txt))
    assert launch_gpu == 4, f"Expected 4 launch GPU floor configs preserved, got {launch_gpu}"
    return {"scroll_drag_gpu_floor_removed": removed, "launch_gpu_floor_preserved": launch_gpu}


def main() -> None:
    BACKUP.mkdir(parents=True, exist_ok=True)
    results = {
        "system": patch_system_build_prop(),
        "product": patch_product_build_prop(),
        "system_ext": patch_system_ext_build_prop(),
        "vendor_prop": patch_vendor_build_prop(),
        "post_boot": patch_post_boot_sh(),
        "perfboostsconfig": patch_perfboostsconfig_xml(),
    }
    for k, v in results.items():
        print(f"[OK] {k}: {v}")


if __name__ == "__main__":
    main()
