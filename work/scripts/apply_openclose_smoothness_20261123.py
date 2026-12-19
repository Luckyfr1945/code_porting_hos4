#!/usr/bin/env python3
"""Apply non-kernel userspace app open/close smoothness optimizations for HyperOS 4 (munch)."""

from __future__ import annotations

import json
import re
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

ROM = Path("/home/kiki/port-rom/work/port/ROM")
BACKUP = Path("/home/kiki/port-rom/work/backups/openclose-smoothness-20261123")
REPORT = Path("/home/kiki/port-rom/work/reports/openclose-smoothness-20261123.json")

TARGET_FILES = [
    "vendor/bin/init.qcom.post_boot.sh",
    "system_ext/etc/perfinit.conf",
    "vendor/etc/init/vendor.xiaomi.hardware.mimd@1.0-service.rc",
    "system/system/etc/init/hw/init.rc",
    "vendor/etc/perf/perfboostsconfig.xml",
    "product/etc/build.prop",
    "system_ext/etc/build.prop",
    "vendor/build.prop",
]


def ensure_backups() -> None:
    """Back up each untouched target file once before applying edits."""
    for rel in TARGET_FILES:
        src = ROM / rel
        dst = BACKUP / rel
        if not src.exists():
            raise FileNotFoundError(f"Missing target file: {src}")
        if not dst.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)


def read_backup_text(rel: str) -> tuple[str, str]:
    """Read backup text while detecting original line ending style."""
    raw = (BACKUP / rel).read_bytes()
    eol = "\r\n" if b"\r\n" in raw else "\n"
    text = raw.decode("utf-8").replace("\r\n", "\n")
    return text, eol


def write_rom_text(rel: str, text: str, eol: str) -> None:
    """Write text back to ROM preserving original line endings and file mode."""
    target = ROM / rel
    mode = (BACKUP / rel).stat().st_mode
    out = text if eol == "\n" else text.replace("\n", "\r\n")
    target.write_bytes(out.encode("utf-8"))
    target.chmod(mode & 0o7777)


def update_props(text: str, set_props: dict[str, str], remove_keys: list[str] | None = None) -> tuple[str, dict]:
    """Update or append key=value lines and optionally drop obsolete keys."""
    remove_set = set(remove_keys or [])
    trailing_nl = text.endswith("\n")
    lines = text.splitlines()
    found: set[str] = set()
    updated_lines: list[str] = []
    changes: dict[str, str] = {}

    for line in lines:
        stripped = line.strip()
        if "=" in line and not stripped.startswith("#"):
            k, v = line.split("=", 1)
            if k in remove_set:
                changes[f"-{k}"] = v
                continue
            if k in set_props:
                if k in found:
                    changes[f"dedup:{k}"] = v
                    continue
                found.add(k)
                new_v = set_props[k]
                if v != new_v:
                    changes[k] = f"{v} -> {new_v}"
                else:
                    changes[k] = f"unchanged ({new_v})"
                updated_lines.append(f"{k}={new_v}")
                continue
        updated_lines.append(line)

    for k, v in set_props.items():
        if k not in found:
            updated_lines.append(f"{k}={v}")
            changes[k] = f"added ({v})"

    out = "\n".join(updated_lines) + ("\n" if trailing_nl or updated_lines else "")
    return out, changes


def patch_post_boot() -> dict:
    rel = "vendor/bin/init.qcom.post_boot.sh"
    txt, eol = read_backup_text(rel)
    old_line = "        echo zstd > /sys/block/zram0/comp_algorithm 2>/dev/null || echo lz4 > /sys/block/zram0/comp_algorithm"
    new_line = "        echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null"
    assert txt.count(old_line) == 1, f"Expected exact zstd line once in {rel}"
    write_rom_text(rel, txt.replace(old_line, new_line, 1), eol)
    return {"zram_comp_algorithm": "zstd -> lz4"}


def patch_perfinit() -> dict:
    rel = "system_ext/etc/perfinit.conf"
    txt, eol = read_backup_text(rel)
    cfg = json.loads(txt)
    common = cfg["common"]
    old_sw = common["global_swappiness"]
    old_ss = common["swappiness_on_start"]
    old_rl = common["reclaim_on_launcher"]
    old_sl = common["swappiness_on_launcher"]
    old_algo = common["comp_algo"]
    common["global_swappiness"] = 60
    common["swappiness_on_start"] = {"def": 60}
    common["reclaim_on_launcher"] = {"def": 0}
    common["swappiness_on_launcher"] = {"def": 60}
    common["comp_algo"] = "lz4"
    rendered = json.dumps(cfg, indent=4, ensure_ascii=False) + "\n"
    json.loads(rendered)
    write_rom_text(rel, rendered, eol)
    return {
        "global_swappiness": f"{old_sw} -> 60",
        "swappiness_on_start": f"{old_ss} -> {{'def': 60}}",
        "reclaim_on_launcher": f"{old_rl} -> {{'def': 0}}",
        "swappiness_on_launcher": f"{old_sl} -> {{'def': 60}}",
        "comp_algo": f"{old_algo} -> lz4",
    }


def patch_mimd_rc() -> dict:
    rel = "vendor/etc/init/vendor.xiaomi.hardware.mimd@1.0-service.rc"
    txt, eol = read_backup_text(rel)
    replacements = [
        ("write /dev/memcg/mimd/critical0/memory.swappiness 100", "write /dev/memcg/mimd/critical0/memory.swappiness 10"),
        ("write /dev/memcg/mimd/critical1/memory.swappiness 100", "write /dev/memcg/mimd/critical1/memory.swappiness 20"),
        ("write /dev/memcg/mimd/critical2/memory.swappiness 100", "write /dev/memcg/mimd/critical2/memory.swappiness 10"),
    ]
    for old_s, new_s in replacements:
        assert txt.count(old_s) == 1, f"Expected '{old_s}' once in {rel}"
        txt = txt.replace(old_s, new_s, 1)
    write_rom_text(rel, txt, eol)
    return {"critical0": "100 -> 10", "critical1": "100 -> 20", "critical2": "100 -> 10"}


def patch_init_rc() -> dict:
    rel = "system/system/etc/init/hw/init.rc"
    txt, eol = read_backup_text(rel)
    old_block = (
        "    mkdir /dev/cpuctl/display\n"
        "    chown system system /dev/cpuctl/display\n"
        "    chown system system /dev/cpuctl/display/tasks\n"
        "    chown system system /dev/cpuctl/display/cgroup.procs\n"
        "    chmod 0664 /dev/cpuctl/display/tasks\n"
        "    chmod 0664 /dev/cpuctl/display/cgroup.procs\n"
        "    write /dev/cpuctl/display/cpu.shares 4096"
    )
    new_block = old_block.replace("cpu.shares 4096", "cpu.shares 6144")
    assert txt.count(old_block) == 1, f"Expected display cgroup block once in {rel}"
    write_rom_text(rel, txt.replace(old_block, new_block, 1), eol)
    return {"display_cpu_shares": "4096 -> 6144"}


def patch_perfboosts() -> dict:
    rel = "vendor/etc/perf/perfboostsconfig.xml"
    txt, eol = read_backup_text(rel)

    rules = [
        (
            "0x00001081_type1",
            r'(<Config\s+Id="0x00001081"\s+Type="1"[^>]*?Resources="[^"]+)(")',
            ", 0x42804000, 2",
            1,
        ),
        (
            "0x00001082_type1",
            r'(<Config\s+Id="0x00001082"\s+Type="1"[^>]*?Resources="[^"]+)(")',
            ", 0x42804000, 2",
            1,
        ),
        (
            "0x00001082_type2",
            r'(<Config\s+Id="0x00001082"\s+Type="2"[^>]*?Resources="[^"]+)(")',
            ", 0x42804000, 2",
            1,
        ),
        (
            "0x00001083",
            r'(<Config\s+Id="0x00001083"[^>]*?Resources="[^"]+)(")',
            ", 0x42804000, 2, 0x4281C000, 400",
            1,
        ),
        (
            "0x00001080_type4",
            r'(<Config\s+Id="0x00001080"\s+Type="4"[^>]*?Resources="[^"]+)(")',
            ", 0x42804000, 3",
            4,
        ),
        (
            "0x00001087_type1",
            r'(<Config\s+Id="0x00001087"\s+Type="1"[^>]*?Resources="[^"]+)(")',
            ", 0x42804000, 3",
            4,
        ),
    ]

    applied: dict[str, int] = {}
    for name, pattern, append_str, expected_count in rules:
        txt, count = re.subn(pattern, lambda m: f"{m.group(1)}{append_str}{m.group(2)}", txt)
        assert count == expected_count, f"{name}: expected {expected_count} matches, got {count}"
        applied[name] = count

    root = ET.fromstring(txt)
    for cfg in root.findall(".//Config"):
        res = (cfg.attrib.get("Resources") or "").strip()
        if not res:
            continue
        vals = [int(tok.strip(), 0) for tok in res.split(",")]
        assert len(vals) % 2 == 0 and len(vals) <= 64, (
            f"Invalid Resources length ({len(vals)}) on Id={cfg.attrib.get('Id')} Type={cfg.attrib.get('Type')}"
        )

    write_rom_text(rel, txt, eol)
    return {"configs_updated": applied}


def main() -> None:
    ensure_backups()
    report: dict[str, object] = {}
    report["post_boot"] = patch_post_boot()
    report["perfinit"] = patch_perfinit()
    report["mimd_rc"] = patch_mimd_rc()
    report["init_rc"] = patch_init_rc()
    report["perfboostsconfig"] = patch_perfboosts()

    product_txt, product_eol = read_backup_text("product/etc/build.prop")
    product_out, product_changes = update_props(
        product_txt,
        {
            "persist.sys.umms.high_floor": "57344,57344,57344,65536,81920",
            "persist.sys.umms.low_floor": "49152,49152,49152,57344,65536",
            "persist.sys.umms.min_floor": "20480,20480,20480,20480,20480",
            "persist.sys.umms.hot_launch_memory_kb": "65536,65536,65536,65536,65536",
            "persist.sys.umms.launch_memory_kb": "131072,131072,131072,163840,204800",
            "persist.sys.umms.launch_good_max_demand_kb": "512000,512000,614400,819200,1024000",
            "persist.sys.umms.launch_good_max_deficit_kb": "307200,307200,409600,512000,614400",
            "persist.sys.umms.selfcheck_interval_ms": "100",
            "persist.sys.transition_bigcores.enable": "true",
            "persist.sys.hot_start_dynamic_boost.enable": "true",
            "persist.vendor.sys.memplus.enable": "true",
            "persist.sys.purgeable_assets": "1",
            "persist.sys.powmillet.enable": "true",
            "persist.sys.lmk.reportkills": "false",
            "sys.lmk.reportkills": "false",
            "ro.lmk.debug": "false",
            "ro.lmk.log_stats": "false",
        },
    )
    write_rom_text("product/etc/build.prop", product_out, product_eol)
    report["product_build_prop"] = product_changes

    sysext_txt, sysext_eol = read_backup_text("system_ext/etc/build.prop")
    sysext_out, sysext_changes = update_props(
        sysext_txt,
        {"persist.sys.stability.gcImproveEnable.808": "false"},
    )
    write_rom_text("system_ext/etc/build.prop", sysext_out, sysext_eol)
    report["system_ext_build_prop"] = sysext_changes

    vendor_txt, vendor_eol = read_backup_text("vendor/build.prop")
    vendor_out, vendor_changes = update_props(
        vendor_txt,
        {"persist.sys.powmillet.enable": "true"},
        remove_keys=[
            "persist.sys.miui.sys_monitor",
            "persist.sys.miui.adj_update_foreground_state.enable.delayMs",
        ],
    )
    write_rom_text("vendor/build.prop", vendor_out, vendor_eol)
    report["vendor_build_prop"] = vendor_changes

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
