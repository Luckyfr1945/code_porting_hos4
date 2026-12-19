#!/usr/bin/env python3
"""Apply Round 2 ROM-only optimizations: memcg swappiness, perfinit/extm/dex2oat, balanced powermode, and libhwui SkJpegCodec/jpegopt cleanup."""

from pathlib import Path
import json
import re
import shutil
import struct
import subprocess

ROOT = Path("/home/kiki/port-rom/work")
ROM = ROOT / "port/ROM"
BACKUP = ROOT / "backups/rom-thermal-mem-r2-20261129"

BEGIN_MARKER = "# begin ki-rom-thermal-mem-r2-20261129"
END_MARKER = "# end ki-rom-thermal-mem-r2-20261129"


def backup_once(rel: str) -> Path:
    src = ROM / rel
    dst = BACKUP / rel
    if not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return src


def patch_memcg_swappiness() -> dict:
    init_rc = backup_once("system/system/etc/init/hw/init.rc")
    txt = init_rc.read_text(encoding="utf-8")
    old_top = (
        "    write /proc/sys/vm/swappiness 100\n"
        "    write /dev/memcg/memory.swappiness 100"
    )
    new_top = (
        "    write /proc/sys/vm/swappiness 60\n"
        "    write /dev/memcg/memory.swappiness 60"
    )
    if new_top not in txt:
        assert old_top in txt, "Expected init.rc root memcg swappiness block not found"
        txt = txt.replace(old_top, new_top, 1)

    for sub in ("apps", "system"):
        old_line = f"    write /dev/memcg/{sub}/memory.swappiness 100"
        new_line = f"    write /dev/memcg/{sub}/memory.swappiness 60"
        if new_line not in txt:
            assert old_line in txt, f"Expected {sub} memcg swappiness line not found"
            txt = txt.replace(old_line, new_line, 1)
    init_rc.write_text(txt, encoding="utf-8")

    cam_rc = backup_once("system_ext/etc/init/init.miui.cameraopt.rc")
    ctxt = cam_rc.read_text(encoding="utf-8")
    old_cam = "    write /dev/memcg/camera/memory.swappiness 100"
    new_cam = "    write /dev/memcg/camera/memory.swappiness 60"
    if new_cam not in ctxt:
        assert old_cam in ctxt, "Expected camera memcg swappiness line not found"
        ctxt = ctxt.replace(old_cam, new_cam, 1)
        cam_rc.write_text(ctxt, encoding="utf-8")

    qcom_rc = backup_once("vendor/etc/init/hw/init.qcom.rc")
    qtxt = qcom_rc.read_text(encoding="utf-8")
    old_bg = "    write /sys/fs/cgroup/memory/bg/memory.swappiness 140"
    new_bg = "    write /sys/fs/cgroup/memory/bg/memory.swappiness 80"
    if new_bg not in qtxt:
        assert old_bg in qtxt, "Expected qcom bg memcg swappiness line not found"
        qtxt = qtxt.replace(old_bg, new_bg, 1)
        qcom_rc.write_text(qtxt, encoding="utf-8")

    return {"root_apps_sys_cam": 60, "qcom_bg": 80}


def patch_extm_perfinit() -> dict:
    # 1. system_ext/etc/build.prop: disable extm 4GB backing loop churn
    sysext_prop = backup_once("system_ext/etc/build.prop")
    ptxt = sysext_prop.read_text(encoding="utf-8")
    if "persist.miui.extm.enable=0" not in ptxt:
        assert re.search(r"(?m)^persist\.miui\.extm\.enable=1$", ptxt), "Expected extm.enable=1 not found"
        ptxt = re.sub(r"(?m)^persist\.miui\.extm\.enable=1$", "persist.miui.extm.enable=0", ptxt, count=1)
        sysext_prop.write_text(ptxt, encoding="utf-8")

    # 2. system_ext/etc/perfinit.conf: extm_on=0 + cooler dex2oat/bg-dexoat thread counts for 8GB/8-core
    pconf = backup_once("system_ext/etc/perfinit.conf")
    pdata = json.loads(pconf.read_text(encoding="utf-8"))
    common = pdata["common"]
    common["extm_on"] = 0
    common["dex2oat_threads"]["8"] = 4
    common["boot_dex2oat_threads"]["8"] = 4
    common["bg_dex2oat_threads"]["8"] = 2
    pconf.write_text(json.dumps(pdata, indent=4) + "\n", encoding="utf-8")

    # 3. system_ext/etc/perfinit_bdsize_zram.conf: align 8G RAM ZRAM to 6144MB (matching perfinit.conf) with bdsize=0
    zconf = backup_once("system_ext/etc/perfinit_bdsize_zram.conf")
    zdata = json.loads(zconf.read_text(encoding="utf-8"))
    updated_buckets = 0
    for bucket in zdata["auto_zram"]:
        if "auto_zram_ram_8G" in bucket:
            bucket["auto_zram_ram_8G"] = {
                "def_bdsize": 0.0,
                "4.0": 6144,
                "6.0": 6144,
                "8.0": 6144,
            }
            updated_buckets += 1
    assert updated_buckets >= 3, f"Expected >=3 auto_zram_ram_8G buckets, got {updated_buckets}"
    zconf.write_text(json.dumps(zdata, indent=4) + "\n", encoding="utf-8")

    return {"extm_enable": 0, "dex2oat_8g": "4/4/2", "zram_8g_mb": 6144, "zram_buckets": updated_buckets}


def patch_product_powermode() -> dict:
    prod_prop = backup_once("product/etc/build.prop")
    txt = prod_prop.read_text(encoding="utf-8")
    pattern = re.compile(rf"\n?{re.escape(BEGIN_MARKER)}.*?{re.escape(END_MARKER)}\n?", re.DOTALL)
    txt = pattern.sub("\n", txt).rstrip("\n") + "\n"
    txt = re.sub(r"(?m)^persist\.sys\.power\.default\.powermode=.*\n?", "", txt)
    block = "\n".join([
        BEGIN_MARKER,
        "# Default Xiaomi power profile to balanced (middle) instead of enhance",
        "persist.sys.power.default.powermode=middle",
        END_MARKER,
    ])
    txt = txt.rstrip("\n") + "\n\n" + block + "\n"
    prod_prop.write_text(txt, encoding="utf-8")
    return {"persist.sys.power.default.powermode": "middle"}


def decode_adrp_add(data: bytes, off: int) -> int | None:
    w0, w1 = struct.unpack_from("<II", data, off)
    if (w0 & 0x9F000000) == 0x90000000 and (w1 & 0xFFC00000) == 0x91000000:
        ihi = (w0 >> 5) & 0x7FFFF
        imlo = (w0 >> 29) & 0x3
        im = (ihi << 2) | imlo
        if im & 0x100000:
            im -= 0x200000
        page = (off & ~0xFFF) + (im << 12)
        return page + ((w1 >> 10) & 0xFFF)
    return None


def decode_bl_target(data: bytes, off: int) -> int | None:
    w = struct.unpack_from("<I", data, off)[0]
    if (w & 0xFC000000) == 0x94000000:
        dimm = w & 0x03FFFFFF
        if dimm & 0x02000000:
            dimm -= 0x04000000
        return off + dimm * 4
    return None


def patch_libhwui_so() -> dict:
    so = backup_once("system/system/lib64/libhwui.so")
    data = bytearray(so.read_bytes())

    out = subprocess.run(["readelf", "-S", str(so)], capture_output=True, text=True, check=True).stdout
    m = re.search(r"\.text\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", out)
    assert m, "Missing .text section in libhwui.so"
    voff = int(m.group(1), 16)
    tstart = int(m.group(2), 16)
    tsize = int(m.group(3), 16)
    assert voff == tstart, f"Unexpected .text VA {hex(voff)} != file offset {hex(tstart)}"

    # Known PLT stubs verified on this HONGKONG OS4.0.5.0 lib64/libhwui.so
    PLT_ANDROID_LOG_PRINT = 0xD174E0
    PLT_PROPERTY_GET_BOOL = 0xD18E30
    STR_SKJPEGCODEC = 0x9A71A
    STR_VENDOR_JPEGOPT = 0x8790E
    assert data[STR_SKJPEGCODEC - 1:STR_SKJPEGCODEC + 12] == b"\x00SkJpegCodec\x00"
    assert data[STR_VENDOR_JPEGOPT:STR_VENDOR_JPEGOPT + 28] == b"vendor.video.jpegopt.enable\x00"

    MOV_W0_W1 = 0x2A0103E0
    MOVZ_W0_0 = 0x52800000

    # 1. Bypass vendor.video.jpegopt.enable property lookup (returns default w1=1, eliminating SELinux denials)
    jpegopt_patched = 0
    jpegopt_already = 0
    for off in range(tstart, tstart + tsize - 4, 4):
        if decode_adrp_add(data, off) == STR_VENDOR_JPEGOPT:
            # Verify MOVZ w1, #1 (0x52800021) at +8 and BL 0xd18e30 (or already MOV w0, w1) at +12
            w_def = struct.unpack_from("<I", data, off + 8)[0]
            assert w_def == 0x52800021, f"Unexpected default insn at {hex(off + 8)}: {hex(w_def)}"
            w_call = struct.unpack_from("<I", data, off + 12)[0]
            if w_call == MOV_W0_W1:
                jpegopt_already += 1
            else:
                assert decode_bl_target(data, off + 12) == PLT_PROPERTY_GET_BOOL, (
                    f"Unexpected call at {hex(off + 12)}: {hex(w_call)}"
                )
                struct.pack_into("<I", data, off + 12, MOV_W0_W1)
                jpegopt_patched += 1
    assert jpegopt_patched + jpegopt_already == 4, (
        f"Expected 4 vendor.video.jpegopt.enable callsites, found {jpegopt_patched + jpegopt_already}"
    )

    # 2. Silence INFO (4) and DEBUG (3) SkJpegCodec __android_log_print calls; preserve WARN (5).
    log_patched = 0
    log_already = 0
    log_warn_kept = 0
    for off in range(tstart, tstart + tsize - 4, 4):
        if decode_adrp_add(data, off) == STR_SKJPEGCODEC:
            prio = None
            bl_off = None
            for k in range(max(tstart, off - 16), min(tstart + tsize, off + 56), 4):
                w = struct.unpack_from("<I", data, k)[0]
                if (w & 0xFFE0001F) == 0x52800000:
                    imm = (w >> 5) & 0xFFFF
                    if imm in (3, 4, 5):
                        prio = imm
                if decode_bl_target(data, k) == PLT_ANDROID_LOG_PRINT:
                    bl_off = k
                    break
            if prio == 5:
                assert bl_off is not None
                log_warn_kept += 1
                continue
            assert prio in (3, 4), f"Unexpected SkJpegCodec log prio {prio} at {hex(off)}"
            if bl_off is not None:
                struct.pack_into("<I", data, bl_off, MOVZ_W0_0)
                log_patched += 1
            else:
                # Re-verify idempotency: a MOVZ w0, #0 exists where BL used to be.
                assert any(
                    struct.unpack_from("<I", data, k)[0] == MOVZ_W0_0
                    for k in range(off + 8, min(tstart + tsize, off + 56), 4)
                ), f"Expected patched MOVZ w0, #0 near {hex(off)}"
                log_already += 1

    assert log_warn_kept == 3, f"Expected 3 WARN callsites preserved, got {log_warn_kept}"
    assert log_patched + log_already == 32, (
        f"Expected 32 INFO/DEBUG callsites, got {log_patched + log_already}"
    )

    if jpegopt_patched or log_patched:
        so.write_bytes(data)

    return {
        "jpegopt_patched": jpegopt_patched,
        "jpegopt_total": jpegopt_patched + jpegopt_already,
        "skjpeg_patched": log_patched,
        "skjpeg_total": log_patched + log_already,
        "skjpeg_warn_kept": log_warn_kept,
    }


def main() -> None:
    BACKUP.mkdir(parents=True, exist_ok=True)
    res = {
        "memcg": patch_memcg_swappiness(),
        "extm_perfinit": patch_extm_perfinit(),
        "powermode": patch_product_powermode(),
        "libhwui": patch_libhwui_so(),
    }
    for k, v in res.items():
        print(f"[OK] {k}: {v}")


if __name__ == "__main__":
    main()
