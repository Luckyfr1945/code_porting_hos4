#!/usr/bin/env python3
"""
Apply KiProject HyperOS 4 (munch) polish fixes (2026-11-22):
1. Patch 32-bit vendor/lib/libadreno_compiler_cl.so clang::LeaveContext (delete LLVMContext before clearing TLS).
2. Switch ZRAM compression from lz4 -> zstd (perfinit.conf, init.qcom.post_boot.sh, remove donor Xring/zram.disable props).
3. Remove broken CameraTools_beta.apk (missing libcalibration_jni.so) + clean stale com.android.mms config refs.
4. Patch DEX runtime noise/errors cleanly:
   - miui-framework.jar: add Lmiui/util/KiChargeCache; in classes2.dex + route IMiCharge HwBinder.getService through cache + clear() on catch.
   - miui-services.jar: silence VibratorManagerServiceImpl->vibrationThreadSetParameters Slog.e, silence BatteryStats parseInt 'argument = ', skip nonexistent board_sensor_temp HAL reads (-1 / 0).
   - PowerInsight.apk: silence AIDL null / NPU / DDR / CpuProcessor Log.e spam + re-sign v2.
5. Add SELinux allow/dontaudit rules to system_ext/etc/selinux/system_ext_sepolicy.cil.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dex_mutator import DexBuilder, DexMutator, decode_mutf8_item, verify_dex_strict

ROM = Path("/home/kiki/port-rom/work/port/ROM")
ROOT = Path("/home/kiki/port-rom/work")
BACKUP = ROOT / "debloat-backup"
REF_POWERINSIGHT = ROOT / "reference/full/system_ext/priv-app/PowerInsight/PowerInsight.apk"
XIAOMI_PLATFORM_CERT_SHA16 = "c9009d01ebf9f5d0"

# ---- 1. 32-bit Adreno OpenCL compiler LeaveContext patch ----
CL32_PATH = ROM / "vendor/lib/libadreno_compiler_cl.so"
CL32_STOCK_SHA = None  # verified dynamically against ORIG bytes below
CL32_BASE_VA = 0x169B0BE
CL32_FILE_DELTA = 0x1000  # .text VA=0x6b8830 off=0x6b7830
CL32_ORIG = bytes.fromhex("00200025e7f48bd0d4f8640128b1c4f86451e7f4e7d161f01cee")
CL32_LLVM_DTOR = 0x7824A2
CL32_OP_DELETE = 0x16FCD10
CL32_SET_GLOBAL_CTX = 0x7821DC


def _enc_t2_bl(pc: int, target: int, blx: bool = False) -> bytes:
    base = ((pc + 4) & ~3) if blx else (pc + 4)
    imm = target - base
    if blx:
        assert (imm & 3) == 0, f"Unaligned BLX target pc={pc:#x} target={target:#x}"
    else:
        assert (imm & 1) == 0
    assert -(1 << 24) <= imm < (1 << 24)
    s = 1 if imm < 0 else 0
    i1 = (imm >> 23) & 1
    i2 = (imm >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (imm >> 12) & 0x3FF
    imm11 = (imm >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = (0xC000 if blx else 0xD000) | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def _build_cl32_patch() -> bytes:
    pc = CL32_BASE_VA
    chunks = []
    # 0x169b0be: mov r5, r0 (LLVMContext* guaranteed non-null after cbz at 0x169b0bc)
    chunks.append(struct.pack("<H", 0x4605))
    pc += 2
    # 0x169b0c0: movs r0, #0
    chunks.append(struct.pack("<H", 0x2000))
    pc += 2
    # 0x169b0c2: str.w r0, [r4, #0x164] (clear clanglib context ptr before teardown)
    chunks.append(struct.pack("<HH", 0xF8C4, 0x0164))
    pc += 4
    # 0x169b0c6: mov r0, r5
    chunks.append(struct.pack("<H", 0x4628))
    pc += 2
    # 0x169b0c8: bl llvm::LLVMContext::~LLVMContext()
    chunks.append(_enc_t2_bl(pc, CL32_LLVM_DTOR, blx=False))
    pc += 4
    # 0x169b0cc: mov r0, r5
    chunks.append(struct.pack("<H", 0x4628))
    pc += 2
    # 0x169b0ce: blx operator delete@plt
    chunks.append(_enc_t2_bl(pc, CL32_OP_DELETE, blx=True))
    pc += 4
    # 0x169b0d2: movs r0, #0
    chunks.append(struct.pack("<H", 0x2000))
    pc += 2
    # 0x169b0d4: bl llvm::setOurGlobalContext(nullptr)
    chunks.append(_enc_t2_bl(pc, CL32_SET_GLOBAL_CTX, blx=False))
    pc += 4
    out = b"".join(chunks)
    assert pc == 0x169B0D8 and len(out) == len(CL32_ORIG)
    return out


def patch_cl32() -> str:
    data = bytearray(CL32_PATH.read_bytes())
    off = CL32_BASE_VA - CL32_FILE_DELTA
    cur = bytes(data[off : off + len(CL32_ORIG)])
    new_bytes = _build_cl32_patch()
    if cur == new_bytes:
        return f"already patched ({hashlib.sha256(data).hexdigest()[:16]}...)"
    assert cur == CL32_ORIG, f"Unexpected 32-bit bytes at {off:#x}: {cur.hex()}"
    data[off : off + len(new_bytes)] = new_bytes
    CL32_PATH.write_bytes(data)
    return f"patched {CL32_PATH.name} ({hashlib.sha256(data).hexdigest()[:16]}...)"


# ---- 2. ZRAM zstd & donor prop cleanup ----
def patch_zram_and_props() -> dict:
    res = {}

    # 2a. system_ext/etc/perfinit.conf: add "comp_algo": "zstd"
    pi_path = ROM / "system_ext/etc/perfinit.conf"
    pi = json.loads(pi_path.read_text(encoding="utf-8"))
    if pi["common"].get("comp_algo") != "zstd":
        pi["common"]["comp_algo"] = "zstd"
        pi_path.write_text(json.dumps(pi, indent=4) + "\n", encoding="utf-8")
        res["perfinit_conf"] = "added comp_algo=zstd"
    else:
        res["perfinit_conf"] = "already zstd"

    # 2b. vendor/bin/init.qcom.post_boot.sh: prefer zstd unconditionally
    pb_path = ROM / "vendor/bin/init.qcom.post_boot.sh"
    pb_txt = pb_path.read_text(encoding="utf-8")
    old_block = (
        '    if [ "$low_ram" == "true" ]; then\n'
        '        echo lz4 > /sys/block/zram0/comp_algorithm\n'
        '    fi'
    )
    new_block = (
        '    if [ -f /sys/block/zram0/comp_algorithm ]; then\n'
        '        echo zstd > /sys/block/zram0/comp_algorithm 2>/dev/null || echo lz4 > /sys/block/zram0/comp_algorithm\n'
        '    fi'
    )
    if new_block in pb_txt:
        res["post_boot"] = "already zstd"
    elif "echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null" in pb_txt:
        res["post_boot"] = "already has openclose lz4 zram"
    else:
        assert old_block in pb_txt, "init.qcom.post_boot.sh zram block not found"
        pb_path.write_text(pb_txt.replace(old_block, new_block, 1), encoding="utf-8")
        res["post_boot"] = "updated zram0 comp_algorithm -> zstd"

    # 2c. product/etc/build.prop: remove vendor.zram.disable=1 and persist.sys.xring_extm.enable=true
    bp_path = ROM / "product/etc/build.prop"
    bp_lines = bp_path.read_text(encoding="utf-8").splitlines()
    changed_props = []
    out_lines = []
    for line in bp_lines:
        if line.strip() == "vendor.zram.disable=1":
            out_lines.append("# removed by KiProject (munch uses zram0 zstd): vendor.zram.disable=1")
            changed_props.append("vendor.zram.disable=1")
        elif line.strip() == "persist.sys.xring_extm.enable=true":
            out_lines.append("# removed by KiProject (donor Xring prop): persist.sys.xring_extm.enable=true")
            changed_props.append("persist.sys.xring_extm.enable=true")
        else:
            out_lines.append(line)
    if changed_props:
        bp_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    res["product_build_prop"] = changed_props or ["already clean"]
    return res


# ---- 3. Debloat CameraTools_beta & clean com.android.mms refs ----
def cleanup_cameratools_and_mms() -> dict:
    res = {}
    ct_dir = ROM / "product/app/CameraTools_beta"
    if ct_dir.exists():
        dst = BACKUP / "CameraTools_beta"
        if not dst.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(ct_dir), str(dst))
        else:
            shutil.rmtree(ct_dir)
        res["cameratools_dir"] = "removed"
    else:
        res["cameratools_dir"] = "already removed"

    for cfg_name in ("product_file_contexts", "product_fs_config"):
        cfg = ROM / "config" / cfg_name
        lines = cfg.read_text(encoding="utf-8").splitlines()
        kept = [l for l in lines if "CameraTools_beta" not in l]
        if len(kept) != len(lines):
            cfg.write_text("\n".join(kept) + "\n", encoding="utf-8")
            res[cfg_name] = f"removed {len(lines) - len(kept)} lines"

    munch_xml = ROM / "product/etc/device_features/munch.xml"
    m_txt = munch_xml.read_text(encoding="utf-8")
    m_new = re.sub(r"\n?\s*<item>com\.xiaomi\.cameratools</item>", "", m_txt)
    if m_new != m_txt:
        munch_xml.write_text(m_new, encoding="utf-8")
        res["munch_xml"] = "removed com.xiaomi.cameratools"

    perf_pkg = ROM / "system_ext/etc/perf_pkgconfig.xml"
    p_txt = perf_pkg.read_text(encoding="utf-8")
    p_new = re.sub(r"\n?\s*<app>com\.android\.mms</app>", "", p_txt)
    if p_new != p_txt:
        perf_pkg.write_text(p_new, encoding="utf-8")
        res["perf_pkgconfig"] = "removed com.android.mms"

    cust = ROM / "mi_ext/product/etc/cust_features/cust_features.xml"
    c_txt = cust.read_text(encoding="utf-8")
    c_new = re.sub(r'\n?\s*<item(?:\s+name="com\.android\.mms")?>[^<]*</item>', lambda m: "" if "com.android.mms" in m.group(0) else m.group(0), c_txt)
    if c_new != c_txt:
        cust.write_text(c_new, encoding="utf-8")
        res["cust_features"] = "removed com.android.mms"

    return res


# ---- 4. DEX patches ----
def _rewrite_zip_payloads(path: Path, replacements: dict[str, bytes], extra: dict[str, tuple[bytes, int]] | None = None) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with zipfile.ZipFile(path, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for item in zin.infolist():
            data = replacements.get(item.filename)
            if data is None:
                data = zin.read(item.filename)
            zi = zipfile.ZipInfo(item.filename)
            zi.date_time = item.date_time
            zi.compress_type = item.compress_type
            zi.external_attr = item.external_attr
            # Store DEX/resources aligned to 4 bytes when uncompressed
            if zi.compress_type == zipfile.ZIP_STORED and item.filename.endswith((".dex", ".arsc", ".so")):
                # compute header size without extra
                hdr_end = zout.fp.tell() + 30 + len(zi.filename.encode("utf-8"))
                pad = (4 - (hdr_end & 3)) & 3
                if pad:
                    zi.extra = b"\x00" * pad
            zout.writestr(zi, data)
        if extra:
            existing = set(zin.namelist())
            for name, (data, ctype) in extra.items():
                if name in existing:
                    continue
                zi = zipfile.ZipInfo(name)
                zi.compress_type = ctype
                if ctype == zipfile.ZIP_STORED:
                    hdr_end = zout.fp.tell() + 30 + len(name.encode("utf-8"))
                    pad = (4 - (hdr_end & 3)) & 3
                    if pad:
                        zi.extra = b"\x00" * pad
                zout.writestr(zi, data)
    tmp.replace(path)


def _ensure_method_words(d: DexMutator, cls_desc: str, mname: str, ret: str, params: tuple[str, ...]) -> list[int]:
    entry = d._find_method_entry(cls_desc, mname, ret, params)
    return list(d.code_by_off[entry[2]].units)


def _str(d: DexMutator, sid: int) -> str:
    return decode_mutf8_item(d.strings[sid])


def _typ(d: DexMutator, tid: int) -> str:
    return _str(d, d.types[tid])


def _apply_same_len_patches(
    d: DexMutator,
    cls_desc: str,
    mname: str,
    ret: str,
    params: tuple[str, ...],
    patches: list[tuple[int, list[int]]],
    *,
    clear_tries: bool = False,
) -> None:
    """Apply one or more equal-length instruction replacements inside a single method cleanly."""
    entry = d._find_method_entry(cls_desc, mname, ret, params)
    orig_coff = entry[2]
    assert orig_coff > 0, f"Method already edited or abstract: {cls_desc}->{mname}"
    ci = d.code_by_off[orig_coff].clone()
    ci.debug_info_off = 0
    if clear_tries:
        ci.tries.clear()
        ci.handlers.clear()
    for at_u, new_units in patches:
        assert at_u + len(new_units) <= len(ci.units), f"Patch out of bounds in {cls_desc}->{mname} @{at_u}"
        ci.units[at_u : at_u + len(new_units)] = new_units
    synth_key = -(len(d.edited_codes) + 1)
    d.edited_codes[synth_key] = {
        "code": ci,
        "prefix": [],
        "replace": 0,
        "at_u": 0,
        "drop_debug": True,
    }
    entry[2] = synth_key


def _build_kicharge_cache_dex() -> bytes:
    b = DexBuilder()
    b.add_method_ref("Landroid/os/HwBinder;", "getService", "Landroid/os/IHwBinder;", ("Ljava/lang/String;", "Ljava/lang/String;"))

    def emit_get(ctx):
        f_binder = ctx["f"][("Lmiui/util/KiChargeCache;", "sBinder", "Landroid/os/IHwBinder;")]
        m_hw_get = ctx["m"][("Landroid/os/HwBinder;", "getService", "Landroid/os/IHwBinder;", ("Ljava/lang/String;", "Ljava/lang/String;"))]
        # regs=3, ins=2 -> v0 local, v1=iface, v2=inst
        units = [
            0x0062, f_binder,          # @0: sget-object v0, sBinder
            0x0038, 0x0003,            # @2: if-eqz v0, @5
            0x0011,                    # @4: return-object v0
            0x2071, m_hw_get, 0x0021,  # @5: invoke-static {v1, v2}, HwBinder.getService
            0x000C,                    # @8: move-result-object v0
            0x0069, f_binder,          # @9: sput-object v0, sBinder
            0x0011,                    # @11: return-object v0
        ]
        return units, [], []

    def emit_clear(ctx):
        f_binder = ctx["f"][("Lmiui/util/KiChargeCache;", "sBinder", "Landroid/os/IHwBinder;")]
        units = [
            0x0012,            # @0: const/4 v0, 0
            0x0069, f_binder,  # @1: sput-object v0, sBinder
            0x000E,            # @3: return-void
        ]
        return units, [], []

    b.add_class(
        desc="Lmiui/util/KiChargeCache;",
        super_desc="Ljava/lang/Object;",
        acc=0x0011,  # ACC_PUBLIC | ACC_FINAL
        static_fields=[("sBinder", "Landroid/os/IHwBinder;", 0x0009)],
        direct_methods=[
            {"name": "clear", "ret": "V", "params": [], "acc": 0x0009, "static": True, "regs": 1, "outs": 0, "emit": emit_clear},
            {"name": "getService", "ret": "Landroid/os/IHwBinder;", "params": ["Ljava/lang/String;", "Ljava/lang/String;"], "acc": 0x0009, "static": True, "regs": 3, "outs": 2, "emit": emit_get},
        ],
    )
    dex = b.build()
    verify_dex_strict(dex)
    return dex


def patch_miui_framework() -> str:
    jar = ROM / "system_ext/framework/miui-framework.jar"
    new_dex2 = _build_kicharge_cache_dex()
    with zipfile.ZipFile(jar, "r") as zf:
        names = set(zf.namelist())
        if "classes2.dex" in names:
            if zf.read("classes2.dex") == new_dex2:
                return "already patched (classes2.dex up to date)"
            # Update classes2.dex cleanly when regenerating KiChargeCache
            _rewrite_zip_payloads(jar, {"classes2.dex": new_dex2})
            return "updated classes2.dex KiChargeCache"
        raw = zf.read("classes.dex")

    d = DexMutator(raw)
    m_cache_get = d.ensure_method("Lmiui/util/KiChargeCache;", "getService", "Landroid/os/IHwBinder;", ("Ljava/lang/String;", "Ljava/lang/String;"))
    m_cache_clr = d.ensure_method("Lmiui/util/KiChargeCache;", "clear", "V", ())

    sites = [
        ("getHidlValue", "Ljava/lang/String;", ("I",), 11, 48),
        ("getHidlValueInt", "I", ("I",), 11, 48),
        ("setHidlBooleanValue", "Z", ("I", "Z"), 13, 129),
        ("setHidlValue", "Z", ("I", "Ljava/lang/String;"), 13, 129),
        ("getMiChargePath", "Ljava/lang/String;", ("Ljava/lang/String;",), 75, 117),
        ("isFunctionSupported", "Z", ("Ljava/lang/String;",), 113, 183),
        ("setMiChargePath", "Z", ("Ljava/lang/String;", "Ljava/lang/String;"), 135, 240),
    ]
    for mn, ret, params, get_u, catch_u in sites:
        entry = d._find_method_entry("Lmiui/util/IMiCharge;", mn, ret, params)
        ci = d.code_by_off[entry[2]].clone()
        mc, _, mn2 = d.methods[ci.units[get_u + 1]]
        assert _typ(d, mc) == "Landroid/os/HwBinder;" and _str(d, mn2) == "getService", (mn, get_u)
        # Modify direct CodeItem? Better go through patch_method_at so catch_u insert + get_u swap both persist cleanly
        orig_w0 = ci.units[get_u]
        orig_w2 = ci.units[get_u + 2]
        # Swap invoke-static target word cleanly BEFORE scheduling catch clear insertion at catch_u:
        d.code_by_off[entry[2]].units[get_u + 1] = m_cache_get
        assert d.code_by_off[entry[2]].units[get_u] == orig_w0 and d.code_by_off[entry[2]].units[get_u + 2] == orig_w2
        # Insert KiChargeCache.clear()V right at catch body start (catch_u)
        d.patch_method_at("Lmiui/util/IMiCharge;", mn, ret, params, [0x0071, m_cache_clr, 0x0000], at_u=catch_u, replace_units=0, drop_debug=True)

    new_dex1 = d.build()
    verify_dex_strict(new_dex1)
    _rewrite_zip_payloads(jar, {"classes.dex": new_dex1}, extra={"classes2.dex": (new_dex2, zipfile.ZIP_STORED)})
    return "patched 7 IMiCharge sites + added classes2.dex KiChargeCache"


def patch_miui_services() -> list[str]:
    jar = ROM / "system_ext/framework/miui-services.jar"
    with zipfile.ZipFile(jar, "r") as zf:
        raw = zf.read("classes.dex")
    d = DexMutator(raw)
    done = []

    # 1. VibratorManagerServiceImpl->vibrationThreadSetParameters: preserve @3..@4 const-string v1 ("VibratorManagerServiceImpl", used by catch handlers @46/@71) and NOP @0..@2 + @5..@7
    vib_cls = "Lcom/android/server/vibrator/VibratorManagerServiceImpl;"
    vib_u = _ensure_method_words(d, vib_cls, "vibrationThreadSetParameters", "V", ("Lcom/android/server/vibrator/Vibration;",))
    str_vib_tag = d.ensure_string("VibratorManagerServiceImpl")
    assert str_vib_tag < 65536
    if vib_u[0] != 0x0000 or vib_u[3] != 0x011A:
        if vib_u[0] != 0x0000:
            assert (vib_u[0] & 0xFF) == 0x1B and (vib_u[5] & 0xFF) == 0x71
        _apply_same_len_patches(
            d,
            vib_cls,
            "vibrationThreadSetParameters",
            "V",
            ("Lcom/android/server/vibrator/Vibration;",),
            [(0, [0x0000, 0x0000, 0x0000, 0x011A, str_vib_tag, 0x0000, 0x0000, 0x0000])],
        )
        done.append("VibratorManagerServiceImpl.vibrationThreadSetParameters Slog.e silenced (v1 preserved)")

    # 2. BatteryStatsHandler->parseInt & ChargeSceneInfo->parseInt: NOP @14..@35 ('argument = ' Slog.e)
    for cls in (
        "Lcom/android/server/MiuiBatteryStatsService$BatteryStatsHandler;",
        "Lcom/android/server/MiuiBatteryStatsService$ChargeSceneInfo;",
    ):
        u = _ensure_method_words(d, cls, "parseInt", "I", ("Ljava/lang/String;",))
        if u[14] != 0x0000:
            assert (u[14] & 0xFF) == 0x22 and (u[33] & 0xFF) == 0x71 and u[36] == 0x010F
            _apply_same_len_patches(d, cls, "parseInt", "I", ("Ljava/lang/String;",), [(14, [0x0000] * 22)])
            done.append(f"{cls.split('$')[-1]} parseInt 'argument =' silenced")

    # 3. BatteryStatsHandler->readBoardTemp()I & MiuiBatteryStatsService->getBoardSensorTemp()I:
    bsh = "Lcom/android/server/MiuiBatteryStatsService$BatteryStatsHandler;"
    rbt = _ensure_method_words(d, bsh, "readBoardTemp", "I", ())
    if rbt[1] != 0x000F:
        _apply_same_len_patches(d, bsh, "readBoardTemp", "I", (), [(0, [0x0012, 0x000F] + [0x0000] * (len(rbt) - 2))], clear_tries=True)
        done.append("BatteryStatsHandler.readBoardTemp -> return 0 (no HAL open fail)")

    mbs = "Lcom/android/server/MiuiBatteryStatsService;"
    gst = _ensure_method_words(d, mbs, "getBoardSensorTemp", "I", ())
    if gst[1] != 0x000F:
        _apply_same_len_patches(d, mbs, "getBoardSensorTemp", "I", (), [(0, [0x0012, 0x000F] + [0x0000] * (len(gst) - 2))], clear_tries=True)
        done.append("MiuiBatteryStatsService.getBoardSensorTemp -> return 0 (no HAL open fail)")

    # 4. Replace OverVol / handleBroadcast board_sensor_temp IPC with const/4 vX, -1 + NOPs (saves 1 HIDL call/sec!)
    sc = _ensure_method_words(d, bsh, "startCollectOverVolBatteryDataWindows", "V", ())
    if sc[88] != 0xFB12:
        assert sc[94] == 0x0B1A and sc[103] == 0x0B0A
        _apply_same_len_patches(d, bsh, "startCollectOverVolBatteryDataWindows", "V", (), [(88, [0xFB12] + [0x0000] * 15)])
        done.append("startCollectOverVolBatteryDataWindows board_sensor_temp -> -1")

    to = _ensure_method_words(d, bsh, "triggerOverVolState", "V", ())
    if to[87] != 0xFA12:
        assert to[93] == 0x0B1A and to[102] == 0x0A0A
        _apply_same_len_patches(d, bsh, "triggerOverVolState", "V", (), [(87, [0xFA12] + [0x0000] * 15)])
        done.append("triggerOverVolState board_sensor_temp -> -1")

    hu = _ensure_method_words(d, bsh, "handleUpdateVolDataWindows", "V", ())
    if hu[89] != 0xFB12:
        assert hu[95] == 0x0C1A and hu[104] == 0x0B0A
        _apply_same_len_patches(d, bsh, "handleUpdateVolDataWindows", "V", (), [(89, [0xFB12] + [0x0000] * 15)])
        done.append("handleUpdateVolDataWindows board_sensor_temp -> -1")

    hb = _ensure_method_words(d, bsh, "handleBroadcast", "V", ("Landroid/content/Intent;",))
    if hb[304] != 0xF712:
        assert hb[304] == 0x1754 and hb[317] == 0x070A
        _apply_same_len_patches(d, bsh, "handleBroadcast", "V", ("Landroid/content/Intent;",), [(304, [0xF712] + [0x0000] * 13)])
        done.append("handleBroadcast board_sensor_temp -> -1")

    if done:
        new_dex = d.build()
        verify_dex_strict(new_dex)
        _rewrite_zip_payloads(jar, {"classes.dex": new_dex})
    return done


def patch_powerinsight() -> list[str]:
    apk = ROM / "system_ext/priv-app/PowerInsight/PowerInsight.apk"
    with zipfile.ZipFile(apk, "r") as zf:
        raw = zf.read("classes.dex")
    d = DexMutator(raw)
    done = []

    pi_cls = "Lcom/miui/powerinsight/powerinterface/PowerInterface;"
    u_aidl = _ensure_method_words(d, pi_cls, "getAidlService", "Lvendor/xiaomi/aidl/mipowerhal/IMiPowerHalAIDLService;", ())
    if u_aidl[97] != 0x0000:
        assert (u_aidl[97] & 0xFF) == 0x71 and (u_aidl[93] & 0xFF) == 0x1A
        _apply_same_len_patches(d, pi_cls, "getAidlService", "Lvendor/xiaomi/aidl/mipowerhal/IMiPowerHalAIDLService;", (), [(93, [0x0000] * 7)])
        done.append("PowerInterface.getAidlService 'AIDL hal service is null' silenced")

    u_npu = _ensure_method_words(d, pi_cls, "getNPUStatInternal", "[Lcom/miui/powerinsight/collector/NPUStatData;", ("Z", "Ljava/lang/String;", "Ljava/lang/String;", "J", "J"))
    if u_npu[35] != 0x0000:
        assert (u_npu[35] & 0xFF) == 0x71 and (u_npu[18] & 0xFF) == 0x22 and u_npu[38] == 0x0A12
        _apply_same_len_patches(d, pi_cls, "getNPUStatInternal", "[Lcom/miui/powerinsight/collector/NPUStatData;", ("Z", "Ljava/lang/String;", "Ljava/lang/String;", "J", "J"), [(18, [0x0000] * 20)])
        done.append("PowerInterface.getNPUStatInternal Log.e silenced")

    u_ddr = _ensure_method_words(d, pi_cls, "getDDRStatsXring", "[Lcom/miui/powerinsight/collector/DDRStatData;", ())
    if u_ddr[22] != 0x0000:
        assert (u_ddr[22] & 0xFF) == 0x71 and (u_ddr[20] & 0xFF) == 0x1A and u_ddr[25] == 0x0812
        _apply_same_len_patches(d, pi_cls, "getDDRStatsXring", "[Lcom/miui/powerinsight/collector/DDRStatData;", (), [(20, [0x0000] * 5)])
        done.append("PowerInterface.getDDRStatsXring Log.e silenced")

    cpu_cls = "Lcom/miui/powerinsight/processor/CPUProcessor;"
    u_ccp = _ensure_method_words(d, cpu_cls, "calculateCpuCurrentPower", "J", ("Ljava/util/Map;", "Ljava/util/Map;"))
    if u_ccp[18] != 0x0000:
        assert (u_ccp[18] & 0xFF) == 0x71 and (u_ccp[71] & 0xFF) == 0x71
        _apply_same_len_patches(d, cpu_cls, "calculateCpuCurrentPower", "J", ("Ljava/util/Map;", "Ljava/util/Map;"), [(16, [0x0000] * 5), (69, [0x0000] * 5)])
        done.append("CPUProcessor.calculateCpuCurrentPower Log.e silenced")

    u_cpft = _ensure_method_words(d, cpu_cls, "calculateCpuPidPowerFreqTime", "J", ("Ljava/util/List;", "Ljava/util/Map;"))
    if u_cpft[251] != 0x0000:
        assert (u_cpft[251] & 0xFF) == 0x71 and (u_cpft[257] & 0xFF) == 0x71 and (u_cpft[263] & 0xFF) == 0x71
        _apply_same_len_patches(d, cpu_cls, "calculateCpuPidPowerFreqTime", "J", ("Ljava/util/List;", "Ljava/util/Map;"), [(249, [0x0000] * 5), (255, [0x0000] * 5), (261, [0x0000] * 5)])
        done.append("CPUProcessor.calculateCpuPidPowerFreqTime Log.e silenced")

    u_ip = _ensure_method_words(d, cpu_cls, "initParameter", "V", ("Ljava/util/List;", "Ljava/util/Map;"))
    if u_ip[71] != 0x0000:
        assert (u_ip[71] & 0xFF) == 0x71
        _apply_same_len_patches(d, cpu_cls, "initParameter", "V", ("Ljava/util/List;", "Ljava/util/Map;"), [(69, [0x0000] * 5)])
        done.append("CPUProcessor.initParameter Log.e silenced")

    if done or _apk_v2_cert_sha16(apk) != XIAOMI_PLATFORM_CERT_SHA16:
        new_dex = None
        if done:
            new_dex = d.build()
            verify_dex_strict(new_dex)
        sig_apk = apk if _apk_v2_cert_sha16(apk) == XIAOMI_PLATFORM_CERT_SHA16 else REF_POWERINSIGHT
        sig_block = _extract_apk_sig_block(sig_apk)
        assert _sigblock_v2_cert_sha16(sig_block) == XIAOMI_PLATFORM_CERT_SHA16
        _rebuild_apk_with_sigblock(apk, {"classes.dex": new_dex} if new_dex is not None else {}, sig_block)
        if not done:
            done.append("PowerInsight.apk restored genuine Xiaomi platform APK Signature Block (CorePatch)")
        oat_dir = apk.parent / "oat"
        if oat_dir.exists():
            shutil.rmtree(oat_dir)
    return done


def _extract_apk_sig_block(apk_path: Path) -> bytes:
    raw = apk_path.read_bytes()
    eocd = raw.rfind(b"\x50\x4b\x05\x06")
    assert eocd >= 0
    _, cd_off = struct.unpack_from("<II", raw, eocd + 12)
    idx = raw.rfind(b"APK Sig Block 42", 0, cd_off)
    assert idx >= 8 and idx + 16 == cd_off, f"Missing APK Sig Block in {apk_path}"
    blk_sz = struct.unpack_from("<Q", raw, idx - 8)[0]
    blk_start = idx + 16 - blk_sz - 8
    sb = raw[blk_start:cd_off]
    assert len(sb) % 4096 == 0, len(sb)
    return sb


def _sigblock_v2_cert_sha16(sb: bytes) -> str | None:
    pos = 8
    while pos < len(sb) - 24:
        psz = struct.unpack_from("<Q", sb, pos)[0]
        pos += 8
        pid = struct.unpack_from("<I", sb, pos)[0]
        if pid == 0x7109871A:
            val = sb[pos + 4 : pos + psz]
            sp = 8
            sd_len = struct.unpack_from("<I", val, sp)[0]
            sp += 4
            sd = val[sp : sp + sd_len]
            d_len = struct.unpack_from("<I", sd, 0)[0]
            cp = 4 + d_len + 4
            c0_len = struct.unpack_from("<I", sd, cp)[0]
            cp += 4
            return hashlib.sha256(sd[cp : cp + c0_len]).hexdigest()[:16]
        pos += psz
    return None


def _apk_v2_cert_sha16(apk_path: Path) -> str | None:
    try:
        return _sigblock_v2_cert_sha16(_extract_apk_sig_block(apk_path))
    except AssertionError:
        return None


def _rebuild_apk_with_sigblock(apk_path: Path, overrides: dict[str, bytes], sig_block: bytes) -> None:
    """Rebuild APK with 4KB-aligned ZIP_STORED entries and splice genuine Xiaomi APK Sig Block."""
    tmp = apk_path.with_suffix(".apk.tmp")
    with zipfile.ZipFile(apk_path, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for info in zin.infolist():
            name = info.filename
            data = overrides[name] if name in overrides else zin.read(name)
            ni = zipfile.ZipInfo(name, date_time=info.date_time)
            ni.compress_type = info.compress_type
            ni.external_attr = info.external_attr
            if info.compress_type == zipfile.ZIP_STORED:
                cur = zout.fp.tell()
                data_start = cur + 30 + len(name.encode("utf-8"))
                rem = data_start % 4096
                if rem != 0:
                    pad = 4096 - rem
                    if pad < 4:
                        pad += 4096
                    ni.extra = struct.pack("<HH", 0xD935, pad - 4) + b"\x00" * (pad - 4)
            zout.writestr(ni, data, compress_type=info.compress_type)
    raw = tmp.read_bytes()
    tmp.unlink()
    eocd = raw.rfind(b"\x50\x4b\x05\x06")
    cd_sz, cd_off = struct.unpack_from("<II", raw, eocd + 12)
    assert cd_off + cd_sz == eocd
    new_eocd = bytearray(raw[eocd:])
    struct.pack_into("<I", new_eocd, 16, cd_off + len(sig_block))
    apk_path.write_bytes(raw[:cd_off] + sig_block + raw[cd_off:eocd] + bytes(new_eocd))


# ---- 5. SELinux CIL rules ----
def patch_selinux_cil() -> str:
    cil = ROM / "system_ext/etc/selinux/system_ext_sepolicy.cil"
    txt = cil.read_text(encoding="utf-8")
    marker = "; BEGIN_KIPROJECT_POLISH_20261122"
    end_marker = "; END_KIPROJECT_POLISH_20261122"
    block = "\n".join([
        marker,
        "(allow system_server system_font_fallback_file (lnk_file (read getattr)))",
        "(allow system_server vendor_camera_prop (file (ioctl read getattr lock map open watch watch_reads)))",
        "(allow system_server vendor_camera_sensor_prop (file (ioctl read getattr lock map open watch watch_reads)))",
        "(dontaudit system_server traced (process (setsched)))",
        "(dontaudit system_server traced_probes (process (setsched)))",
        "(dontaudit system_server hal_mrm_default (process (setsched)))",
        "(allow cameraserver vendor_display_prop (file (ioctl read getattr lock map open watch watch_reads)))",
        "(allow cameraserver vendor_frc_prop (file (ioctl read getattr lock map open watch watch_reads)))",
        "(allow cameraserver vendor_camera_data_file (dir (search getattr open read)))",
        "(allow priv_app_36 vendor_displayfeature_prop (file (ioctl read getattr lock map open watch watch_reads)))",
        "(allow priv_app_36 sno_prop (file (ioctl read getattr lock map open watch watch_reads)))",
        "(dontaudit hal_fingerprint_default rootfs (dir (read open getattr)))",
        "(dontaudit bootanim vendor_audio_prop (file (ioctl read getattr lock map open watch watch_reads)))",
        "(dontaudit bootanim vendor_proc_audiod (file (ioctl read getattr lock map open watch watch_reads)))",
        "(dontaudit bootanim vendor_perfservice (dir (search)))",
        "(dontaudit bootanim vendor_perfservice (file (read open getattr)))",
        "(dontaudit bootanim mcd_data_file (dir (search getattr read)))",
        "(dontaudit bootanim vendor_display_prop (file (ioctl read getattr lock map open watch watch_reads)))",
        "(dontaudit bootanim vendor_frc_prop (file (ioctl read getattr lock map open watch watch_reads)))",
        "(dontaudit bootanim self (capability (sys_nice)))",
        "(dontaudit system_app last_boot_reason_prop (file (ioctl read getattr lock map open watch watch_reads)))",
        "(dontaudit priv_app_36 cgroup_v2 (dir (search getattr)))",
        "(dontaudit priv_app_36 cgroup (dir (search getattr)))",
        "(dontaudit untrusted_app_all system_font_fallback_file (lnk_file (read getattr)))",
        end_marker,
    ])
    if marker in txt:
        txt_new = re.sub(rf"{re.escape(marker)}.*?{re.escape(end_marker)}", block, txt, flags=re.S)
    else:
        txt_new = txt.rstrip() + "\n\n" + block + "\n"
    cil.write_text(txt_new, encoding="utf-8")
    return "updated system_ext_sepolicy.cil"


def main() -> None:
    report = {
        "cl32": patch_cl32(),
        "zram_props": patch_zram_and_props(),
        "cleanup": cleanup_cameratools_and_mms(),
        "miui_framework": patch_miui_framework(),
        "miui_services": patch_miui_services(),
        "powerinsight": patch_powerinsight(),
        "selinux_cil": patch_selinux_cil(),
    }
    print(json.dumps(report, indent=2))
    out_rpt = ROOT / "reports/polish-fixes-20261122.json"
    out_rpt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
