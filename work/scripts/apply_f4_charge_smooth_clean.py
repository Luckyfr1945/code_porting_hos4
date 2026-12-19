#!/usr/bin/env python3
"""
Apply POCO F4 (munch) HyperOS 4 improvements (idempotent, backed up once):
1. Genuine 67W MAX wired turbo charging pipeline (kernel/HAL apdo_max fallback,
   MiuiBatteryServiceImpl quick_charge_type=4 gating on >=50W, SystemUI lockscreen
   & HyperIsland 67W MAX display without breaking Xiaomi platform signatures).
2. Smoothness & 120Hz defaults: UniperfClient -> Qualcomm BoostFramework bridge,
   libqti-perfd-client_system.so AIDL perf2 probe bypass -> direct HIDL 2.2,
   SystemServerImpl missing-service NOPs, AospFrameworkResOverlay/munch.xml/vendor
   default 120Hz, and munch_cn SurfaceFlinger/animator big-core affinity props.
3. Wallpaper Carousel (MiGalleryLockScreenGlobalOs4) removal + config cleanup.
4. Full non-POCO (hongkong / Xiaomi 18 Pro) donor cleanup without touching .cil
   SELinux inputs so precompiled_sepolicy stays synced without adb secilc.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dex_mutator as dm  # noqa: E402
from patch_miuikamera import sign_apk_v2  # noqa: E402

WORK = Path("/home/kiki/port-rom/work")
ROM = WORK / "port" / "ROM"
MUNCH_ASSETS = WORK / "munch-assets"
BACKUP = WORK / "backups" / "f4-charge-smooth-clean-20261121"
DEBLOAT_BACKUP = WORK / "debloat-backup"
REPORTS_JSON = WORK / "reports" / "debloat-light.json"
PKG_JSON = WORK / "recovery-package" / "DEBLOAT-LIGHT.json"
OUT_REPORT = WORK / "reports" / "f4-charge-smooth-clean-20261121.json"


# ---------------------------------------------------------------------------
# Extended Dalvik Assembler
# ---------------------------------------------------------------------------

class KiAsm(dm.Asm):
    """Adds 32-bit int const, boolean array/field, 2-reg compare branch, and cast helpers."""

    def const_32(self, r: int, imm: int) -> "KiAsm":
        assert 0 <= r < 16
        return self._emit(3, "u3", 0x14 | (r << 8), imm & 0xFFFF, (imm >> 16) & 0xFFFF)

    def move(self, dst: int, src: int) -> "KiAsm":
        assert 0 <= dst < 16 and 0 <= src < 16
        return self._emit(1, "u1", 0x01 | (dst << 8) | (src << 12))

    def int_to_long(self, dst: int, src: int) -> "KiAsm":
        assert 0 <= dst < 16 and 0 <= src < 16
        return self._emit(1, "u1", 0x81 | (dst << 8) | (src << 12))

    def long_to_int(self, dst: int, src: int) -> "KiAsm":
        assert 0 <= dst < 16 and 0 <= src < 16
        return self._emit(1, "u1", 0x84 | (dst << 8) | (src << 12))

    def sget_bool(self, dst: int, cls: str, fn: str, ft: str = "Z") -> "KiAsm":
        return self._emit(2, "fld", 0x63 | (dst << 8), self._reg_fld(cls, fn, ft))

    def sput_bool(self, src: int, cls: str, fn: str, ft: str = "Z") -> "KiAsm":
        return self._emit(2, "fld", 0x6A | (src << 8), self._reg_fld(cls, fn, ft))

    def if_ge(self, a: int, b: int, lbl: str) -> "KiAsm":
        assert 0 <= a < 16 and 0 <= b < 16
        return self._emit(2, "br16", 0x35 | (a << 8) | (b << 12), lbl)

    def if_lt(self, a: int, b: int, lbl: str) -> "KiAsm":
        assert 0 <= a < 16 and 0 <= b < 16
        return self._emit(2, "br16", 0x34 | (a << 8) | (b << 12), lbl)

    def if_gtz(self, r: int, lbl: str) -> "KiAsm":
        return self._ifz(0x3C, r, lbl)

    def if_gez(self, r: int, lbl: str) -> "KiAsm":
        return self._ifz(0x3B, r, lbl)

    def invoke_static_range(self, start_reg: int, count: int, cls: str, name: str, ret: str, params: tuple[str, ...]) -> "KiAsm":
        assert 0 <= count <= 255 and 0 <= start_reg <= 65535
        return self._emit(3, "mth_range", 0x77 | (count << 8), start_reg, self._reg_mth(cls, name, ret, params))

    def assemble(self, ctx=None):
        units: list[int] = []
        for kind, data in self._ops:
            u = data[0]
            if kind == "u1":
                units.append(data[1])
            elif kind == "u2":
                units.extend((data[1], data[2]))
            elif kind == "u3":
                units.extend((data[1], data[2], data[3]))
            elif kind == "mth_range":
                mid = ctx["m"][data[3]] if ctx is not None else data[3]
                units.extend((data[1], mid, data[2]))
            elif kind == "str":
                sid = ctx["s"][data[2]] if ctx is not None else data[2]
                assert sid < 65536, f"string idx overflow: {sid}"
                units.extend((0x1A | (data[1] << 8), sid))
            elif kind == "type":
                tid = ctx["t"][data[2]] if ctx is not None else data[2]
                units.extend((data[1], tid))
            elif kind == "fld":
                fid = ctx["f"][data[2]] if ctx is not None else data[2]
                units.extend((data[1], fid))
            elif kind == "mth":
                op, regs, mkey = data[1], data[2], data[3]
                mid = ctx["m"][mkey] if ctx is not None else mkey
                n = len(regs)
                p = (list(regs) + [0] * 5)[:5]
                units.extend((op | (((n << 4) | p[4]) << 8), mid, p[0] | (p[1] << 4) | (p[2] << 8) | (p[3] << 12)))
            elif kind == "br16":
                rel = self._labels[data[2]] - u
                assert -32768 <= rel <= 32767
                units.extend((data[1], rel & 0xFFFF))
            else:
                raise ValueError(kind)

        tries = []
        handlers = []
        for s_lbl, e_lbl, pairs, ca_lbl in self._tries:
            sa = self._labels[s_lbl]
            ea = self._labels[e_lbl]
            hp = [(td, self._labels[hl]) for td, hl in pairs]
            ca = self._labels[ca_lbl] if ca_lbl is not None else None
            handlers.append((hp, ca))
            tries.append((sa, ea - sa, len(handlers) - 1))
        return units, tries, handlers


# ---------------------------------------------------------------------------
# Helpers: Backups, ZIP/JAR/APK repacking, Props
# ---------------------------------------------------------------------------

def backup_original(rel: str) -> Path:
    """Copy ROM/rel -> BACKUP/rel once if not yet present; always return backup path."""
    b = BACKUP / rel
    if not b.exists():
        src = ROM / rel
        assert src.exists(), f"Missing source for backup: {src}"
        b.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, b)
    return b


def strip_fsv_and_oat(target_file: Path) -> None:
    parent = target_file.parent
    for suffix in (".fsv_meta", ".prof", ".prof.fsv_meta"):
        p = Path(str(target_file) + suffix)
        if p.exists() or p.is_symlink():
            p.unlink()
    oat = parent / "oat"
    if oat.is_dir():
        if target_file.name.endswith(".apk"):
            shutil.rmtree(oat, ignore_errors=True)
        else:
            stem = target_file.stem
            for sub in oat.rglob(f"{stem}.*"):
                if sub.is_file() or sub.is_symlink():
                    sub.unlink()


def rewrite_jar_dexes(src_jar: Path, dst_jar: Path, mutators: dict[str, callable]) -> None:
    tmp = dst_jar.with_suffix(".jar.tmp")
    written = set()
    with zipfile.ZipFile(src_jar, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            if info.filename in mutators:
                raw = mutators[info.filename](raw)
                dm.verify_dex_strict(raw)
                written.add(info.filename)
            ni = zipfile.ZipInfo(info.filename, date_time=(2009, 1, 1, 0, 0, 0))
            ni.compress_type = zipfile.ZIP_STORED if info.filename.endswith(".dex") else info.compress_type
            ni.external_attr = info.external_attr
            if ni.compress_type == zipfile.ZIP_STORED:
                hdr_end = zout.fp.tell() + 30 + len(ni.filename.encode("utf-8"))
                pad = (4 - (hdr_end % 4)) % 4
                ni.extra = b"\x00" * pad
            zout.writestr(ni, raw)
        for name, fn in mutators.items():
            if name not in written:
                raw = fn(b"")
                dm.verify_dex_strict(raw)
                ni = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
                ni.compress_type = zipfile.ZIP_STORED
                hdr_end = zout.fp.tell() + 30 + len(name.encode("utf-8"))
                pad = (4 - (hdr_end % 4)) % 4
                ni.extra = b"\x00" * pad
                zout.writestr(ni, raw)
    tmp.replace(dst_jar)
    strip_fsv_and_oat(dst_jar)


def rewrite_apk_preserving_sigblock(src_apk: Path, dst_apk: Path, overrides: dict[str, bytes]) -> None:
    """
    Rebuild APK with 4KB-aligned ZIP_STORED entries (.dex/.arsc/.so) and splice
    the original V2/V3 APK Signature Block cleanly so Xiaomi's genuine certificate
    remains intact under built-in CorePatch.
    """
    orig = src_apk.read_bytes()
    eocd = orig.rfind(b"\x50\x4b\x05\x06")
    assert eocd >= 0
    cd_sz, cd_off = struct.unpack_from("<II", orig, eocd + 12)
    idx = orig.rfind(b"APK Sig Block 42", 0, cd_off)
    assert idx >= 8 and idx + 16 == cd_off, f"Expected APK Sig Block directly before CD in {src_apk}"
    blk_sz = struct.unpack_from("<Q", orig, idx - 8)[0]
    blk_start = idx + 16 - blk_sz - 8
    sig_block = orig[blk_start:cd_off]
    assert len(sig_block) % 4096 == 0, len(sig_block)

    tmp = dst_apk.with_suffix(".apk.tmp")
    with zipfile.ZipFile(src_apk, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for info in zin.infolist():
            name = info.filename
            data = overrides[name] if name in overrides else zin.read(name)
            if name in overrides and name.endswith(".dex"):
                dm.verify_dex_strict(data)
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
    eocd2 = raw.rfind(b"\x50\x4b\x05\x06")
    cd2_sz, cd2_off = struct.unpack_from("<II", raw, eocd2 + 12)
    assert cd2_off + cd2_sz == eocd2
    sec1 = raw[:cd2_off]
    sec3 = raw[cd2_off:eocd2]
    new_eocd = bytearray(raw[eocd2:])
    struct.pack_into("<I", new_eocd, 16, cd2_off + len(sig_block))
    dst_apk.write_bytes(sec1 + sig_block + sec3 + bytes(new_eocd))
    strip_fsv_and_oat(dst_apk)


def update_props_file(path: Path, sets: dict[str, str], removes: set[str] = ()) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    out = []
    seen = set()
    for line in lines:
        if "=" in line and not line.lstrip().startswith("#"):
            k = line.split("=", 1)[0]
            if k in removes:
                continue
            if k in sets:
                if k not in seen:
                    out.append(f"{k}={sets[k]}")
                    seen.add(k)
                continue
        out.append(line)
    for k, v in sets.items():
        if k not in seen:
            out.append(f"{k}={v}")
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def build_miui_services_classes3() -> bytes:
    b = dm.DexBuilder()

    # ---- Class 1: com.android.server.KiChargeBridge ----
    cls_cb = "Lcom/android/server/KiChargeBridge;"
    cls_bh = "Lcom/android/server/MiuiBatteryServiceImpl$BatteryHandler;"
    cls_bs = "Lcom/android/server/MiuiBatteryServiceImpl;"
    cls_imc = "Lmiui/util/IMiCharge;"
    cls_ctx = "Landroid/content/Context;"
    cls_int = "Landroid/content/Intent;"
    cls_uh = "Landroid/os/UserHandle;"
    cls_str = "Ljava/lang/String;"

    def mk(fn):
        a = KiAsm(b)
        fn(a)
        return lambda ctx, _a=a: _a.assemble(ctx)

    def emit_parse_int(a):
        # static parseInt(String s, int fallback) -> int (regs=4, ins=2 -> v2=s, v3=fallback)
        a.if_eqz(2, "fallback")
        a.label("t0")
        a.invoke_virtual([2], cls_str, "trim", cls_str, ())
        a.move_result_obj(0)
        a.invoke_virtual([0], cls_str, "length", "I", ())
        a.move_result(1)
        a.if_eqz(1, "fallback")
        a.invoke_static([0], "Ljava/lang/Integer;", "parseInt", "I", (cls_str,))
        a.move_result(0)
        a.label("t1")
        a.return_val(0)
        a.label("catch")
        a.move_exception(0)
        a.label("fallback")
        a.return_val(3)
        a.try_catch("t0", "t1", catch_all="catch")

    def emit_get_power_max(a):
        # static getPowerMax(IMiCharge) -> int (regs=4, ins=1 -> v3=mc)
        a.const_4(2, -1)
        a.if_eqz(3, "ret_neg1")
        a.invoke_virtual([3], cls_imc, "getChargingPowerMax", cls_str, ())
        a.move_result_obj(0)
        a.invoke_static([0, 2], cls_cb, "parseInt", "I", (cls_str, "I"))
        a.move_result(0)
        a.if_gtz(0, "ret_val")
        a.invoke_virtual([3], cls_imc, "getPdApdoMax", cls_str, ())
        a.move_result_obj(0)
        a.invoke_static([0, 2], cls_cb, "parseInt", "I", (cls_str, "I"))
        a.move_result(0)
        a.if_gtz(0, "ret_val")
        a.label("ret_neg1")
        a.return_val(2)
        a.label("ret_val")
        a.return_val(0)

    def emit_send_sticky(a):
        # static sendSticky(Context ctx, Intent intent) -> void (regs=4, ins=2 -> v2=ctx, v3=intent)
        a.if_eqz(2, "ret")
        a.if_eqz(3, "ret")
        a.label("t0")
        a.const_32(0, 822083584)
        a.invoke_virtual([3, 0], cls_int, "addFlags", cls_int, ("I",))
        a.sget_obj(0, cls_uh, "ALL", cls_uh)
        a.invoke_virtual([2, 3, 0], cls_ctx, "sendStickyBroadcastAsUser", "V", (cls_int, cls_uh))
        a.label("t1")
        a.goto("ret")
        a.label("catch")
        a.move_exception(0)
        a.label("ret")
        a.return_void()
        a.try_catch("t0", "t1", catch_all="catch")

    def emit_on_quick_charge(a):
        # static onQuickCharge(BatteryHandler h, Intent i) -> void (regs=10, ins=2 -> v8=h, v9=i)
        a.iget_obj(0, 8, cls_bh, "this$0", cls_bs)
        a.invoke_static([0], cls_bs, "-$$Nest$fgetmContext", cls_ctx, (cls_bs,))
        a.move_result_obj(1)  # ctx
        a.invoke_static([0], cls_bs, "-$$Nest$fgetmPlugType", "I", (cls_bs,))
        a.move_result(2)  # plug
        a.const_4(3, -1)
        a.const_str(4, "miui.intent.extra.quick_charge_type")
        a.invoke_virtual([9, 4, 3], cls_int, "getIntExtra", "I", (cls_str, "I"))
        a.move_result(4)  # qc
        a.const_str(5, "miui.intent.extra.POWER_MAX")
        a.invoke_virtual([9, 5, 3], cls_int, "getIntExtra", "I", (cls_str, "I"))
        a.move_result(5)  # pw
        a.const_str(6, "miui.intent.extra.PD_VERIFIED")
        a.invoke_virtual([9, 6, 3], cls_int, "getIntExtra", "I", (cls_str, "I"))
        a.move_result(6)  # pd

        a.if_gtz(2, "check_qc")
        a.goto("clear")
        a.label("check_qc")
        a.const_4(7, 2)
        a.if_lt(4, 7, "clear")
        a.const_16(7, 50)
        a.if_lt(5, 7, "clear")

        # Promote quick_charge_type -> 4 and ensure PD_VERIFIED=1 if <= 0
        a.const_str(2, "miui.intent.extra.quick_charge_type")
        a.const_4(3, 4)
        a.invoke_virtual([9, 2, 3], cls_int, "putExtra", cls_int, (cls_str, "I"))
        a.if_gtz(6, "mark")
        a.const_str(2, "miui.intent.extra.PD_VERIFIED")
        a.const_4(3, 1)
        a.invoke_virtual([9, 2, 3], cls_int, "putExtra", cls_int, (cls_str, "I"))
        a.label("mark")
        a.const_4(2, 1)
        a.sput_bool(2, cls_cb, "sPromoted", "Z")
        a.goto("send")

        a.label("clear")
        a.const_4(2, 0)
        a.sput_bool(2, cls_cb, "sPromoted", "Z")
        a.label("send")
        a.invoke_static([1, 9], cls_cb, "sendSticky", "V", (cls_ctx, cls_int))
        a.return_void()

    def emit_on_soc_decimal(a):
        # static onSocDecimal(BatteryHandler h, Intent i) -> void (regs=10, ins=2 -> v8=h, v9=i)
        a.iget_obj(0, 8, cls_bh, "this$0", cls_bs)
        a.invoke_static([0], cls_bs, "-$$Nest$fgetmContext", cls_ctx, (cls_bs,))
        a.move_result_obj(1)  # ctx
        a.invoke_static([1, 9], cls_cb, "sendSticky", "V", (cls_ctx, cls_int))

        a.invoke_static([0], cls_bs, "-$$Nest$fgetmPlugType", "I", (cls_bs,))
        a.move_result(2)
        a.if_gtz(2, "chk_promoted")
        a.const_4(2, 0)
        a.sput_bool(2, cls_cb, "sPromoted", "Z")
        a.return_void()

        a.label("chk_promoted")
        a.sget_bool(2, cls_cb, "sPromoted", "Z")
        a.if_eqz(2, "do_check")
        a.return_void()

        a.label("do_check")
        a.invoke_static([0], cls_bs, "-$$Nest$fgetmMiCharge", cls_imc, (cls_bs,))
        a.move_result_obj(2)  # miCharge
        a.invoke_static([2], cls_cb, "getPowerMax", "I", (cls_imc,))
        a.move_result(3)  # pw
        a.const_16(4, 50)
        a.if_lt(3, 4, "done")

        a.const_4(4, 1)
        a.sput_bool(4, cls_cb, "sPromoted", "Z")
        a.new_instance(4, cls_int)
        a.const_str(5, "miui.intent.action.ACTION_QUICK_CHARGE_TYPE")
        a.invoke_direct([4, 5], cls_int, "<init>", "V", (cls_str,))

        a.const_str(5, "miui.intent.extra.quick_charge_type")
        a.const_4(6, 4)
        a.invoke_virtual([4, 5, 6], cls_int, "putExtra", cls_int, (cls_str, "I"))

        a.const_str(5, "miui.intent.extra.POWER_MAX")
        a.invoke_virtual([4, 5, 3], cls_int, "putExtra", cls_int, (cls_str, "I"))

        a.const_4(6, -1)
        a.invoke_virtual([2], cls_imc, "getCarChargingType", cls_str, ())
        a.move_result_obj(5)
        a.invoke_static([5, 6], cls_cb, "parseInt", "I", (cls_str, "I"))
        a.move_result(5)
        a.const_str(7, "miui.intent.extra.CAR_CHARGE")
        a.invoke_virtual([4, 7, 5], cls_int, "putExtra", cls_int, (cls_str, "I"))

        a.const_4(6, 0)
        a.invoke_virtual([2], cls_imc, "getPdAuthentication", cls_str, ())
        a.move_result_obj(5)
        a.invoke_static([5, 6], cls_cb, "parseInt", "I", (cls_str, "I"))
        a.move_result(5)
        a.if_gtz(5, "put_pd")
        a.const_4(5, 1)
        a.label("put_pd")
        a.const_str(7, "miui.intent.extra.PD_VERIFIED")
        a.invoke_virtual([4, 7, 5], cls_int, "putExtra", cls_int, (cls_str, "I"))

        a.invoke_static([1, 4], cls_cb, "sendSticky", "V", (cls_ctx, cls_int))
        a.label("done")
        a.return_void()

    b.add_class(
        cls_cb, "Ljava/lang/Object;", 0x1,
        static_fields=[("sPromoted", "Z", 0xA)],
        direct_methods=[
            {"name": "parseInt", "ret": "I", "params": [cls_str, "I"], "acc": 0xA, "regs": 4, "outs": 1, "static": True, "emit": mk(emit_parse_int)},
            {"name": "getPowerMax", "ret": "I", "params": [cls_imc], "acc": 0x9, "regs": 4, "outs": 2, "static": True, "emit": mk(emit_get_power_max)},
            {"name": "sendSticky", "ret": "V", "params": [cls_ctx, cls_int], "acc": 0xA, "regs": 4, "outs": 3, "static": True, "emit": mk(emit_send_sticky)},
            {"name": "onQuickCharge", "ret": "V", "params": [cls_bh, cls_int], "acc": 0x9, "regs": 10, "outs": 3, "static": True, "emit": mk(emit_on_quick_charge)},
            {"name": "onSocDecimal", "ret": "V", "params": [cls_bh, cls_int], "acc": 0x9, "regs": 10, "outs": 3, "static": True, "emit": mk(emit_on_soc_decimal)},
        ],
    )

    # ---- Class 2: com.projectki.UniperfBridge ----
    cls_ub = "Lcom/projectki/UniperfBridge;"
    cls_bf = "Landroid/util/BoostFramework;"

    def emit_get_boost(a):
        # static getBoost() -> BoostFramework (regs=2, ins=0, outs=1)
        a.sget_obj(0, cls_ub, "sBoost", cls_bf)
        a.if_eqz(0, "try_init")
        a.return_obj(0)
        a.label("try_init")
        a.label("t0")
        a.new_instance(0, cls_bf)
        a.invoke_direct([0], cls_bf, "<init>", "V", ())
        a.sput_obj(0, cls_ub, "sBoost", cls_bf)
        a.label("t1")
        a.return_obj(0)
        a.label("catch")
        a.move_exception(0)
        a.const_4(0, 0)
        a.return_obj(0)
        a.try_catch("t0", "t1", catch_all="catch")

    def emit_ub_init(a):
        a.invoke_static([], cls_ub, "getBoost", cls_bf, ())
        a.move_result_obj(0)
        a.if_eqz(0, "no")
        a.const_4(0, 1)
        a.return_val(0)
        a.label("no")
        a.const_4(0, 0)
        a.return_val(0)

    def emit_ub_hint(a):
        # hint(J handleId, I hintId, I hinttype, I duration, String userData) -> J
        # regs=9, ins=6 -> v3,v4=handleId; v5=hintId; v6=hinttype; v7=duration; v8=userData
        a.invoke_static([], cls_ub, "getBoost", cls_bf, ())
        a.move_result_obj(0)
        a.if_eqz(0, "fail")
        a.if_lez(7, "use_neg1")
        a.move(1, 7)
        a.goto("t0")
        a.label("use_neg1")
        a.const_4(1, -1)
        a.label("t0")
        a.invoke_virtual([0, 5, 8, 1, 6], cls_bf, "perfHint", "I", ("I", cls_str, "I", "I"))
        a.move_result(0)
        a.if_gtz(0, "ok")
        a.goto("fail")
        a.label("ok")
        a.int_to_long(0, 0)
        a.label("t1")
        a.return_wide(0)
        a.label("catch")
        a.move_exception(0)
        a.label("fail")
        a.const_wide_16(0, -1)
        a.return_wide(0)
        a.try_catch("t0", "t1", catch_all="catch")

    def emit_ub_lock(a):
        # lockAcquire(J handleId, I duration, int[] list) -> J (regs=7, ins=4 -> v3,v4=h; v5=dur; v6=list)
        a.if_eqz(6, "fail")
        a.invoke_static([], cls_ub, "getBoost", cls_bf, ())
        a.move_result_obj(0)
        a.if_eqz(0, "fail")
        a.label("t0")
        a.invoke_virtual([0, 5, 6], cls_bf, "perfLockAcquire", "I", ("I", "[I"))
        a.move_result(0)
        a.if_gtz(0, "ok")
        a.goto("fail")
        a.label("ok")
        a.int_to_long(0, 0)
        a.label("t1")
        a.return_wide(0)
        a.label("catch")
        a.move_exception(0)
        a.label("fail")
        a.const_wide_16(0, -1)
        a.return_wide(0)
        a.try_catch("t0", "t1", catch_all="catch")

    def emit_ub_release(a):
        # release(J handleId) -> Z (regs=5, ins=2 -> v3,v4=handleId)
        a.const_wide_16(0, 0)
        a.cmp_long(0, 3, 0)
        a.if_gtz(0, "go")
        a.goto("fail")
        a.label("go")
        a.invoke_static([], cls_ub, "getBoost", cls_bf, ())
        a.move_result_obj(0)
        a.if_eqz(0, "fail")
        a.label("t0")
        a.long_to_int(1, 3)
        a.invoke_virtual([0, 1], cls_bf, "perfLockReleaseHandler", "I", ("I",))
        a.move_result(0)
        a.if_gez(0, "fail")
        a.const_4(0, 1)
        a.label("t1")
        a.return_val(0)
        a.label("catch")
        a.move_exception(0)
        a.label("fail")
        a.const_4(0, 0)
        a.return_val(0)
        a.try_catch("t0", "t1", catch_all="catch")

    def emit_ub_feedback(a):
        # getFeedbackExtn(I req, String pkg, I numArgs, int[] list) -> I (regs=6, ins=4 -> v2..v5)
        a.invoke_static([], cls_ub, "getBoost", cls_bf, ())
        a.move_result_obj(0)
        a.if_eqz(0, "fail")
        a.label("t0")
        a.invoke_virtual([0, 2, 3, 4, 5], cls_bf, "perfGetFeedbackExtn", "I", ("I", cls_str, "I", "[I"))
        a.move_result(0)
        a.label("t1")
        a.return_val(0)
        a.label("catch")
        a.move_exception(0)
        a.label("fail")
        a.const_4(0, -1)
        a.return_val(0)
        a.try_catch("t0", "t1", catch_all="catch")

    def emit_ub_prop(a):
        # getProp(String prop, String defVal) -> String (regs=4, ins=2 -> v2=prop, v3=defVal)
        a.invoke_static([], cls_ub, "getBoost", cls_bf, ())
        a.move_result_obj(0)
        a.if_eqz(0, "fail")
        a.label("t0")
        a.invoke_virtual([0, 2, 3], cls_bf, "perfGetProp", cls_str, (cls_str, cls_str))
        a.move_result_obj(0)
        a.label("t1")
        a.return_obj(0)
        a.label("catch")
        a.move_exception(0)
        a.label("fail")
        a.return_obj(3)
        a.try_catch("t0", "t1", catch_all="catch")

    b.add_class(
        cls_ub, "Ljava/lang/Object;", 0x1,
        static_fields=[("sBoost", cls_bf, 0xA)],
        direct_methods=[
            {"name": "getBoost", "ret": cls_bf, "params": [], "acc": 0xA, "regs": 2, "outs": 1, "static": True, "emit": mk(emit_get_boost)},
            {"name": "init", "ret": "Z", "params": [], "acc": 0x9, "regs": 1, "outs": 0, "static": True, "emit": mk(emit_ub_init)},
            {"name": "hint", "ret": "J", "params": ["J", "I", "I", "I", cls_str], "acc": 0x9, "regs": 9, "outs": 5, "static": True, "emit": mk(emit_ub_hint)},
            {"name": "lockAcquire", "ret": "J", "params": ["J", "I", "[I"], "acc": 0x9, "regs": 7, "outs": 3, "static": True, "emit": mk(emit_ub_lock)},
            {"name": "release", "ret": "Z", "params": ["J"], "acc": 0x9, "regs": 5, "outs": 2, "static": True, "emit": mk(emit_ub_release)},
            {"name": "getFeedbackExtn", "ret": "I", "params": ["I", cls_str, "I", "[I"], "acc": 0x9, "regs": 6, "outs": 5, "static": True, "emit": mk(emit_ub_feedback)},
            {"name": "getProp", "ret": cls_str, "params": [cls_str, cls_str], "acc": 0x9, "regs": 4, "outs": 3, "static": True, "emit": mk(emit_ub_prop)},
        ],
    )
    return b.build()


def find_ci(d: dm.DexMutator, cls: str, mn: str, params: tuple[str, ...]):
    cd = d._find_class_def(cls)
    smap = {i: dm.decode_mutf8_item(s) for i, s in enumerate(d.strings)}
    for mid, _, coff in d.class_data_by_off[cd[6]]["dmethods"] + d.class_data_by_off[cd[6]]["vmethods"]:
        if smap[d.methods[mid][2]] == mn:
            _, rt, pts = d.protos[d.methods[mid][1]]
            pt = tuple(smap[d.types[t]] for t in pts)
            if pt == params:
                return d.code_by_off[coff], smap[d.types[rt]]
    raise KeyError(f"{cls}->{mn}{params}")


def clear_tries_on_edited(d: dm.DexMutator, cls: str, mn: str, params: tuple[str, ...], ret: str) -> None:
    entry = d._find_method_entry(cls, mn, ret, params)
    ck = entry[2]
    assert ck < 0
    ci = d.edited_codes[ck]["code"]
    ci.tries = []
    ci.handlers = []


def patch_miui_services() -> dict:
    rel = "system_ext/framework/miui-services.jar"
    bak = backup_original(rel)
    cls_cb = "Lcom/android/server/KiChargeBridge;"
    cls_ub = "Lcom/projectki/UniperfBridge;"
    cls_bh = "Lcom/android/server/MiuiBatteryServiceImpl$BatteryHandler;"
    cls_bs = "Lcom/android/server/MiuiBatteryServiceImpl;"

    def mut_c0(raw: bytes) -> bytes:
        d = dm.DexMutator(raw)
        smap = {i: dm.decode_mutf8_item(s) for i, s in enumerate(d.strings)}

        # 1) BatteryHandler.getChargingPowerMax()I -> delegate to KiChargeBridge.getPowerMax
        ci_pw, _ = find_ci(d, cls_bh, "getChargingPowerMax", ())
        a_pw = KiAsm(d)
        a_pw.iget_obj(0, 2, cls_bh, "this$0", cls_bs)
        a_pw.invoke_static([0], cls_bs, "-$$Nest$fgetmMiCharge", "Lmiui/util/IMiCharge;", (cls_bs,))
        a_pw.move_result_obj(0)
        a_pw.invoke_static([0], cls_cb, "getPowerMax", "I", ("Lmiui/util/IMiCharge;",))
        a_pw.move_result(0)
        a_pw.return_val(0)
        d.patch_method_at(cls_bh, "getChargingPowerMax", "I", (), a_pw.units(), at_u=0, replace_units=len(ci_pw.units))

        # 2) BatteryHandler.handleMessage(Message): replace exact 3-unit sendStickyBroadcast(v0)
        #    for ACTION_SOC_DECIMAL and ACTION_QUICK_CHARGE_TYPE with KiChargeBridge calls (0 offset shifts)
        ci_hm, _ = find_ci(d, cls_bh, "handleMessage", ("Landroid/os/Message;",))
        insns = dm._decode_insns(ci_hm.units)
        seen_action = None
        soc_send_u = None
        qc_send_u = None
        for pos, kind, words in insns:
            if kind in ("s16", "s32"):
                sid = words[1] if kind == "s16" else (words[1] | (words[2] << 16))
                s = smap[sid]
                if s in ("miui.intent.action.ACTION_SOC_DECIMAL", "miui.intent.action.ACTION_QUICK_CHARGE_TYPE"):
                    seen_action = s
                elif s in ("miui.intent.action.ACTION_HVDCP_TYPE", "miui.intent.action.ACTION_SHUTDOWN_DELAY"):
                    seen_action = None
            elif kind == "m16" and seen_action is not None:
                mc, _, mn = d.methods[words[1]]
                if smap[d.types[mc]] == cls_bh and smap[mn] == "sendStickyBroadcast":
                    assert len(words) == 3 and words[0] == 0x2070 and words[2] == 0x000B, f"Unexpected sendStickyBroadcast: {words}"
                    if seen_action == "miui.intent.action.ACTION_SOC_DECIMAL":
                        soc_send_u = pos
                    elif seen_action == "miui.intent.action.ACTION_QUICK_CHARGE_TYPE":
                        qc_send_u = pos
                    seen_action = None
        assert soc_send_u is not None and qc_send_u is not None, (soc_send_u, qc_send_u)

        mid_soc = d.ensure_method(cls_cb, "onSocDecimal", "V", (cls_bh, "Landroid/content/Intent;"))
        mid_qc = d.ensure_method(cls_cb, "onQuickCharge", "V", (cls_bh, "Landroid/content/Intent;"))
        # Original words[2]=0x000B means regs {v11, v0}; static call with same regs keeps words[2]==0x000B.
        d.patch_method_at(cls_bh, "handleMessage", "V", ("Landroid/os/Message;",), [0x2071, mid_soc, 0x000B], at_u=soc_send_u, replace_units=3)
        # Re-find second handleMessage after queuing? No, wait: patch_method_at clones entry each time, so combine!
        ci_hm2 = d.edited_codes[d._find_method_entry(cls_bh, "handleMessage", "V", ("Landroid/os/Message;",))[2]]
        # Instead apply both sequentially on two Mutator passes or manually in ci_hm copy
        # Easier: build twice cleanly or update ci_hm.units for second site:
        # Note patch_method_at clones original code_item each call; run second pass right after build().

        # 3) SystemServerImpl.addExtraServices: NOP LocationPolicyManagerService$Lifecycle & PowerConsumptionService
        ci_ss, _ = find_ci(d, "Lcom/android/server/SystemServerImpl;", "addExtraServices", ("Landroid/content/Context;", "Z"))
        ss_insns = dm._decode_insns(ci_ss.units)
        dead_targets = {
            "com.android.server.location.LocationPolicyManagerService$Lifecycle",
            "com.android.server.powerconsumpiton.PowerConsumptionService",
        }
        nop_sites = []
        for idx, (pos, kind, words) in enumerate(ss_insns):
            if kind in ("s16", "s32"):
                sid = words[1] if kind == "s16" else (words[1] | (words[2] << 16))
                if smap[sid] in dead_targets:
                    npos, nkind, nwords = ss_insns[idx + 1]
                    mc, _, mn = d.methods[nwords[1]]
                    assert smap[mn] == "startService", f"Unexpected next insn after {smap[sid]}"
                    nop_sites.append((pos, len(words) + len(nwords)))
        assert len(nop_sites) == 2, f"Expected 2 dead services, got {nop_sites}"

        buf = bytearray(d.build())
        # Second pass on built DEX for qc_send_u
        d2 = dm.DexMutator(bytes(buf))
        ci_hm2, _ = find_ci(d2, cls_bh, "handleMessage", ("Landroid/os/Message;",))
        assert ci_hm2.units[qc_send_u] == 0x2070 and ci_hm2.units[qc_send_u + 2] == 0x000B
        mid_qc2 = d2.ensure_method(cls_cb, "onQuickCharge", "V", (cls_bh, "Landroid/content/Intent;"))
        d2.patch_method_at(cls_bh, "handleMessage", "V", ("Landroid/os/Message;",), [0x2071, mid_qc2, 0x000B], at_u=qc_send_u, replace_units=3)
        buf = bytearray(d2.build())

        # Fixed-length in-place NOPs on SystemServerImpl.addExtraServices
        d3 = dm.DexMutator(bytes(buf))
        smap3 = {i: dm.decode_mutf8_item(s) for i, s in enumerate(d3.strings)}
        ci_ss3, _ = find_ci(d3, "Lcom/android/server/SystemServerImpl;", "addExtraServices", ("Landroid/content/Context;", "Z"))
        ss_entry = d3._find_method_entry("Lcom/android/server/SystemServerImpl;", "addExtraServices", "V", ("Landroid/content/Context;", "Z"))
        ss_coff = ss_entry[2]
        nop_sites3 = []
        ss_insns3 = dm._decode_insns(ci_ss3.units)
        for idx, (pos, kind, words) in enumerate(ss_insns3):
            if kind in ("s16", "s32"):
                sid = words[1] if kind == "s16" else (words[1] | (words[2] << 16))
                if smap3[sid] in dead_targets:
                    _, _, nwords = ss_insns3[idx + 1]
                    assert smap3[d3.methods[nwords[1]][2]] == "startService"
                    nop_sites3.append((pos, len(words) + len(nwords)))
        assert len(nop_sites3) == 2
        for pos, ucnt in nop_sites3:
            for u in range(pos, pos + ucnt):
                struct.pack_into("<H", buf, ss_coff + 16 + u * 2, 0x0000)
        buf[12:32] = hashlib.sha1(buf[32:]).digest()
        struct.pack_into("<I", buf, 8, dm.zlib.adler32(buf[12:]) & 0xFFFFFFFF)
        return bytes(buf)

    def mut_c1(raw: bytes) -> bytes:
        d = dm.DexMutator(raw)
        cls_uc = "Lcom/xiaomi/uniperf/UniperfClient;"
        # 1. getUniperfservice()Z -> UniperfBridge.init()
        ci, rt = find_ci(d, cls_uc, "getUniperfservice", ())
        a = KiAsm(d)
        a.invoke_static([], cls_ub, "init", "Z", ())
        a.move_result(0)
        a.return_val(0)
        d.patch_method_at(cls_uc, "getUniperfservice", rt, (), a.units(), at_u=0, replace_units=len(ci.units))
        clear_tries_on_edited(d, cls_uc, "getUniperfservice", (), rt)

        def mv16(asm_obj, dst, src):
            asm_obj._emit(2, "u2", (dst << 8) | 0x02, src)

        def mvw16(asm_obj, dst, src):
            asm_obj._emit(2, "u2", (dst << 8) | 0x05, src)

        def mvo16(asm_obj, dst, src):
            asm_obj._emit(2, "u2", (dst << 8) | 0x08, src)

        # 2. UniperfHint(JIIILjava/lang/String;)J (p0=this; p1=(+1,+2); p2=+3; p3=+4; p4=+5; p5=+6)
        p_hint = ("J", "I", "I", "I", "Ljava/lang/String;")
        ci, rt = find_ci(d, cls_uc, "UniperfHint", p_hint)
        p0 = ci.registers_size - ci.ins_size
        a = KiAsm(d)
        mvw16(a, 0, p0 + 1)
        mv16(a, 2, p0 + 3)
        mv16(a, 3, p0 + 4)
        mv16(a, 4, p0 + 5)
        mvo16(a, 5, p0 + 6)
        a.invoke_static_range(0, 6, cls_ub, "hint", "J", p_hint)
        a.move_result_wide(0)
        a.return_wide(0)
        d.patch_method_at(cls_uc, "UniperfHint", rt, p_hint, a.units(), at_u=0, replace_units=len(ci.units), new_outs=6)
        clear_tries_on_edited(d, cls_uc, "UniperfHint", p_hint, rt)

        # 3. UniperfLockAcquire(JI[I)J (p0=this; p1=(+1,+2); p2=+3; p3=+4)
        p_lock = ("J", "I", "[I")
        ci, rt = find_ci(d, cls_uc, "UniperfLockAcquire", p_lock)
        p0 = ci.registers_size - ci.ins_size
        a = KiAsm(d)
        mvw16(a, 0, p0 + 1)
        mv16(a, 2, p0 + 3)
        mvo16(a, 3, p0 + 4)
        a.invoke_static([0, 1, 2, 3], cls_ub, "lockAcquire", "J", p_lock)
        a.move_result_wide(0)
        a.return_wide(0)
        d.patch_method_at(cls_uc, "UniperfLockAcquire", rt, p_lock, a.units(), at_u=0, replace_units=len(ci.units), new_outs=4)
        clear_tries_on_edited(d, cls_uc, "UniperfLockAcquire", p_lock, rt)

        # 4. UniperfRelease(J)Z (p0=this; p1=(+1,+2))
        p_rel = ("J",)
        ci, rt = find_ci(d, cls_uc, "UniperfRelease", p_rel)
        p0 = ci.registers_size - ci.ins_size
        a = KiAsm(d)
        mvw16(a, 0, p0 + 1)
        a.invoke_static([0, 1], cls_ub, "release", "Z", p_rel)
        a.move_result(0)
        a.return_val(0)
        d.patch_method_at(cls_uc, "UniperfRelease", rt, p_rel, a.units(), at_u=0, replace_units=len(ci.units), new_outs=2)
        clear_tries_on_edited(d, cls_uc, "UniperfRelease", p_rel, rt)

        # 5. perfGetFeedbackExtn(ILjava/lang/String;I[I)I (p0=this; p1=+1; p2=+2; p3=+3; p4=+4)
        p_fb = ("I", "Ljava/lang/String;", "I", "[I")
        ci, rt = find_ci(d, cls_uc, "perfGetFeedbackExtn", p_fb)
        p0 = ci.registers_size - ci.ins_size
        a = KiAsm(d)
        mv16(a, 0, p0 + 1)
        mvo16(a, 1, p0 + 2)
        mv16(a, 2, p0 + 3)
        mvo16(a, 3, p0 + 4)
        a.invoke_static([0, 1, 2, 3], cls_ub, "getFeedbackExtn", "I", p_fb)
        a.move_result(0)
        a.return_val(0)
        d.patch_method_at(cls_uc, "perfGetFeedbackExtn", rt, p_fb, a.units(), at_u=0, replace_units=len(ci.units), new_outs=4)
        clear_tries_on_edited(d, cls_uc, "perfGetFeedbackExtn", p_fb, rt)

        # 6. perfGetProp(String, String) -> String (p0=this; p1=+1; p2=+2)
        p_pr = ("Ljava/lang/String;", "Ljava/lang/String;")
        ci, rt = find_ci(d, cls_uc, "perfGetProp", p_pr)
        p0 = ci.registers_size - ci.ins_size
        a = KiAsm(d)
        mvo16(a, 0, p0 + 1)
        mvo16(a, 1, p0 + 2)
        a.invoke_static([0, 1], cls_ub, "getProp", "Ljava/lang/String;", p_pr)
        a.move_result_obj(0)
        a.return_obj(0)
        d.patch_method_at(cls_uc, "perfGetProp", rt, p_pr, a.units(), at_u=0, replace_units=len(ci.units), new_outs=2)
        clear_tries_on_edited(d, cls_uc, "perfGetProp", p_pr, rt)

        # 7. UniperfSetFreqlevel / updateParam -> clean no-ops without log error
        p_sf = ("J", "I", "[I")
        ci, rt = find_ci(d, cls_uc, "UniperfSetFreqlevel", p_sf)
        d.patch_method_at(cls_uc, "UniperfSetFreqlevel", rt, p_sf, [0x0016, 0xFFFF, 0x0010], at_u=0, replace_units=len(ci.units))
        clear_tries_on_edited(d, cls_uc, "UniperfSetFreqlevel", p_sf, rt)

        p_up = ("J", "Ljava/lang/String;")
        ci, rt = find_ci(d, cls_uc, "updateParam", p_up)
        d.patch_method_at(cls_uc, "updateParam", rt, p_up, [0x000E], at_u=0, replace_units=len(ci.units))
        clear_tries_on_edited(d, cls_uc, "updateParam", p_up, rt)
        return d.build()

    rewrite_jar_dexes(
        bak,
        ROM / rel,
        {"classes.dex": mut_c0, "classes2.dex": mut_c1, "classes3.dex": lambda _: build_miui_services_classes3()},
    )
    print(f"[OK] Patched {rel} (67W bridge + Uniperf->BoostFramework + dead service NOPs)")
    return {"path": rel, "sha256": hashlib.sha256((ROM / rel).read_bytes()).hexdigest()[:16]}


# ---------------------------------------------------------------------------
# 2. MiuiSystemUI.apk: Keep lockscreen & HyperIsland showing "67W MAX"
# ---------------------------------------------------------------------------

def patch_miui_systemui() -> dict:
    rel = "system_ext/priv-app/MiuiSystemUI/MiuiSystemUI.apk"
    bak = backup_original(rel)
    with zipfile.ZipFile(bak) as z:
        c2 = z.read("classes2.dex")
        c3 = z.read("classes3.dex")

    # classes3.dex:
    d3 = dm.DexMutator(c3)
    # 1) ChargeUtils.shouldShowDoubleChargeClosedUI()Z -> false
    ci_sc, _ = find_ci(d3, "Lcom/miui/charge/ChargeUtils;", "shouldShowDoubleChargeClosedUI", ())
    d3.patch_method_at(
        "Lcom/miui/charge/ChargeUtils;", "shouldShowDoubleChargeClosedUI", "Z", (),
        [0x0012, 0x000F], at_u=0, replace_units=len(ci_sc.units),
    )
    # 2) MiuiChargeManager.onChargeDeviceTypeChanged(I)V: remove skip when chargeDeviceType unchanged
    ci_cm, _ = find_ci(d3, "Lcom/miui/charge/MiuiChargeManager;", "onChargeDeviceTypeChanged", ("I",))
    smap3 = {i: dm.decode_mutf8_item(s) for i, s in enumerate(d3.strings)}
    cm_insns = dm._decode_insns(ci_cm.units)
    hit_u = None
    for idx, (pos, kind, words) in enumerate(cm_insns):
        if kind == "f16" and smap3[d3.fields[words[1]][2]] == "chargeDeviceType" and (words[0] & 0xFF) == 0x52:
            npos, nkind, nwords = cm_insns[idx + 1]
            if (nwords[0] & 0xFF) == 0x32:  # if-eq
                hit_u = npos
                break
    assert hit_u is not None, "Could not find if-eq guard in onChargeDeviceTypeChanged"
    d3.patch_method_at(
        "Lcom/miui/charge/MiuiChargeManager;", "onChargeDeviceTypeChanged", "V", ("I",),
        [0x0000, 0x0000], at_u=hit_u, replace_units=2,
    )
    c3_new = d3.build()

    # classes2.dex: DeviceNotificationListenerImpl.structModelForCharge -> NOP fast_charge_enabled check (keep SUPPORT_DOUBLE_CHARGE + wattage>=50)
    d2 = dm.DexMutator(c2)
    smap2 = {i: dm.decode_mutf8_item(s) for i, s in enumerate(d2.strings)}
    p_sm = ("Ljava/lang/String;", "I", "Lcom/miui/systemui/charge/BatteryStatus;")
    ci_sm, _ = find_ci(d2, "Lcom/android/systemui/devicenotification/listener/DeviceNotificationListenerImpl;", "structModelForCharge", p_sm)
    sm_insns = dm._decode_insns(ci_sm.units)
    fc_branch_u = None
    for idx, (pos, kind, words) in enumerate(sm_insns):
        if kind == "s16" and smap2[words[1]] == "key_fast_charge_enabled":
            # Look forward within 12 insns for two consecutive if-eqz (0x38): first is SUPPORT_DOUBLE_CHARGE, second is z (fast_charge_enabled)
            eqz_list = [p for p, k, w in sm_insns[idx : idx + 25] if (w[0] & 0xFF) == 0x38]
            assert len(eqz_list) >= 2 and eqz_list[1] == eqz_list[0] + 2, f"Expected consecutive if-eqz pair after key_fast_charge_enabled, got {eqz_list}"
            fc_branch_u = eqz_list[1]
            break
    assert fc_branch_u is not None
    # Replace in-place via built DEX or patch_method_at (equal length -> branch targets unaffected)
    d2.patch_method_at(
        "Lcom/android/systemui/devicenotification/listener/DeviceNotificationListenerImpl;",
        "structModelForCharge", "Lcom/android/systemui/devicenotification/bean/DeviceNotificationModel;", p_sm,
        [0x0000, 0x0000], at_u=fc_branch_u, replace_units=2,
    )
    c2_new = d2.build()

    rewrite_apk_preserving_sigblock(bak, ROM / rel, {"classes2.dex": c2_new, "classes3.dex": c3_new})
    print(f"[OK] Patched {rel} (67W MAX lockscreen/HyperIsland + preserved MIUI V2/V3 sigblock)")
    return {"path": rel, "sha256": hashlib.sha256((ROM / rel).read_bytes()).hexdigest()[:16]}


# ---------------------------------------------------------------------------
# 3. Native libqti-perfd-client_system.so + Overlay/Config 120Hz & Props
# ---------------------------------------------------------------------------

def patch_perfd_client_so() -> dict:
    rel = "system_ext/lib64/libqti-perfd-client_system.so"
    bak = backup_original(rel)
    buf = bytearray(bak.read_bytes())
    w1, w2 = struct.unpack_from("<II", buf, 0xD71C), struct.unpack_from("<II", buf, 0xD724)
    assert w1[0] == 0xF0000068 and w2[0] == 0xF9438108, f"Unexpected insns at 0xd71c/0xd724: {hex(w1[0])}, {hex(w2[0])}"
    struct.pack_into("<I", buf, 0xD71C, 0xF90007FF)  # str xzr, [sp, #0x8]
    struct.pack_into("<I", buf, 0xD724, 0x14000082)  # b 0xd92c (skip AIDL perf2 probe, go to HIDL @2.2 fallback)
    (ROM / rel).write_bytes(bytes(buf))
    strip_fsv_and_oat(ROM / rel)
    print(f"[OK] Patched {rel} @ 0xd71c..0xd724 -> direct HIDL @2.2 fallback")
    return {"path": rel, "sha256": hashlib.sha256(bytes(buf)).hexdigest()[:16]}


def patch_overlays_and_120hz() -> list[str]:
    changed = []
    # A) Replace DevicesOverlay.apk with munch original overlay (no gxzw/wrong cutout)
    rel_do = "product/overlay/DevicesOverlay.apk"
    backup_original(rel_do)
    src_do = MUNCH_ASSETS / "overlays" / "DevicesOverlay.apk"
    assert src_do.exists()
    shutil.copy2(src_do, ROM / rel_do)
    strip_fsv_and_oat(ROM / rel_do)
    changed.append(rel_do)

    # B) Patch AospFrameworkResOverlay.apk config_defaultPeakRefreshRate 60 -> 120 and sign v2 cleanly
    rel_af = "product/overlay/AospFrameworkResOverlay.apk"
    bak_af = backup_original(rel_af)
    with zipfile.ZipFile(bak_af, "r") as zin:
        arsc = bytearray(zin.read("resources.arsc"))
    val = struct.unpack_from("<I", arsc, 0x2650)[0]
    assert val == 60 and struct.unpack_from("<HH", arsc, 0x264C) == (8, 0x1000), f"Unexpected arsc@0x2650: {val}"
    struct.pack_into("<I", arsc, 0x2650, 120)

    with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tf:
        tmp_unsigned = tf.name
    try:
        with zipfile.ZipFile(bak_af, "r") as zin, zipfile.ZipFile(tmp_unsigned, "w") as zout:
            for info in zin.infolist():
                name = info.filename
                if name.startswith("META-INF/") and (name == "META-INF/MANIFEST.MF" or name.endswith((".SF", ".RSA", ".DSA", ".EC"))):
                    continue
                payload = bytes(arsc) if name == "resources.arsc" else zin.read(name)
                ni = zipfile.ZipInfo(name, date_time=info.date_time)
                ni.compress_type = info.compress_type
                ni.external_attr = info.external_attr
                if info.compress_type == zipfile.ZIP_STORED:
                    cur = zout.fp.tell()
                    rem = (cur + 30 + len(name.encode("utf-8"))) % 4096
                    if rem != 0:
                        pad = 4096 - rem
                        if pad < 4:
                            pad += 4096
                        ni.extra = struct.pack("<HH", 0xD935, pad - 4) + b"\x00" * (pad - 4)
                zout.writestr(ni, payload, compress_type=info.compress_type)
        sign_apk_v2(tmp_unsigned, str(ROM / rel_af))
    finally:
        if os.path.exists(tmp_unsigned):
            os.remove(tmp_unsigned)
    strip_fsv_and_oat(ROM / rel_af)
    changed.append(rel_af)

    # C) Props across vendor, product, system_ext, system
    for rel_p in ("vendor/build.prop", "product/etc/build.prop", "system_ext/etc/build.prop", "system/system/build.prop"):
        backup_original(rel_p)

    update_props_file(
        ROM / "vendor/build.prop",
        {
            "persist.vendor.accelerate.charge": "true",
            "ro.vendor.display.default_fps": "120",
            "persist.vendor.dfps.level": "120",
        },
    )
    update_props_file(
        ROM / "product/etc/build.prop",
        {
            "debug.sf.disable_backpressure": "1",
            "ro.miui.affinity.sfui": "4-6",
            "ro.miui.affinity.sfre": "4-6",
            "ro.miui.affinity.sfuireset": "0-6",
            "persist.sys.miui_animator_sched.bigcores": "6-7",
            "ro.surface_flinger.use_content_detection_for_refresh_rate": "true",
            "persist.sys.performance.appLaunchPreload.enable": "false",
            "debug.performance.tuning": "1",
        },
        removes={"ro.sf.lcd_sec_density", "ro.miui.affinity.gameisforground"},
    )
    update_props_file(
        ROM / "system_ext/etc/build.prop",
        {"ro.miui.ui.font.animation": "disable"},
    )
    update_props_file(
        ROM / "system/system/build.prop",
        {"persist.device_config.runtime_native_boot.iorap_perfetto_enable": "false"},
    )
    changed.extend(["vendor/build.prop", "product/etc/build.prop", "system_ext/etc/build.prop", "system/system/build.prop"])
    print("[OK] Updated DevicesOverlay, AospFrameworkResOverlay (120Hz), and build.props")
    return changed


# ---------------------------------------------------------------------------
# 4. Wallpaper Carousel + Non-POCO Donor Cleanup + Config Cleaning
# ---------------------------------------------------------------------------

REMOVE_ITEMS = [
    # Wallpaper Carousel
    ("product/data-app/MiGalleryLockScreenGlobalOs4", "Wallpaper Carousel (com.miui.android.fashiongallery / MiGalleryLockScreen)"),
    # SubScreen / Rear display
    ("product/app/subscreencenter", "Rear/SubScreen center app (com.xiaomi.subscreencenter)"),
    ("product/media/rearscreen", "Rear/SubScreen media assets"),
    ("product/etc/precust_theme/theme/.data/meta/rearscreen", "Rear/SubScreen theme metadata"),
    ("product/etc/pipeline_infos/com.xiaomi.subscreencenter", "Rear/SubScreen Vulkan/Skia shader pipeline cache"),
    # Satellite
    ("system_ext/app/NtnSatApp", "Satellite messaging app (NtnSatApp)"),
    ("system_ext/framework/SatelliteClient.jar", "Satellite client JAR"),
    ("system_ext/framework/SatelliteClient.jar.fsv_meta", "Satellite client JAR fsv_meta"),
    ("system_ext/etc/sysconfig/android.telephony.satellite.xml", "Satellite sysconfig XML"),
    ("system_ext/lib64/libNtnJni.so", "Satellite JNI library"),
    ("system_ext/lib64/libqms_ntnsatellite_sdk.so", "Satellite SDK native library"),
    # eSIM
    ("product/priv-app/MIUIEsimLPA", "MIUI eSIM LPA app (com.miui.euicc)"),
    ("mi_ext/product/overlay/EsimTransferOverlay.apk", "eSIM Transfer overlay"),
    ("mi_ext/product/priv-app/EuiccGoogle_arm64", "Google Euicc app"),
    ("mi_ext/product/etc/permissions/EuiccGoogle-permissions.xml", "Google Euicc permissions XML"),
    ("mi_ext/product/etc/default-permissions/EuiccGoogle-default-permissions-google.xml", "Google Euicc default-permissions XML"),
    ("mi_ext/product/etc/sysconfig/android.hardware.telephony.euicc.xml", "eSIM hardware feature sysconfig XML"),
    ("mi_ext/product/etc/sysconfig/android.hardware.telephony.euicc.mep.xml", "eSIM MEP feature sysconfig XML"),
    # AON
    ("mi_ext/product/app/MiAONServiceX", "Always-On Sensing Service (MiAONServiceX)"),
    # UWB overlays
    ("product/overlay/UwbResCommon_Sys.apk", "UWB Common Resource Overlay"),
    ("product/overlay/UwbResCommonMainline_Sys.apk", "UWB Mainline Resource Overlay"),
    # Unsupported donor daemons & services
    ("system_ext/etc/init/mosey.rc", "Mosey QuickShare daemon rc"),
    ("system_ext/etc/vintf/manifest/manifest_mosey.xml", "Mosey VINTF manifest"),
    ("system_ext/bin/mosey_server", "Mosey server binary"),
    ("system_ext/lib64/libmosey_daemon_ffi.so", "Mosey FFI native library"),
    ("mi_ext/system_ext/priv-app/MiExt_GMS_MoseyApp_X", "Mosey GMS app"),
    ("mi_ext/system_ext/etc/permissions/privapp-permissions-mosey.xml", "Mosey privapp permissions XML"),
    ("mi_ext/product/etc/default-permissions/default-permissions-mosey.xml", "Mosey default permissions XML"),
    ("system_ext/etc/init/virtual_keyboard.rc", "Donor virtual_keyboard rc"),
    ("system_ext/bin/virtual_keyboard", "Donor virtual_keyboard binary"),
    ("system_ext/etc/init/sxrauxd_ext.rc", "Qualcomm XR split-aux daemon rc"),
    ("system_ext/bin/qxrsplitauxservice", "Qualcomm XR split-aux binary"),
    ("system_ext/lib64/libqxrsplitauxservice.qti.so", "Qualcomm XR split-aux library"),
    ("system_ext/etc/seccomp_policy/sxraux-arm.policy", "Qualcomm XR split-aux seccomp policy"),
    ("product/etc/init/vendor.qti.qvirt-service.rc", "Qualcomm Gunyah qvirt service rc"),
    ("product/etc/init/vendor.qti.qvirt-service_rs.rc", "Qualcomm Gunyah qvirt_rs service rc"),
    ("product/etc/vintf/manifest/vendor.qti.qvirt-service.xml", "Qualcomm Gunyah qvirt VINTF manifest"),
    ("product/bin/vendor.qti.qvirt-service", "Qualcomm Gunyah qvirt binary"),
    ("product/bin/vendor.qti.qvirt-service_rs", "Qualcomm Gunyah qvirt_rs binary"),
    ("product/lib64/libvendor_qti_qvirtvendor_V1.dylib.so", "qvirt dylib V1"),
    ("product/lib64/libvendor_qti_qvirt_V2.dylib.so", "qvirt dylib V2"),
    ("product/lib64/vendor.qti.qvirt-V1-ndk.so", "qvirt NDK lib"),
    ("system/system/lib64/vendor.qti.qvirtvendor-V1-ndk.so", "qvirtvendor 64-bit NDK lib"),
    ("system/system/lib/vendor.qti.qvirtvendor-V1-ndk.so", "qvirtvendor 32-bit NDK lib"),
]


def path_size(p: Path) -> int:
    if p.is_dir():
        return sum(f.stat().st_size for f in p.rglob("*") if f.is_file() and not f.is_symlink())
    return p.stat().st_size if p.is_file() else 0


def move_to_debloat_backup(rel: str) -> int:
    src = ROM / rel
    dst = DEBLOAT_BACKUP / rel
    if src.exists() or src.is_symlink():
        sz = path_size(src)
        if dst.exists() or dst.is_symlink():
            if src.is_dir():
                shutil.rmtree(src)
            else:
                src.unlink()
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
        return sz
    if dst.exists() or dst.is_symlink():
        return path_size(dst)
    return 0


def remove_line_matching(path: Path, predicates: tuple[str, ...]) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    filtered = [ln for ln in lines if not any(p in ln for p in predicates)]
    if filtered != lines:
        path.write_text("\n".join(filtered) + "\n", encoding="utf-8")


def cleanup_donor_and_configs() -> dict:
    removed_sizes = {}
    for rel, desc in REMOVE_ITEMS:
        sz = move_to_debloat_backup(rel)
        if sz > 0:
            removed_sizes[rel] = (desc, sz)

    # Also move preview_rearscreen*.png files cleanly
    for p in sorted(ROM.glob("product/etc/precust_theme/theme/.data/preview/**/preview_rearscreen*.png")):
        rel = str(p.relative_to(ROM))
        sz = move_to_debloat_backup(rel)
        if sz > 0:
            removed_sizes[rel] = ("Rear/SubScreen theme preview image", sz)

    # Clean config & XML references cleanly from original backups
    cfg_files = [
        "product/etc/device_features/munch.xml",
        "product/etc/removable_apk_info.xml",
        "product/pangu/system/etc/permissions/signature-permission-pangu.xml",
        "product/etc/displayconfig/resolution_switch_process_list_backup.xml",
        "system_ext/etc/perf_pkgconfig.xml",
        "system_ext/etc/touch_unresponsiveness_detection_list.xml",
        "product/etc/permissions/privapp-permissions-product.xml",
        "system/system/etc/permissions/privapp-permissions-miui-system.xml",
        "system/system/etc/sysconfig/google-hiddenapi-package-allowlist.xml",
        "system/system/etc/vintf/compatibility_matrix.device.xml",
        "system/system/etc/init/hw/init.rc",
    ]
    for cf in cfg_files:
        if (ROM / cf).exists():
            backup_original(cf)

    # 1. munch.xml -> defaultFps=120 + drop Wallpaper Carousel
    munch_txt = (BACKUP / "product/etc/device_features/munch.xml").read_text(encoding="utf-8")
    munch_txt = munch_txt.replace('<integer name="defaultFps">60</integer>', '<integer name="defaultFps">120</integer>')
    munch_txt = "\n".join(
        ln for ln in munch_txt.splitlines()
        if "com.mfashiongallery.emag" not in ln and "MIGalleryLockScreenGlobal" not in ln
    ) + "\n"
    (ROM / "product/etc/device_features/munch.xml").write_text(munch_txt, encoding="utf-8")
    ET.fromstring(munch_txt)

    # 2. removable_apk_info.xml
    remove_line_matching(ROM / "product/etc/removable_apk_info.xml", ("com.miui.android.fashiongallery", "MiGalleryLockScreenGlobalOs4"))

    # 3. signature-permission-pangu.xml
    sig_p = ROM / "product/pangu/system/etc/permissions/signature-permission-pangu.xml"
    stxt = (BACKUP / "product/pangu/system/etc/permissions/signature-permission-pangu.xml").read_text(encoding="utf-8")
    stxt = re.sub(r'\s*<signature-permissions package="com\.miui\.android\.fashiongallery">[\s\S]*?</signature-permissions>', "", stxt)
    sig_p.write_text(stxt, encoding="utf-8")
    ET.parse(sig_p)

    # 4. resolution_switch_process_list_backup.xml
    p_res = ROM / "product/etc/displayconfig/resolution_switch_process_list_backup.xml"
    p_res.write_text((BACKUP / "product/etc/displayconfig/resolution_switch_process_list_backup.xml").read_text(encoding="utf-8"), encoding="utf-8")
    remove_line_matching(p_res, ("com.mfashiongallery.emag",))
    ET.parse(p_res)

    # 5. perf_pkgconfig.xml
    p_perf = ROM / "system_ext/etc/perf_pkgconfig.xml"
    p_perf.write_text((BACKUP / "system_ext/etc/perf_pkgconfig.xml").read_text(encoding="utf-8"), encoding="utf-8")
    remove_line_matching(p_perf, ("com.mfashiongallery.emag",))
    ET.parse(p_perf)

    # 6. touch_unresponsiveness_detection_list.xml
    p_tch = ROM / "system_ext/etc/touch_unresponsiveness_detection_list.xml"
    p_tch.write_text((BACKUP / "system_ext/etc/touch_unresponsiveness_detection_list.xml").read_text(encoding="utf-8"), encoding="utf-8")
    remove_line_matching(p_tch, ("com.xiaomi.subscreencenter",))
    ET.parse(p_tch)

    # 7. privapp-permissions-product.xml & privapp-permissions-miui-system.xml (com.miui.euicc)
    for rel_xml in ("product/etc/permissions/privapp-permissions-product.xml", "system/system/etc/permissions/privapp-permissions-miui-system.xml"):
        dst = ROM / rel_xml
        xt = (BACKUP / rel_xml).read_text(encoding="utf-8")
        xt = re.sub(r'\s*<privapp-permissions package="com\.miui\.euicc">[\s\S]*?</privapp-permissions>', "", xt)
        dst.write_text(xt, encoding="utf-8")
        ET.parse(dst)

    # 8. google-hiddenapi-package-allowlist.xml
    p_hid = ROM / "system/system/etc/sysconfig/google-hiddenapi-package-allowlist.xml"
    p_hid.write_text((BACKUP / "system/system/etc/sysconfig/google-hiddenapi-package-allowlist.xml").read_text(encoding="utf-8"), encoding="utf-8")
    remove_line_matching(p_hid, ('package="com.google.android.mosey"',))
    ET.parse(p_hid)

    # 9. compatibility_matrix.device.xml -> drop vendor.qti.qvirt & vendor.qti.qvirtvendor HAL blocks
    p_cm = ROM / "system/system/etc/vintf/compatibility_matrix.device.xml"
    cm_txt = (BACKUP / "system/system/etc/vintf/compatibility_matrix.device.xml").read_text(encoding="utf-8")
    cm_txt = re.sub(r'\s*<hal format="aidl">\s*<name>vendor\.qti\.qvirt(?:vendor)?</name>[\s\S]*?</hal>', "", cm_txt)
    p_cm.write_text(cm_txt, encoding="utf-8")
    ET.parse(p_cm)

    # 10. init.rc -> comment out setprop ro.boot.uwbcountrycode US
    p_init = ROM / "system/system/etc/init/hw/init.rc"
    init_txt = (BACKUP / "system/system/etc/init/hw/init.rc").read_text(encoding="utf-8")
    init_txt = init_txt.replace("    setprop ro.boot.uwbcountrycode US", "    # removed UWB prop (not supported on munch)")
    p_init.write_text(init_txt, encoding="utf-8")

    # 11. Update debloat-light.json + DEBLOAT-LIGHT.json
    data = json.loads(REPORTS_JSON.read_text(encoding="utf-8"))
    by_dir = {x["directory"]: x for x in data.get("removed", [])}
    for rel, (desc, sz) in removed_sizes.items():
        if rel not in by_dir and not rel.endswith(".png") and not rel.endswith(".rc") and "/lib" not in rel:
            by_dir[rel] = {"directory": rel, "app": desc, "bytes": sz}
        elif rel == "product/data-app/MiGalleryLockScreenGlobalOs4" and rel not in by_dir:
            by_dir[rel] = {"directory": rel, "app": desc, "bytes": sz}
    # Add all moved top-level items cleanly (except individual preview pngs summed under preview)
    data["removed"] = [
        by_dir.get(k, x) for k, x in [(x["directory"], x) for x in data.get("removed", [])]
    ]
    existing_keys = {x["directory"] for x in data["removed"]}
    for rel, (desc, sz) in removed_sizes.items():
        if rel not in existing_keys and not rel.endswith(".png"):
            data["removed"].append({"directory": rel, "app": desc, "bytes": sz})
            existing_keys.add(rel)

    data["profile"] = (
        "light + 2026-11-20 slim + 2026-11-21 F4 clean "
        "(Wallpaper Carousel, SubScreen/RearScreen, Satellite, eSIM, AON, UWB overlays, qvirt/mosey/virtual_keyboard/sxrauxd removed)"
    )
    data["uncompressed_bytes_removed"] = sum(int(item["bytes"]) for item in data["removed"])
    data["note"] = (
        "No browser, Mi Messages UI, Downloads UI, Services & feedback, Mi Notes, Wallpaper Carousel, "
        "or non-POCO F4 donor hardware services (rear screen/satellite/eSIM/AON/UWB/qvirt/mosey) are present."
    )
    encoded = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    REPORTS_JSON.write_text(encoded, encoding="utf-8")
    PKG_JSON.write_text(encoded, encoding="utf-8")

    print(f"[OK] Cleaned {len(removed_sizes)} donor items ({sum(s for _, s in removed_sizes.values())} bytes) & configs")
    return {"items_moved": len(removed_sizes), "bytes_moved": sum(s for _, s in removed_sizes.values())}


def update_packager_metadata() -> None:
    pkg_py = WORK / "scripts" / "package_hongkong_release.py"
    txt = pkg_py.read_text(encoding="utf-8")
    txt = re.sub(r'^REVISION = ".*"$', 'REVISION = "20261121-HONGKONG-F4-67W-CLEAN"', txt, flags=re.M)
    new_lim = (
        '            "67W MAX charging fixed for POCO F4 (munch): apdo_max fallback in MiuiBatteryServiceImpl + quick_charge_type=4 gating on >=50W chargers (slow chargers unchanged), persist.vendor.accelerate.charge=true, and SystemUI lockscreen/HyperIsland 67W MAX display (MiuiSystemUI V2/V3 MIUI sigblock preserved via CorePatch).",\n'
        '            "Smoothness & cleanup: UniperfClient bridged to Qualcomm BoostFramework, libqti-perfd-client_system AIDL perf2 probe bypassed directly to HIDL @2.2, SurfaceFlinger/animator pinned to big cores (4-6 / 6-7) with 120Hz default, Wallpaper Carousel removed, and unsupported donor features (DevicesOverlay gxzw/subscreen/satellite/eSIM/AON/UWB/qvirt/mosey/virtual_keyboard/sxrauxd) cleaned without editing .cil SELinux files.",'
    )
    if "67W MAX charging fixed for POCO F4" not in txt:
        txt = txt.replace(
            '            "Haptic bridge, legacy VINTF compatibility, power-button menu default, and locale-aware Additional settings overlay are included. The haptic bridge and VINTF changes were verified after a partition flash. The overlay resolved to English on the owner\'s en-US device.",',
            '            "Haptic bridge, legacy VINTF compatibility, power-button menu default, and locale-aware Additional settings overlay are included. The haptic bridge and VINTF changes were verified after a partition flash. The overlay resolved to English on the owner\'s en-US device.",\n' + new_lim,
        )
    new_readme = (
        '        "- Fast charging 67W MAX POCO F4 (munch) diperbaiki end-to-end (apdo_max fallback, quick_charge_type=4 khusus >=50W, SystemUI lockscreen & HyperIsland 67W MAX).\\n"\n'
        '        "- Kelancaran animasi & 120Hz default: bridge UniperfClient -> Qualcomm BoostFramework, bypass probe perf2 AIDL -> HIDL @2.2, SurfaceFlinger/animator big-core (4-6 / 6-7), default 120Hz.\\n"\n'
        '        "- Wallpaper Carousel (MiGalleryLockScreen) dan fitur donor non-POCO (DevicesOverlay gxzw, SubScreen/RearScreen, Satellite, eSIM, AON, UWB overlays, qvirt/mosey/virtual_keyboard/sxrauxd) dibersihkan tanpa menyentuh SELinux .cil.\\n\\n"'
    )
    if "Fast charging 67W MAX POCO F4" not in txt:
        txt = txt.replace(
            '        "- Kamera: warna foto depan diperbaiki dan LDC preview ultrawide dimatikan secara default.\\n\\n"',
            '        "- Kamera: warna foto depan diperbaiki dan LDC preview ultrawide dimatikan secara default.\\n"\n' + new_readme,
        )
    pkg_py.write_text(txt, encoding="utf-8")
    print("[OK] Updated package_hongkong_release.py REVISION and release notes")


def main() -> None:
    BACKUP.mkdir(parents=True, exist_ok=True)
    ms_info = patch_miui_services()
    ui_info = patch_miui_systemui()
    so_info = patch_perfd_client_so()
    ov_info = patch_overlays_and_120hz()
    cl_info = cleanup_donor_and_configs()
    update_packager_metadata()

    OUT_REPORT.parent.mkdir(parents=True, exist_ok=True)
    OUT_REPORT.write_text(
        json.dumps(
            {
                "revision": "20261121-HONGKONG-F4-67W-CLEAN",
                "miui_services": ms_info,
                "miui_systemui": ui_info,
                "perfd_client_so": so_info,
                "overlays_and_props": ov_info,
                "cleanup": cl_info,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print("DONE apply_f4_charge_smooth_clean.py cleanly!")


if __name__ == "__main__":
    main()
