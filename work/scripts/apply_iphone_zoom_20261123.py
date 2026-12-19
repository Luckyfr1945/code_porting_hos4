#!/usr/bin/env python3
"""2026-11-23: iPhone-style smooth camera zoom tweaks on munch (HyperOS 4 port).

Patches MiuiCamera.apk (building cleanly on top of the 2026-11-19 capture-zoom /
SR-off / UW-LDC-off candidate SHA bbe37bc0...) and vendor/product HAL configs:

1. classes2.dex: LVr/i;->m(FF) and LVr/i;->n(FF)
   Replace LinearInterpolator (Laa/X3;->c) with DecelerateInterpolator(2.0f)
   for smooth exponential deceleration on pinch/slider zoom animators.
2. classes9.dex: LEl/d;->a(FFLFv/a;)V (ZoomAnimationCtrl.startSATZooming)
   Replace LinearInterpolator (Laa/X3;->c) with DecelerateInterpolator(2.0f).
3. classes.dex: LI4/S;->bt (tap-zoom animator duration)
   Extend 100ms -> 280ms and 150ms -> 300ms so 0.6x/1x/2x pill taps glide smoothly.
4. classes4.dex: Base->k1()[F (SAT zoom slider spline timing)
   Adjust [0, 126, 253, 420, 547, 621, 840, 1000] ->
   [0, 310, 600, 890, 1080, 1180, 1440, 1620] for logarithmic iOS feel.
5. Repack 4KB-aligned & APK v2 signed (keys/camera), remove stale MiuiCamera/oat.
6. Vendor & Product configs:
   - vendor/etc/camera/camxoverridesettings.txt: oisMaxWaitingTime=30, aecMultiCamSync=TRUE
   - vendor/build.prop: persist.vendor.sat.gyro.stable.threshold=1.5,
                        persist.vendor.sat.fallback.delay.manual=300
   - product/etc/build.prop: camera.debug.faceview.smooth.enable=true
"""
from __future__ import annotations

import hashlib
import json
import shutil
import struct
import sys
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dex_mutator import Asm, DexMutator, _decode_insns, decode_mutf8_item, verify_dex_strict  # noqa: E402
from patch_miuikamera import sign_apk_v2  # noqa: E402

WORK = Path(__file__).resolve().parents[1]
ROM = WORK / "port/ROM"
ROM_APK = ROM / "product/priv-app/MiuiCamera/MiuiCamera.apk"
ROM_OAT = ROM / "product/priv-app/MiuiCamera/oat"
CAMX_TXT = ROM / "vendor/etc/camera/camxoverridesettings.txt"
VENDOR_PROP = ROM / "vendor/build.prop"
PRODUCT_PROP = ROM / "product/etc/build.prop"

BACKUP_DIR = WORK / "backups/camera-smooth-zoom-20261123"
FIX_DIR = WORK / "fixes/camera-smooth-zoom-20261123"
CANDIDATE = FIX_DIR / "MiuiCamera-iphone-zoom.apk"
REPORT = WORK / "reports/camera-iphone-zoom-20261123.json"
KEYS = WORK / "keys/camera"

EXPECTED_APK_SHA = "bbe37bc083378f781ea7c5c9b6d3d5a889e7d0465475f1b63b74db96d67bdfb0"
BASE_FEAT_CLS = "L\u9a57\u9a13\u9a11\u9a52\u9a11\u9a15\u9a52\u9a18\u9a19\u9a0a\u9a15\u9a17\u9a19\u9a52\u9a57\u9a13\u9a11\u9a11\u9a13\u9a12\u9a52\u9a3f\u9a13\u9a11\u9a11\u9a13\u9a12;"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def method_ref(d: DexMutator, idx: int) -> str:
    c, _, n = d.methods[idx]
    return decode_mutf8_item(d.strings[d.types[c]]) + "->" + decode_mutf8_item(d.strings[n])


def update_dex_checksums(buf: bytearray) -> bytes:
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    struct.pack_into("<I", buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)
    return bytes(buf)


def replace_with_decelerate_2f(d: DexMutator, anim_reg: int, tmp1: int, tmp2: int) -> Asm:
    asm = Asm(d)
    asm.new_instance(tmp1, "Landroid/view/animation/DecelerateInterpolator;")
    asm._emit(2, "u2", 0x0015 | (tmp2 << 8), 0x4020)  # const/high16 tmp2, 2.5f
    asm.invoke_direct([tmp1, tmp2], "Landroid/view/animation/DecelerateInterpolator;", "<init>", "V", ("F",))
    asm.invoke_virtual([anim_reg, tmp1], "Landroid/animation/ValueAnimator;", "setInterpolator", "V", ("Landroid/animation/TimeInterpolator;",))
    return asm


def patch_classes2(raw: bytes) -> bytes:
    d = DexMutator(raw)
    specs = [
        ("LVr/i;", "m", "Landroid/animation/ValueAnimator;", ("F", "F"), 5),
        ("LVr/i;", "n", "Landroid/animation/ValueAnimator;", ("F", "F"), 23),
    ]
    for cls, name, ret, params, at_u in specs:
        entry = d._find_method_entry(cls, name, ret, params)
        ci = d.code_by_off[entry[2]]
        ins = {pos: w for pos, _, w in _decode_insns(ci.units)}
        assert ins[at_u][0] == 0x1071 and method_ref(d, ins[at_u][1]) == "Laa/X3;->c", (name, ins[at_u])
        assert ins[at_u + 3][0] == 0x2112  # const/4 v1, 2 (v1 dead at at_u)
        asm = replace_with_decelerate_2f(d, anim_reg=0, tmp1=1, tmp2=2)
        d.patch_method_at(cls, name, ret, params, asm.units(), at_u=at_u, replace_units=3, drop_debug=True)
    out = d.build()
    verify_dex_strict(out)
    chk = DexMutator(out)
    for cls, name, ret, params, at_u in specs:
        e = chk._find_method_entry(cls, name, ret, params)
        calls = [method_ref(chk, w[1]) for _, k, w in _decode_insns(chk.code_by_off[e[2]].units) if k == "m16"]
        assert "Landroid/view/animation/DecelerateInterpolator;-><init>" in calls
        assert "Landroid/animation/ValueAnimator;->setInterpolator" in calls
        assert "Laa/X3;->c" not in calls
    return out


def patch_classes9(raw: bytes) -> bytes:
    # In-place byte patches first:
    # 1. LFl/o;->I(FF)V non-SAT durations (100ms/0ms/150ms -> 400ms)
    # 2. LBl/x;->D(LBl/w;)Z unit 16 (!wVar.d -> NOP) to keep video zoom tabs visible while recording
    d_pre = DexMutator(raw)
    i_entry = d_pre._find_method_entry("LFl/o;", "I", "V", ("F", "F"))
    i_off = i_entry[2]
    d_entry = d_pre._find_method_entry("LBl/x;", "D", "Z", ("LBl/w;",))
    d_off = d_entry[2]
    buf = bytearray(raw)
    for unit_pos, exp_hex in ((175, "16056400"), (198, "16050000"), (201, "16059600")):
        foff = i_off + 16 + unit_pos * 2
        assert buf[foff:foff + 4] == bytes.fromhex(exp_hex), (unit_pos, buf[foff:foff + 4].hex())
        buf[foff:foff + 4] = bytes.fromhex("16059001")  # 0x0190 = 400 ms
    blx_off = d_off + 16 + 16 * 2
    assert buf[blx_off:blx_off + 4] == bytes.fromhex("38010d00"), buf[blx_off:blx_off + 4].hex()
    buf[blx_off:blx_off + 4] = bytes.fromhex("00000000")  # nop out !isSupportVideoSAT suppression
    raw = update_dex_checksums(buf)

    # Pass 1: LEl/d;->a interpolator + LFl/o;->I unit 203 (<1.0f lens-switch 0ms guard)
    d = DexMutator(raw)
    cls, name, ret, params = "LEl/d;", "a", "V", ("F", "F", "LFv/a;")
    entry = d._find_method_entry(cls, name, ret, params)
    ci = d.code_by_off[entry[2]]
    assert (ci.registers_size, ci.ins_size, ci.outs_size) == (12, 4, 6), (ci.registers_size, ci.ins_size, ci.outs_size)
    ins = {pos: w for pos, _, w in _decode_insns(ci.units)}
    assert ins[30] == [0x1071, ins[30][1], 0x0007] and method_ref(d, ins[30][1]) == "Laa/X3;->c", ins[30]
    assert ins[33] == [0x2212] and ins[38] == [0x1312]  # v2, v3 dead at unit 30
    asm = replace_with_decelerate_2f(d, anim_reg=7, tmp1=2, tmp2=3)
    d.patch_method_at(cls, name, ret, params, asm.units(), at_u=30, replace_units=3, drop_debug=True)

    entry_i = d._find_method_entry("LFl/o;", "I", "V", ("F", "F"))
    ci_i = d.code_by_off[entry_i[2]]
    assert (ci_i.registers_size, ci_i.ins_size, ci_i.outs_size) == (12, 3, 5)
    ins_i = {pos: w for pos, _, w in _decode_insns(ci_i.units)}
    assert ins_i[203][0] == 0x306E and method_ref(d, ins_i[203][1]) == "Landroid/animation/ValueAnimator;->setDuration", ins_i[203]
    asm_guard = Asm(d)
    asm_guard._emit(2, "u2", 0x0015 | (4 << 8), 0x3F80)  # const/high16 v4, 1.0f
    asm_guard._emit(2, "u2", 0x002D | (4 << 8), 10 | (4 << 8))  # cmpl-float v4, v10, v4
    asm_guard.if_ltz(4, "zero_dur")
    asm_guard._emit(2, "u2", 0x0015 | (4 << 8), 0x3F80)  # const/high16 v4, 1.0f
    asm_guard._emit(2, "u2", 0x002D | (4 << 8), 11 | (4 << 8))  # cmpl-float v4, v11, v4
    asm_guard._ifz(0x3B, 4, "keep_dur")  # if-gez v4, keep_dur
    asm_guard.label("zero_dur")
    asm_guard.const_wide_16(5, 0)  # v5:v6 = 0L
    asm_guard.label("keep_dur")
    d.patch_method_at("LFl/o;", "I", "V", ("F", "F"), asm_guard.units(), at_u=203, replace_units=0, drop_debug=True)
    raw2 = d.build()
    verify_dex_strict(raw2)

    # Pass 2: LFl/o;->I unit 130 LinearInterpolator -> DecelerateInterpolator(2.5f)
    d2 = DexMutator(raw2)
    entry_i2 = d2._find_method_entry("LFl/o;", "I", "V", ("F", "F"))
    ins_i2 = {pos: w for pos, _, w in _decode_insns(d2.code_by_off[entry_i2[2]].units)}
    assert ins_i2[130][0] == 0x0422 and method_ref(d2, ins_i2[132][1]) == "Landroid/view/animation/LinearInterpolator;-><init>"
    assert method_ref(d2, ins_i2[135][1]) == "Landroid/animation/ValueAnimator;->setInterpolator"
    asm_i = replace_with_decelerate_2f(d2, anim_reg=1, tmp1=4, tmp2=5)
    d2.patch_method_at("LFl/o;", "I", "V", ("F", "F"), asm_i.units(), at_u=130, replace_units=8, drop_debug=True)

    out = d2.build()
    verify_dex_strict(out)
    chk = DexMutator(out)
    for c_chk, m_chk, r_chk, p_chk in ((cls, name, ret, params), ("LFl/o;", "I", "V", ("F", "F"))):
        e = chk._find_method_entry(c_chk, m_chk, r_chk, p_chk)
        calls = [method_ref(chk, w[1]) for _, k, w in _decode_insns(chk.code_by_off[e[2]].units) if k == "m16"]
        assert "Landroid/view/animation/DecelerateInterpolator;-><init>" in calls
        assert "Landroid/animation/ValueAnimator;->setInterpolator" in calls
        assert "Landroid/view/animation/LinearInterpolator;-><init>" not in calls
        assert "Laa/X3;->c" not in calls
    return out


def patch_classes1(raw: bytes) -> tuple[bytes, int]:
    # In-place byte patches first:
    # 1. LI4/S;->bt durations (0ms/100ms/150ms -> 400ms)
    # 2. LI4/S$b;->onAnimationUpdate unit 63: goto/16 +0x1d (keep animated zoom frames for duration > 0)
    # 3. LI4/U;->f unit 333 & LI4/U;->h unit 124: NOP out !zU1 (!isSupportVideoSat) suppression
    d = DexMutator(raw)
    cd = d._find_class_def("LI4/S;")
    entries = [
        e for e in d.class_data_by_off[cd[6]]["dmethods"] + d.class_data_by_off[cd[6]]["vmethods"]
        if decode_mutf8_item(d.strings[d.methods[e[0]][2]]) == "bt" and e[2]
    ]
    assert len(entries) == 1, entries
    code_off = entries[0][2]
    buf = bytearray(raw)
    off_0 = code_off + 16 + 35 * 2
    off_100 = code_off + 16 + 54 * 2
    off_150 = code_off + 16 + 96 * 2
    assert buf[off_0:off_0 + 4] == bytes.fromhex("16020000"), buf[off_0:off_0 + 4].hex()
    assert buf[off_100:off_100 + 4] == bytes.fromhex("16056400"), buf[off_100:off_100 + 4].hex()
    assert buf[off_150:off_150 + 4] == bytes.fromhex("16029600"), buf[off_150:off_150 + 4].hex()
    buf[off_0:off_0 + 4] = bytes.fromhex("16029001")    # 0x0190 = 400 ms
    buf[off_100:off_100 + 4] = bytes.fromhex("16059001")  # 0x0190 = 400 ms
    buf[off_150:off_150 + 4] = bytes.fromhex("16029001")  # 0x0190 = 400 ms

    cd_b = d._find_class_def("LI4/S$b;")
    b_entries = [
        e for e in d.class_data_by_off[cd_b[6]]["vmethods"] + d.class_data_by_off[cd_b[6]]["dmethods"]
        if decode_mutf8_item(d.strings[d.methods[e[0]][2]]) == "onAnimationUpdate" and e[2]
    ]
    assert len(b_entries) == 1, b_entries
    b_off = b_entries[0][2]
    off_63 = b_off + 16 + 63 * 2
    assert buf[off_63:off_63 + 4] == bytes.fromhex("39031d00"), buf[off_63:off_63 + 4].hex()
    buf[off_63:off_63 + 4] = bytes.fromhex("29001d00")  # goto/16 +0x1d (->92)

    uf_entry = d._find_method_entry("LI4/U;", "f", "V", ("I", "LI4/U$a;"))
    uf_off = uf_entry[2] + 16 + 333 * 2
    assert buf[uf_off:uf_off + 4] == bytes.fromhex("38081900"), buf[uf_off:uf_off + 4].hex()
    buf[uf_off:uf_off + 4] = bytes.fromhex("00000000")

    uh_entry = d._find_method_entry("LI4/U;", "h", "V", ("I", "LI4/U$a;"))
    uh_off = uh_entry[2] + 16 + 124 * 2
    assert buf[uh_off:uh_off + 4] == bytes.fromhex("38051b00"), buf[uh_off:uh_off + 4].hex()
    buf[uh_off:uh_off + 4] = bytes.fromhex("00000000")

    raw = update_dex_checksums(buf)

    # Bytecode insertion: in LI4/S;->bt at unit 101, force duration=0L if to < 1.0f or this.l < 1.0f
    d2 = DexMutator(raw)
    bt_entry = d2._find_method_entry("LI4/S;", "bt", "V", ("F", "F"))
    ci_bt = d2.code_by_off[bt_entry[2]]
    assert (ci_bt.registers_size, ci_bt.ins_size, ci_bt.outs_size) == (10, 3, 5), (ci_bt.registers_size, ci_bt.ins_size, ci_bt.outs_size)
    ins_bt = {pos: w for pos, _, w in _decode_insns(ci_bt.units)}
    assert ins_bt[101][0] == 0x7054, ins_bt[101]
    assert any(
        decode_mutf8_item(d2.strings[d2.types[fc]]) == "LI4/S;"
        and decode_mutf8_item(d2.strings[d2.types[ft]]) == "F"
        and decode_mutf8_item(d2.strings[fn]) == "l"
        for fc, ft, fn in d2.fields
    ), "Field LI4/S;->l:F not found"

    asm = Asm(d2)
    asm._emit(2, "u2", 0x0015 | (4 << 8), 0x3F80)  # const/high16 v4, 1.0f
    asm._emit(2, "u2", 0x002D | (0 << 8), 9 | (4 << 8))  # cmpl-float v0, v9, v4 (to vs 1.0f)
    asm.if_ltz(0, "force_zero")
    asm._f22(0x52, 0, 7, "LI4/S;", "l", "F")  # iget v0, v7, LI4/S;->l
    asm._emit(2, "u2", 0x002D | (0 << 8), 0 | (4 << 8))  # cmpl-float v0, v0, v4
    asm._ifz(0x3B, 0, "keep_dur")  # if-gez v0, keep_dur (both >= 1.0f)
    asm.label("force_zero")
    asm.iget_obj(0, 7, "LI4/S;", "m", "Landroid/animation/ValueAnimator;")
    asm.const_wide_16(2, 0)
    asm.invoke_virtual([0, 2, 3], "Landroid/animation/ValueAnimator;", "setDuration", "Landroid/animation/ValueAnimator;", ("J",))
    asm.label("keep_dur")
    d2.patch_method_at("LI4/S;", "bt", "V", ("F", "F"), asm.units(), at_u=101, replace_units=0, drop_debug=True)

    out = d2.build()
    verify_dex_strict(out)
    return out, code_off


def find_base_feature_class(d: DexMutator) -> str:
    cd = d._find_class_def("LTe/b;")
    for f in d.class_data_by_off[cd[6]]["ifields"] + d.class_data_by_off[cd[6]]["sfields"]:
        _, ft, fn = d.fields[f[0]]
        if decode_mutf8_item(d.strings[fn]) == "e":
            return decode_mutf8_item(d.strings[d.types[ft]])
    raise AssertionError("LTe/b;->e not found")


def patch_classes4(raw: bytes) -> tuple[bytes, int]:
    d = DexMutator(raw)
    base_cls = find_base_feature_class(d)
    entry = d._find_method_entry(base_cls, "k1", "[F", ())
    code_off = entry[2]
    buf = bytearray(raw)
    payload_off = code_off + 16 + 8 * 2
    assert struct.unpack_from("<4H", buf, payload_off) == (0x0300, 0x0004, 0x0008, 0x0000)
    old_floats = struct.unpack_from("<8f", buf, payload_off + 8)
    assert old_floats == (0.0, 126.0, 253.0, 420.0, 547.0, 621.0, 840.0, 1000.0), old_floats
    new_floats = (0.0, 310.0, 600.0, 890.0, 1080.0, 1180.0, 1440.0, 1620.0)
    struct.pack_into("<8f", buf, payload_off + 8, *new_floats)
    out = update_dex_checksums(buf)
    verify_dex_strict(out)
    return out, code_off


def repack_apk(src: Path, dst: Path, patched_dex: dict[str, bytes]) -> None:
    unsigned = dst.with_suffix(".unsigned.zip")
    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(unsigned, "w") as zout:
        for info in zin.infolist():
            name = info.filename
            if name.startswith("META-INF/") and (
                name == "META-INF/MANIFEST.MF" or name.endswith((".SF", ".RSA", ".DSA", ".EC"))
            ):
                continue
            payload = patched_dex.get(name) or zin.read(name)
            item = zipfile.ZipInfo(name, info.date_time)
            item.compress_type = info.compress_type
            item.external_attr = info.external_attr
            if item.compress_type == zipfile.ZIP_STORED:
                data_start = zout.fp.tell() + 30 + len(name.encode("utf-8"))
                pad = (-data_start) % 4096
                if pad:
                    if pad < 4:
                        pad += 4096
                    item.extra = struct.pack("<HH", 0xD935, pad - 4) + b"\x00" * (pad - 4)
            zout.writestr(item, payload)
    sign_apk_v2(str(unsigned), str(dst), signing_key=KEYS / "signing-key.pem", signing_cert=KEYS / "signing-cert.der")
    unsigned.unlink()
    with zipfile.ZipFile(src) as before, zipfile.ZipFile(dst) as after:
        assert after.testzip() is None
        for name in after.namelist():
            assert after.read(name) == (patched_dex.get(name) or before.read(name)), name


def set_kv_lines(path: Path, updates: dict[str, str], comment: str) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    applied = []
    seen = set()
    new_lines = []
    for line in lines:
        stripped = line.strip()
        if "=" in stripped and not stripped.startswith("#"):
            k = stripped.split("=", 1)[0].strip()
            if k in updates:
                new_val = f"{k}={updates[k]}"
                if line != new_val:
                    applied.append(f"updated: {line} -> {new_val}")
                new_lines.append(new_val)
                seen.add(k)
                continue
        new_lines.append(line)
    missing = [k for k in updates if k not in seen]
    if missing:
        if new_lines and new_lines[-1].strip():
            new_lines.append("")
        new_lines.append(comment)
        for k in missing:
            kv = f"{k}={updates[k]}"
            new_lines.append(kv)
            applied.append(f"added: {kv}")
    path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    return applied


def main() -> None:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    FIX_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Backups (preserve first backup untouched)
    src_apk_backup = BACKUP_DIR / "MiuiCamera.apk"
    if not src_apk_backup.exists():
        assert sha256(ROM_APK) == EXPECTED_APK_SHA, f"Unexpected ROM APK sha: {sha256(ROM_APK)}"
        shutil.copy2(ROM_APK, src_apk_backup)
    else:
        assert sha256(src_apk_backup) == EXPECTED_APK_SHA

    if ROM_OAT.exists() and not (BACKUP_DIR / "oat").exists():
        shutil.copytree(ROM_OAT, BACKUP_DIR / "oat")

    for src_cfg in (CAMX_TXT, VENDOR_PROP, PRODUCT_PROP):
        dst_bak = BACKUP_DIR / (src_cfg.parent.parent.name + "_" + src_cfg.name)
        if not dst_bak.exists():
            shutil.copy2(src_cfg, dst_bak)

    # 2. Patch DEXes in MiuiCamera.apk
    with zipfile.ZipFile(src_apk_backup, "r") as z:
        dex1 = z.read("classes.dex")
        dex2 = z.read("classes2.dex")
        dex4 = z.read("classes4.dex")
        dex9 = z.read("classes9.dex")

    p_dex1, bt_off = patch_classes1(dex1)
    p_dex2 = patch_classes2(dex2)
    p_dex4, k1_off = patch_classes4(dex4)
    p_dex9 = patch_classes9(dex9)

    patched_dex = {
        "classes.dex": p_dex1,
        "classes2.dex": p_dex2,
        "classes4.dex": p_dex4,
        "classes9.dex": p_dex9,
    }
    repack_apk(src_apk_backup, CANDIDATE, patched_dex)
    shutil.copy2(CANDIDATE, ROM_APK)
    if ROM_OAT.exists():
        shutil.rmtree(ROM_OAT)

    # Restore clean config sources before applying (idempotent)
    camx_changes = set_kv_lines(
        CAMX_TXT,
        {"oisMaxWaitingTime": "30", "aecMultiCamSync": "TRUE"},
        "# iPhone-style Smooth Zoom / CamX MultiCam sync",
    )
    vendor_changes = set_kv_lines(
        VENDOR_PROP,
        {
            "persist.vendor.sat.gyro.stable.threshold": "1.5",
            "persist.vendor.sat.fallback.delay.manual": "300",
        },
        "# iPhone-style Smooth Zoom / ArcSoft SAT tuning",
    )
    product_changes = set_kv_lines(
        PRODUCT_PROP,
        {"camera.debug.faceview.smooth.enable": "true"},
        "# iPhone-style Smooth Camera Zoom & UI",
    )

    report = {
        "source_apk": str(src_apk_backup.relative_to(WORK)),
        "source_apk_sha256": EXPECTED_APK_SHA,
        "candidate_apk": str(CANDIDATE.relative_to(WORK)),
        "candidate_apk_sha256": sha256(CANDIDATE),
        "installed_apk_sha256": sha256(ROM_APK),
        "stale_oat_removed": not ROM_OAT.exists(),
        "dex_patches": {
            "classes.dex": f"LI4/S;->bt @ {bt_off}: 400ms (0ms if <1.0f lens switch); LI4/S$b goto/16; LI4/U;->f,h video recording tabs unsuppressed",
            "classes2.dex": "LVr/i;->m & n: LinearInterpolator -> DecelerateInterpolator(2.5f)",
            "classes4.dex": f"Base->k1 @ {k1_off}: spline [0,310,600,890,1080,1180,1440,1620]",
            "classes9.dex": "LEl/d;->a & LFl/o;->I: DecelerateInterpolator(2.5f), 400ms (0ms if <1.0f); LBl/x;->D video recording tabs unsuppressed",
        },
        "camx_changes": camx_changes,
        "vendor_prop_changes": vendor_changes,
        "product_prop_changes": product_changes,
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
