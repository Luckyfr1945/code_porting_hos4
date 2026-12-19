#!/usr/bin/env python3
"""2026-11-19: make MiuiCamera 6.7.000070.0 still captures honour digital zoom on munch.

Root cause (logcat + dumpsys on device): the preview request carries the zoomed
SCALER_CROP_REGION, but ShotParallelBurst.startSessionCapture (Ln9/e1;->n()V) builds
each still request from a fresh TEMPLATE_STILL_CAPTURE and only sets a crop/zoom ratio
on the ultra-wide / super-resolution branch. Main-camera photos at 2x/5x/10x therefore
come out full-FOV (1x).

Fix part 1: just before CaptureRequest.Builder.build() (code unit 415, also the target of the
`if-eqz S` at 410, so every request in the burst gets it) call the app's own preview
zoom helper Ln9/r0;->o1(Builder, n9.f caps, n9.m0 config)V. Uses only registers that
are dead at that point (v8 is overwritten at 418, v9 is written before any read on all
successor paths); v2 holds Ln9/G0; (read as such at 426). No register remap.

Fix part 2: in photo mode the app switches zoomed shots (>= ~1.4x) to the HAL super-
resolution path (algoType 3); munch's SR path needs Xiaomi feature-hint/crop vendor tags this
camera never sends (HAL logs "GetFeatureHint() failed to get tag!") and outputs full FOV.
Camera2Module.updateSuperResolution() is patched to always take its MFNR branch.

Fix part 3: ultra-wide 0.6x preview LDC strip -> pref_camera_ultra_wide_ldc_key defaults to
false (z.J0()); the user's own setting still wins.

(Front-camera blue photos: patch_front_nv21() made the app aware of NV21 but the HAL reprocess
JPEG still read NV12; fixed in the vendor MIA GPU kernel instead - see patch_mia_front_nv21.py.)

(An ultra-wide crop-inset experiment, patch_uw_ldc_inset(), is NOT applied: it did not fix
the 0.6x preview LDC strip. That one is handled by pref_camera_ultra_wide_ldc_key=false.)

Writes a signed candidate APK to fixes/camera-zoom-20261119/. `--install` copies it
into the ROM tree (original backed up once to backups/camera-zoom-20261119/).
"""
from __future__ import annotations

import hashlib
import json
import shutil
import struct
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dex_mutator import Asm, DexMutator, _decode_insns, decode_mutf8_item, verify_dex_strict  # noqa: E402
from patch_miuikamera import sign_apk_v2  # noqa: E402

WORK = Path(__file__).resolve().parents[1]
ROM_APK = WORK / "port/ROM/product/priv-app/MiuiCamera/MiuiCamera.apk"
FIX = WORK / "fixes/camera-zoom-20261119"
BACKUP = WORK / "backups/camera-zoom-20261119/MiuiCamera.apk"
CANDIDATE = FIX / "MiuiCamera-capture-zoom.apk"
REPORT = WORK / "reports/camera-capture-zoom.json"
KEYS = WORK / "keys/camera"
STOCK_SHA = "0146721f6b00a846450d2ad8b0d336e36e8c31dc2750ea8ebfe8a2d760b56c1c"
DEX = "classes4.dex"
AT = 415
BUILDER = "Landroid/hardware/camera2/CaptureRequest$Builder;"
O1 = ("Ln9/r0;", "o1", "V", (BUILDER, "Ln9/f;", "Ln9/m0;"))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def method_ref(d: DexMutator, idx: int) -> str:
    c, _, n = d.methods[idx]
    return decode_mutf8_item(d.strings[d.types[c]]) + "->" + decode_mutf8_item(d.strings[n])


def field_ref(d: DexMutator, idx: int) -> str:
    c, _, n = d.fields[idx]
    return decode_mutf8_item(d.strings[d.types[c]]) + "->" + decode_mutf8_item(d.strings[n])


def check_site(d: DexMutator) -> None:
    entry = d._find_method_entry("Ln9/e1;", "n", "V", ())
    ci = d.code_by_off[entry[2]]
    assert (ci.registers_size, ci.ins_size) == (13, 1) and ci.outs_size >= 3, (ci.registers_size, ci.ins_size, ci.outs_size)
    ins = {pos: w for pos, _, w in _decode_insns(ci.units)}
    # 410: if-eqz v8, +5 -> 415 ; 412: invoke-virtual {v12, v3, v5} e1.D
    assert ins[410] == [0x0838, 0x0005]
    # 415: invoke-virtual {v5} Builder.build() ; 418: move-result-object v8
    assert ins[415][0] == 0x106E and ins[415][2] == 0x0005 and method_ref(d, ins[415][1]) == BUILDER + "->build"
    assert ins[418] == [0x080C]
    # 426: iget-object v0, v2, Ln9/G0;->F  (v2 is the G0 session object)
    assert ins[426][0] == 0x2054 and field_ref(d, ins[426][1]) == "Ln9/G0;->F"
    # 450: const/16 v9 (v9 written before any read after the loop)
    assert ins[450][0] == 0x0913


def patch_dex(original: bytes) -> bytes:
    d = DexMutator(original)
    check_site(d)
    asm = Asm(d)
    asm.iget_obj(8, 2, "Ln9/G0;", "F", "Ln9/f;")
    asm.iget_obj(9, 2, "Ln9/G0;", "G", "Ln9/l0;")
    asm.iget_obj(9, 9, "Ln9/l0;", "a", "Ln9/m0;")
    asm.invoke_static([5, 8, 9], *O1)
    d.patch_method_at("Ln9/e1;", "n", "V", (), asm.units(), at_u=AT, replace_units=0, drop_debug=True)
    out = d.build()
    verify_dex_strict(out)
    # Re-parse and confirm the inserted call sits right before build().
    chk = DexMutator(out)
    entry = chk._find_method_entry("Ln9/e1;", "n", "V", ())
    seq = [(pos, w) for pos, _, w in _decode_insns(chk.code_by_off[entry[2]].units)]
    idx = next(i for i, (pos, _) in enumerate(seq) if pos == AT)
    calls = [method_ref(chk, w[1]) for _, w in seq[idx:idx + 5] if (w[0] & 0xFF) in (0x6E, 0x71)]
    assert calls == ["Ln9/r0;->o1", BUILDER + "->build"], calls
    return out


SR_DEX = "classes.dex"
SR_CLASS = "Lcom/android/camera/module/Camera2Module;"
# updateSuperResolution(): 79 invoke isMfnrNeeded; 82 move-result v3; 83 if-eqz v3,+26 (-> SR mutex mode 2)
SR_EXPECT = {79: [0x106E], 82: [0x030A], 83: [0x0338, 0x001A], 85: [0x6054]}


def patch_sr_off(original: bytes) -> tuple[bytes, int]:
    """Photo mode never enters the SR mutex mode: munch's HAL SR path needs Xiaomi
    feature-hint/crop tags this camera never sends, so SR shots come out at 1x.
    NOP the `if-eqz isMfnrNeeded` so updateSuperResolution always takes the MFNR branch
    (setSuperResolutionEnabled(false) / reset mutex mode). Same size, in place."""
    import zlib
    d = DexMutator(original)
    cd = d._find_class_def(SR_CLASS)
    entries = [e for e in d.class_data_by_off[cd[6]]["dmethods"] + d.class_data_by_off[cd[6]]["vmethods"]
               if decode_mutf8_item(d.strings[d.methods[e[0]][2]]) == "updateSuperResolution" and e[2]]
    assert len(entries) == 1, entries
    code_off = entries[0][2]
    ins = {pos: w for pos, _, w in _decode_insns(d.code_by_off[code_off].units)}
    for pos, prefix in SR_EXPECT.items():
        assert ins[pos][:len(prefix)] == prefix, (pos, ins[pos])
    assert method_ref(d, ins[79][1]).endswith("->isMfnrNeeded")
    patched = bytearray(original)
    off = code_off + 16 + 83 * 2
    assert patched[off:off + 4] == bytes.fromhex("38031a00")
    patched[off:off + 4] = b"\0\0\0\0"
    patched[12:32] = hashlib.sha1(patched[32:]).digest()
    struct.pack_into("<I", patched, 8, zlib.adler32(patched[12:]) & 0xFFFFFFFF)
    chk = DexMutator(bytes(patched))
    assert chk.code_by_off[code_off].units[83:85] == [0, 0]
    return bytes(patched), code_off


UW_DEX = "classes2.dex"
UW_WIDTH = 3264          # munch ultra-wide active array width (main 4624, front 2592, macro 1600)
UW_ZOOM_BITS = 0x3F828F5C  # 1.02f -> crop Rect(32,24 - 3232,2424) instead of the full array


def patch_uw_ldc_inset(original: bytes) -> tuple[bytes, int]:
    """Ultra-wide preview at 0.6x showed a garbage strip on the right edge. The HAL LDC node
    (com.qti.node.ldc, JIIGAN undistort) only computes a valid map after the crop region has
    differed from its initial full-array value at least once (pinching back to 0.6x is clean,
    tapping 0.6 is not). CropRegionUtil.toCropRegion (LVr/d;->b(F,Rect)) now clamps zoom to
    >= 1.02 when the active array is the 3264-wide ultra-wide one, so the very first request
    already carries a crop that differs enough (2%) to make the node recompute its map."""
    d = DexMutator(original)
    entry = d._find_method_entry("LVr/d;", "b", "Landroid/graphics/Rect;", ("F", "Landroid/graphics/Rect;"))
    ci = d.code_by_off[entry[2]]
    assert (ci.registers_size, ci.ins_size) == (9, 2), (ci.registers_size, ci.ins_size)
    ins = {pos: w for pos, _, w in _decode_insns(ci.units)}
    # 16: if-eqz v1 -> throw ; 18: invoke-virtual {v8} Rect.width ; 21: move-result v0 ; 27: move-result v1
    assert ins[16][0] == 0x0138 and ins[18][0] == 0x106E and ins[18][2] == 0x0008
    assert method_ref(d, ins[18][1]) == "Landroid/graphics/Rect;->width" and ins[21] == [0x000A] and ins[27] == [0x010A]
    assert ins[37] == [0x74C8]  # mul-float/2addr v4, v7 (zoom is read after the insertion point)
    asm = Asm(d)
    asm.invoke_virtual([8], "Landroid/graphics/Rect;", "width", "I", ())
    asm.move_result(0)
    asm._emit(2, "u2", 0x00D0, (-UW_WIDTH) & 0xFFFF)   # add-int/lit16 v0, v0, #-3264
    asm.if_nez(0, "keep")
    asm._emit(2, "u2", 0x0115, 0x3F80)                  # const/high16 v1, 1.0f
    asm._emit(2, "u2", 0x002E, 0x0107)                  # cmpg-float v0, v7, v1
    asm._ifz(0x3C, 0, "keep")                           # if-gtz v0 -> keep (zoom > 1)
    asm._emit(1, "u1", 0x0714)                          # const v7, #UW_ZOOM_BITS
    asm._emit(2, "u2", UW_ZOOM_BITS & 0xFFFF, UW_ZOOM_BITS >> 16)
    asm.label("keep")
    d.patch_method_at("LVr/d;", "b", "Landroid/graphics/Rect;", ("F", "Landroid/graphics/Rect;"), asm.units(),
                      at_u=18, replace_units=0, drop_debug=True)
    out = d.build()
    verify_dex_strict(out)
    chk = DexMutator(out)
    e2 = chk._find_method_entry("LVr/d;", "b", "Landroid/graphics/Rect;", ("F", "Landroid/graphics/Rect;"))
    at = {pos: w for pos, _, w in _decode_insns(chk.code_by_off[e2[2]].units)}
    n = 17  # inserted code units
    assert method_ref(chk, at[18][1]) == "Landroid/graphics/Rect;->width" and at[21] == [0x000A], (at[18], at[21])
    assert at[22] == [0x00D0, 0xF340] and at[26] == [0x0115, 0x3F80] and at[28] == [0x002E, 0x0107]
    assert at[24][0] == 0x0039 and 24 + at[24][1] == 18 + n          # if-nez v0 -> original code
    assert at[30][0] == 0x003C and 30 + at[30][1] == 18 + n          # if-gtz v0 -> original code
    assert at[32] == [0x0714, UW_ZOOM_BITS & 0xFFFF, UW_ZOOM_BITS >> 16]
    assert method_ref(chk, at[18 + n][1]) == "Landroid/graphics/Rect;->width" and at[18 + n][2] == 0x0008
    assert at[18 + n + 19] == [0x74C8]                              # mul-float/2addr v4, v7 still reads zoom
    return out, entry[2]


CC = "Landroid/hardware/camera2/CameraCharacteristics;"


def patch_front_nv21(dex_data: bytes) -> tuple[bytes, int]:
    """Front-camera photos were blue: munch's HAL delivers the front YUV_420_888 snapshot
    stream in NV21 (V,U) order (verified with MIA beauty/GPU node dumps: frames render
    correctly only as NV21, HDR bypassed). The app supports this via the Xiaomi capability
    read in Ln9/g;->N0(Ln9/f;)I (2 = NV21; consumed by bh.f.r()/g.Z4() in the capture,
    JPEG and GL paths), but munch's HAL does not publish that tag (-> -1). When the tag is
    absent, return 2 for LENS_FACING_FRONT cameras; rear cameras keep -1."""
    d = DexMutator(dex_data)
    entry = d._find_method_entry("Ln9/g;", "N0", "I", ("Ln9/f;",))
    ci = d.code_by_off[entry[2]]
    assert (ci.registers_size, ci.ins_size) == (4, 1) and ci.outs_size >= 2
    ins = {pos: w for pos, _, w in _decode_insns(ci.units)}
    assert ins[27] == [0x0012] and ins[28] == [0x0039, 0x0004]          # const/4 v0,0 ; if-nez v0 -> 32
    assert ins[30] == [0xF012] and ins[31] == [0x0528]                  # const/4 v0,-1 ; goto -> 36
    assert ins[18][0] == 0x3254 and field_ref(d, ins[18][1]) == "Ln9/f;->d"   # caps.d = CameraCharacteristics
    asm = Asm(d)
    asm.const_4(0, -1)
    asm.iget_obj(1, 3, "Ln9/f;", "d", CC)
    asm.if_eqz(1, "done")
    asm.sget_obj(2, CC, "LENS_FACING", "Landroid/hardware/camera2/CameraCharacteristics$Key;")
    asm.invoke_virtual([1, 2], CC, "get", "Ljava/lang/Object;", ("Landroid/hardware/camera2/CameraCharacteristics$Key;",))
    asm.move_result_obj(1)
    asm.check_cast(1, "Ljava/lang/Integer;")
    asm.if_eqz(1, "done")
    asm.invoke_virtual([1], "Ljava/lang/Integer;", "intValue", "I", ())
    asm.move_result(1)
    asm.if_nez(1, "done")          # CameraMetadata.LENS_FACING_FRONT == 0
    asm.const_4(0, 2)
    asm.label("done")
    d.patch_method_at("Ln9/g;", "N0", "I", ("Ln9/f;",), asm.units(), at_u=30, replace_units=1, drop_debug=True)
    out = d.build()
    verify_dex_strict(out)
    chk = DexMutator(out)
    e2 = chk._find_method_entry("Ln9/g;", "N0", "I", ("Ln9/f;",))
    seq = [(pos, w) for pos, _, w in _decode_insns(chk.code_by_off[e2[2]].units)]
    calls = [method_ref(chk, w[1]) for _, w in seq if (w[0] & 0xFF) in (0x6E, 0x71)]
    assert CC + "->get" in calls and "Ljava/lang/Integer;->intValue" in calls, calls
    at = dict(seq)
    assert at[30] == [0xF012], at[30]
    return out, entry[2]


def patch_uw_ldc_default_off(dex_data: bytes) -> tuple[bytes, int]:
    """Ultra-wide 0.6x preview showed a garbage strip on the right edge: munch's HAL preview LDC
    node (com.qti.node.ldc + libwa_widelens_undistort) keeps a wrong initial map. The hidden
    setting pref_camera_ultra_wide_ldc_key=false removes the LDC preview node (verified on
    device); photo distortion correction is done separately by the MIA JIIGAN capture node.
    com.android.camera.data.data.z.J0() reads it with default true -> make the default false."""
    import zlib
    d = DexMutator(dex_data)
    cd = d._find_class_def("Lcom/android/camera/data/data/z;")
    entries = [e for e in d.class_data_by_off[cd[6]]["dmethods"] + d.class_data_by_off[cd[6]]["vmethods"]
               if decode_mutf8_item(d.strings[d.methods[e[0]][2]]) == "J0" and e[2]]
    assert len(entries) == 1
    code_off = entries[0][2]
    ins = {pos: w for pos, _, w in _decode_insns(d.code_by_off[code_off].units)}
    assert decode_mutf8_item(d.strings[ins[4][1]]) == "pref_camera_ultra_wide_ldc_key" and ins[6] == [0x1212]
    assert method_ref(d, ins[7][1]) == "Lii/a;->h"
    patched = bytearray(dex_data)
    off = code_off + 16 + 6 * 2
    assert patched[off:off + 2] == bytes.fromhex("1212")
    patched[off:off + 2] = bytes.fromhex("1202")   # const/4 v2, 0
    patched[12:32] = hashlib.sha1(patched[32:]).digest()
    struct.pack_into("<I", patched, 8, zlib.adler32(patched[12:]) & 0xFFFFFFFF)
    assert DexMutator(bytes(patched)).code_by_off[code_off].units[6] == 0x0212
    return bytes(patched), code_off


def repack(src: Path, dst: Path, dex_name: str, dex_bytes: bytes, extra: dict[str, bytes] | None = None) -> None:
    payloads = {dex_name: dex_bytes, **(extra or {})}
    unsigned = dst.with_suffix(".unsigned.zip")
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(unsigned, "w") as zout:
        for info in zin.infolist():
            name = info.filename
            if name.startswith("META-INF/") and (name == "META-INF/MANIFEST.MF" or name.endswith((".SF", ".RSA", ".DSA", ".EC"))):
                continue
            payload = payloads.get(name) or zin.read(name)
            item = zipfile.ZipInfo(name, info.date_time)
            item.compress_type = info.compress_type
            item.external_attr = info.external_attr
            if item.compress_type == zipfile.ZIP_STORED:
                data_start = zout.fp.tell() + 30 + len(name.encode())
                pad = (-data_start) % 4096
                if pad:
                    if pad < 4:
                        pad += 4096
                    item.extra = struct.pack("<HH", 0xD935, pad - 4) + b"\0" * (pad - 4)
            zout.writestr(item, payload)
    sign_apk_v2(str(unsigned), str(dst), signing_key=KEYS / "signing-key.pem", signing_cert=KEYS / "signing-cert.der")
    unsigned.unlink()
    with zipfile.ZipFile(src) as before, zipfile.ZipFile(dst) as after:
        assert after.testzip() is None
        for name in after.namelist():
            assert after.read(name) == (payloads.get(name) or before.read(name)), name


def main() -> None:
    install = "--install" in sys.argv[1:]
    source = BACKUP if BACKUP.exists() else ROM_APK
    assert sha256(source) == STOCK_SHA, f"unexpected source APK {source}"
    FIX.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(source) as z:
        original = z.read(DEX)
        sr_original = z.read(SR_DEX)
    patched = patch_dex(original)
    # patch_front_nv21() is kept for reference only: the blue front photos are fixed in the vendor
    # MIA GPU kernel instead (scripts/patch_mia_front_nv21.py); the app must keep treating the
    # MIA output as NV12.
    sr_patched, sr_code_off = patch_sr_off(sr_original)
    sr_patched, ldc_code_off = patch_uw_ldc_default_off(sr_patched)
    # patch_uw_ldc_inset() is kept for reference only: tested on device 2026-11-19, a static
    # crop inset does not fix the ultra-wide LDC preview strip (1.02x made it wider).
    repack(source, CANDIDATE, DEX, patched, {SR_DEX: sr_patched})
    report = {
        "source_apk": str(source.relative_to(WORK)), "source_sha256": STOCK_SHA,
        "candidate": str(CANDIDATE.relative_to(WORK)), "candidate_sha256": sha256(CANDIDATE),
        "dex": DEX, "method": "Ln9/e1;->n()V (ShotParallelBurst.startSessionCapture)",
        "insert_before_code_unit": AT,
        "inserted": "iget-object v8,v2,G0.F; iget-object v9,v2,G0.G; iget-object v9,v9,l0.a; invoke-static {v5,v8,v9} Ln9/r0;->o1",
        "registers_changed": False, "dynamic_crop_override_bypassed": False,
        "sr_disabled": {"dex": SR_DEX, "method": SR_CLASS + "->updateSuperResolution()V", "code_off": sr_code_off,
                        "change": "units 83-84 if-eqz v3,+26 -> nop nop (always MFNR branch)"},
        "uw_preview_ldc_default_off": {"dex": SR_DEX, "method": "Lcom/android/camera/data/data/z;->J0()Z", "code_off": ldc_code_off,
                                       "change": "pref_camera_ultra_wide_ldc_key default true -> false"},
        "signing": "keys/camera (original APK was signed with an 'Android Debug' key)",
        "installed_in_rom": False,
    }
    if install:
        if not BACKUP.exists():
            BACKUP.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROM_APK, BACKUP)
        shutil.copy2(CANDIDATE, ROM_APK)
        report["installed_in_rom"] = True
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
