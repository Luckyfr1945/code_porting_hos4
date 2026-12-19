#!/usr/bin/env python3
"""
Fix two ROM issues on munch HyperOS 4 port:

1. Low maximum brightness (~119/2047 hardware backlight at 100% slider):
   a) ro.product.product.manufacturer / ro.product.system_ext.manufacturer were 'QUALCOMM'
      while ro.product.property_source_order=product,... gave ro.product.manufacturer='QUALCOMM'.
      vendor/lib64/hw/lights.kona.so switches to 24-bit RGB luminance conversion unless
      ro.product.manufacturer == 'Xiaomi', turning raw 12-bit integer 128 into ~119/2047.
      Fix: set ro.product.product.manufacturer=Xiaomi and ro.product.system_ext.manufacturer=Xiaomi.
   b) HyperOS 4 framework.jar, services.jar, and miui-services.jar read the new *_hyper
      framework-res integer IDs (0x010e015d/60/62/64 = defaults 10/102/255/10), whereas
      munch's signed AospFrameworkResOverlay.apk overrides the standard IDs (0x010e015c/5f/61/63
      = 5/307/4095/5 for 12-bit panel). Fix: map those *_hyper const IDs to their standard IDs
      across all 18 call sites in framework.jar, services.jar, and miui-services.jar.

2. OTP / IMS / Telephony HIDL incompatibility:
   PORT's system_ext/priv-app/ims/ims.apk (hidl=0) and QtiTelephony/QtiTelephony.apk (hidl=7)
   only supported AIDL HALs, leaving org.codeaurora.ims UNAVAILABLE and causing IQtiRadioStable
   SELinux denials because munch vendor exposes HIDL IImsRadio@1.7 & IQtiRadio@2.4.
   Fix: replace ims/ & QtiTelephony/ APKs (plus libimscamera_jni.so) from REF HyperOS 4 build
   which retains full dual-stack HIDL + AIDL support with matching Xiaomi MIUI platform cert,
   strip stale oat/, and update system_ext_fs_config & system_ext_file_contexts.
"""
from __future__ import annotations

import shutil
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dex_mutator

ROOT = Path("/home/kiki/port-rom/work")
PORT_ROM = ROOT / "port/ROM"
REF_ROM = ROOT / "reference/full"
BUILD_CFG = ROOT / "port/build_config"

HYPER_RES_REMAP = {
    0x010E015D: 0x010E015C,  # config_screenBrightnessDim_hyper -> Dim (5)
    0x010E0160: 0x010E015F,  # config_screenBrightnessSettingDefault_hyper -> Default (307)
    0x010E0162: 0x010E0161,  # config_screenBrightnessSettingMaximum_hyper -> Maximum (4095)
    0x010E0164: 0x010E0163,  # config_screenBrightnessSettingMinimum_hyper -> Minimum (5)
}

DEX_TARGETS = {
    "system/system/framework/framework.jar": {
        "classes3.dex": [
            ("Landroid/os/PowerManager;", "getDefaultScreenBrightnessSetting"),
            ("Landroid/os/PowerManager;", "getMaximumScreenBrightnessSetting"),
            ("Landroid/os/PowerManager;", "getMinimumScreenBrightnessSetting"),
        ],
        "classes5.dex": [
            ("Lcom/android/internal/display/BrightnessSynchronizer;", "<clinit>"),
        ],
    },
    "system/system/framework/services.jar": {
        "classes2.dex": [
            ("Lcom/android/server/display/DisplayDeviceConfig;", "loadBrightnessConstraintsFromConfigXml"),
            ("Lcom/android/server/display/DisplayDeviceConfig;", "loadBrightnessDefaultFromConfigXml"),
        ],
        "classes3.dex": [
            ("Lcom/android/server/power/PowerManagerService;", "<init>"),
        ],
    },
    "system_ext/framework/miui-services.jar": {
        "classes.dex": [
            ("Lcom/android/server/MiuiUiModeManagerServiceStubImpl;", "<clinit>"),
            ("Lcom/android/server/display/BrightnessSynchronizerImpl;", "<clinit>"),
            ("Lcom/android/server/display/DozeAutoBrightnessController$3;", "onSensorChanged"),
            ("Lcom/android/server/display/DozeAutoBrightnessController;", "updateAutoBrightness"),
            ("Lcom/android/server/display/DozeAutoBrightnessController;", "updateDataToSensorhub"),
            ("Lcom/android/server/display/RampRateController;", "<init>"),
        ],
        "classes2.dex": [
            ("Lcom/miui/server/input/knock/checker/KnockGestureHorizontalBrightness$BrightnessUtils;", "<clinit>"),
        ],
    },
}


def patch_manufacturer_props() -> None:
    targets = [
        (PORT_ROM / "product/etc/build.prop", "ro.product.product.manufacturer=QUALCOMM", "ro.product.product.manufacturer=Xiaomi"),
        (PORT_ROM / "system_ext/etc/build.prop", "ro.product.system_ext.manufacturer=QUALCOMM", "ro.product.system_ext.manufacturer=Xiaomi"),
    ]
    for path, old, new in targets:
        txt = path.read_text(encoding="utf-8")
        if new in txt and old not in txt:
            print(f"Already set {new} in {path}")
            continue
        assert old in txt, f"Expected {old!r} in {path}"
        path.write_text(txt.replace(old, new, 1), encoding="utf-8")
        print(f"Updated {path}: {old} -> {new}")


def _decode_str(dm: dex_mutator.DexMutator, idx: int) -> str:
    return dex_mutator.decode_mutf8_item(dm.strings[idx])


def mutate_hyper_res_ids(raw: bytes, class_method_pairs: list[tuple[str, str]]) -> bytes:
    patched = 0
    cur = raw
    for cls_desc, meth_name in class_method_pairs:
        found_for_pair = 0
        while True:
            dm = dex_mutator.DexMutator(cur)
            cd = dm._find_class_def(cls_desc)
            cdata = dm.class_data_by_off[cd[6]]
            did_one = False
            for mid, _flags, coff in cdata["dmethods"] + cdata["vmethods"]:
                if coff == 0:
                    continue
                if _decode_str(dm, dm.methods[mid][2]) != meth_name:
                    continue
                ci = dm.code_by_off[coff]
                for off_u, _kind, rw in dex_mutator._decode_insns(ci.units):
                    if (rw[0] & 0xFF) == 0x14 and len(rw) == 3:
                        val = rw[1] | (rw[2] << 16)
                        if val in HYPER_RES_REMAP:
                            new_val = HYPER_RES_REMAP[val]
                            new_units = [rw[0], new_val & 0xFFFF, (new_val >> 16) & 0xFFFF]
                            rt = dm.protos[dm.methods[mid][1]][1]
                            pts = dm.protos[dm.methods[mid][1]][2]
                            dm.patch_method_at(
                                cls_desc,
                                meth_name,
                                _decode_str(dm, dm.types[rt]),
                                tuple(_decode_str(dm, dm.types[p]) for p in pts),
                                new_units,
                                at_u=off_u,
                                replace_units=3,
                            )
                            cur = dm.build()
                            patched += 1
                            found_for_pair += 1
                            did_one = True
                            break
                        elif val in HYPER_RES_REMAP.values():
                            found_for_pair += 1
                if did_one:
                    break
            if not did_one:
                break
        assert found_for_pair > 0, f"No brightness ID constant found in {cls_desc}->{meth_name}"
    if patched == 0:
        return raw
    return cur


def patch_brightness_jars() -> None:
    for rel_jar, dex_map in DEX_TARGETS.items():
        jar_path = PORT_ROM / rel_jar
        tmp = jar_path.with_suffix(".jar.tmp")
        changed = False
        with zipfile.ZipFile(jar_path, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
            for info in zin.infolist():
                raw = zin.read(info.filename)
                if info.filename in dex_map:
                    new_raw = mutate_hyper_res_ids(raw, dex_map[info.filename])
                    if new_raw != raw:
                        dex_mutator.verify_dex_strict(new_raw)
                        raw = new_raw
                        changed = True
                ni = zipfile.ZipInfo(info.filename, date_time=(2009, 1, 1, 0, 0, 0))
                ni.compress_type = info.compress_type
                ni.external_attr = info.external_attr
                zout.writestr(ni, raw)
        if changed:
            tmp.replace(jar_path)
            fsv = jar_path.with_name(jar_path.name + ".fsv_meta")
            if fsv.exists():
                fsv.unlink()
            print(f"Patched brightness *_hyper IDs in {jar_path}")
        else:
            tmp.unlink()
            print(f"Already patched: {jar_path}")


def replace_ims_and_qtitelephony() -> None:
    for rel_apk in [
        "system_ext/priv-app/ims/ims.apk",
        "system_ext/priv-app/QtiTelephony/QtiTelephony.apk",
    ]:
        src = REF_ROM / rel_apk
        dst = PORT_ROM / rel_apk
        assert src.is_file(), f"Missing REF APK: {src}"
        shutil.copy2(src, dst)
        oat_dir = dst.parent / "oat"
        if oat_dir.exists():
            shutil.rmtree(oat_dir)
        fsv = dst.with_name(dst.name + ".fsv_meta")
        if fsv.exists():
            fsv.unlink()
        print(f"Replaced {dst} from REF (removed stale oat/)")

    jni_rel = "system_ext/priv-app/ims/lib/arm64/libimscamera_jni.so"
    src_jni = REF_ROM / jni_rel
    dst_jni = PORT_ROM / jni_rel
    assert src_jni.is_file(), f"Missing REF JNI: {src_jni}"
    dst_jni.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_jni, dst_jni)
    print(f"Added {dst_jni}")

    media_jni_rel = "system_ext/lib64/libimsmedia_jni.so"
    src_media_jni = REF_ROM / media_jni_rel
    dst_media_jni = PORT_ROM / media_jni_rel
    assert src_media_jni.is_file(), f"Missing REF media JNI: {src_media_jni}"
    shutil.copy2(src_media_jni, dst_media_jni)
    print(f"Replaced {dst_media_jni} from REF")

    # Update system_ext_fs_config: drop oat entries for ims/QtiTelephony, add libimscamera_jni.so
    fs_cfg = BUILD_CFG / "system_ext_fs_config"
    drop_prefixes = (
        "system_ext/priv-app/ims/oat",
        "system_ext/priv-app/QtiTelephony/oat",
    )
    new_jni_fs = "system_ext/priv-app/ims/lib/arm64/libimscamera_jni.so 0 0 0644"
    lines = [
        ln for ln in fs_cfg.read_text(encoding="utf-8").splitlines()
        if not ln.startswith(drop_prefixes)
    ]
    if new_jni_fs not in lines:
        idx = lines.index("system_ext/priv-app/ims/lib/arm64/libSurfaceUtil_jni.so 0 0 0644")
        lines.insert(idx + 1, new_jni_fs)
    fs_cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Update system_ext_file_contexts similarly
    fc = BUILD_CFG / "system_ext_file_contexts"
    drop_fc_prefixes = (
        "/system_ext/priv\\-app/ims/oat",
        "/system_ext/priv\\-app/QtiTelephony/oat",
    )
    new_jni_fc = r"/system_ext/priv\-app/ims/lib/arm64/libimscamera_jni\.so u:object_r:system_file:s0"
    fc_lines = [
        ln for ln in fc.read_text(encoding="utf-8").splitlines()
        if not ln.startswith(drop_fc_prefixes)
    ]
    if new_jni_fc not in fc_lines:
        idx = fc_lines.index(r"/system_ext/priv\-app/ims/lib/arm64/libSurfaceUtil_jni\.so u:object_r:system_file:s0")
        fc_lines.insert(idx + 1, new_jni_fc)
    fc.write_text("\n".join(fc_lines) + "\n", encoding="utf-8")
    print("Updated system_ext_fs_config & system_ext_file_contexts")


def main() -> None:
    patch_manufacturer_props()
    patch_brightness_jars()
    replace_ims_and_qtitelephony()
    print("DONE fix_brightness_and_otp.py")


if __name__ == "__main__":
    main()
