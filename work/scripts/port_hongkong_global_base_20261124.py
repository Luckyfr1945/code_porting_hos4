#!/usr/bin/env python3
"""
Clean end-to-end base migration & full port pipeline:
Donor: Xiaomi 18 Pro Global (hongkong_global_images_OS4.0.5.0.XFRMIXM, Android 17 SDK 37)
Target: POCO F4 (munch, stock OS1.0.8.0.ULMIDXM vendor + Ki-kernel v1.6 + TWRP)

Includes:
1. Upper partition swap (system, system_ext, product, mi_ext) + stripped *_fs_config/*_file_contexts.
2. Dual-ABI 32-bit compatibility layer + VNDK 30 + SELinux 30.0 mappings from reference/full.
3. munch hardware identity, device_features (without support_aod_fullscreen), displayconfig,
   overlays (AospFrameworkRes, DevicesAndroid, MiuiFrameworkRes, GestureLine, ProjectKiSettings),
   munch-patched MiuiCamera, MaliciousSettings, dual-stack HIDL+AIDL ims & QtiTelephony.
4. Light debloat + removal of unused rear-screen HongKong media/bootanimation.
5. Native ART (4/2) + SurfaceFlinger (1000ms) + UFFD GC disabled (kernel 4.19 compat).
6. App mods (privapp enforce retained): Installer V3, HyperOS 4 AOD v4.0, Rust Launcher v1.4,
   Stock SystemUI Plugin, HyperOS Security V8.
7. Bytecode patches (dynamic discovery + DexMutator + verify_dex_strict + 4B ZIP_STORED alignment):
   - Built-in CorePatch (framework.jar + services.jar, keeping PUBLIC_KEY=4 & PERMISSION=16 safety)
   - Malicious Settings backend (ServerHooks + KiHooks + SettingsObserver + FLAG_SECURE dynamic)
   - Brightness *_hyper 12-bit resource remap (18 call sites + manufacturer=Xiaomi)
   - IME insets fix (MiuiSplitInputMethodImpl + ViewRootImplStubImpl)
   - Side-fingerprint screen-off blank fix (handleAcquiredInfo + isDefaultPressUnlock)
   - Non-native full-screen AOD bootloop guard (full_screen_aod_on = 0)
   - Clean stale boot*.vdex / oat / .prof / .fsv_meta for all modified JARs & APKs.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dex_mutator as dm  # noqa: E402
import patch_malicious_backend as mal  # noqa: E402

ROOT = Path("/home/kiki/port-rom/work")
ROM = ROOT / "port/ROM"
DONOR = ROOT / "donor-hongkong/extracted"
REF = ROOT / "reference/full"
ASSETS = ROOT / "munch-assets"
UNDUHAN = Path("/home/kiki/Unduhan")

UPPER_PARTS = ("system", "system_ext", "product", "mi_ext")

OPTIONAL_APP_DEBLOAT = (
    "mi_ext/product/priv-app/MIBrowserGlobal_builtin_before_2021",
    "product/priv-app/PersonalSafety",
    "product/app/Videos",
    "mi_ext/product/data-app/MIUIVirtualSim",
    "product/app/MiBugReportOS4Global",
    "mi_ext/product/data-app/MIUIHuanjiGlobal",
    "mi_ext/product/data-app/XMRemoteController",
    "product/priv-app/MIUIMusicGlobal",
    "mi_ext/product/data-app/MIUICompassGlobal",
    "mi_ext/product/data-app/SmartHome",
)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def copy_replace(src: Path, dst: Path) -> None:
    if src.is_dir():
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst, symlinks=True)
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.is_symlink() or dst.exists():
            dst.unlink()
        shutil.copy2(src, dst, follow_symlinks=False)


def copy_merge(src: Path, dst: Path) -> None:
    if src.is_dir():
        if dst.exists():
            for ex in dst.rglob("*"):
                if not ex.is_symlink():
                    ex.chmod(ex.stat().st_mode | 0o200)
        for link in src.rglob("*"):
            tgt = dst / link.relative_to(src)
            if link.is_symlink() and tgt.is_symlink():
                tgt.unlink()
        shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True)
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.is_symlink():
            dst.unlink()
        elif dst.exists():
            dst.chmod(dst.stat().st_mode | 0o200)
        shutil.copy2(src, dst, follow_symlinks=False)


def rewrite_jar_dexes(jar_path: Path, mutators: dict[str, callable]) -> None:
    tmp = jar_path.with_suffix(".jar.tmp")
    written = set()
    with zipfile.ZipFile(jar_path, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            if info.filename in mutators:
                res = mutators[info.filename](raw)
                if res is not None:
                    raw = res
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
    tmp.replace(jar_path)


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


# ---------------------------------------------------------------------------
# Step 1: Swap 4 upper partitions + stripped configs from extracted hongkong
# ---------------------------------------------------------------------------

def swap_donor_partitions() -> None:
    print("=== Step 1: Swapping 4 upper partitions from hongkong ===")
    assert (DONOR / "system_a").is_dir(), f"Missing extracted donor at {DONOR}"
    cfg_dst = ROM / "config"
    for p in UPPER_PARTS:
        dst_dir = ROM / p
        if dst_dir.exists():
            shutil.rmtree(dst_dir)
        shutil.move(str(DONOR / f"{p}_a"), str(dst_dir))

        fs_src = DONOR / "config" / f"{p}_a_fs_config"
        fc_src = DONOR / "config" / f"{p}_a_file_contexts"
        opt_src = DONOR / "config" / f"{p}_a_fs_options"

        fs_txt = re.sub(rf"(?m)^{p}_a(?=/|\s)", p, fs_src.read_text(encoding="utf-8"))
        fc_txt = fc_src.read_text(encoding="utf-8").replace(f"/{p}_a", f"/{p}")
        (cfg_dst / f"{p}_fs_config").write_text(fs_txt, encoding="utf-8")
        (cfg_dst / f"{p}_file_contexts").write_text(fc_txt, encoding="utf-8")
        if opt_src.exists():
            shutil.copy2(opt_src, cfg_dst / f"{p}_fs_options")

    shutil.rmtree(ROOT / "donor-hongkong", ignore_errors=True)
    print("Swapped upper partitions and normalized configs; cleaned staging dir.")


# ---------------------------------------------------------------------------
# Step 2: 32-bit compatibility, VNDK 30, SELinux 30.0 mappings
# ---------------------------------------------------------------------------

def apply_compat_layer() -> None:
    print("=== Step 2: Applying 32-bit compat, VNDK 30, SELinux 30.0 mappings ===")
    copy_merge(REF / "system/system/lib", ROM / "system/system/lib")
    for name in ("linker", "linker_asan"):
        src = REF / "system/system/bin/bootstrap" / name
        if src.exists():
            copy_merge(src, ROM / "system/system/bin/bootstrap" / name)
    ln = ROM / "system/system/bin/linker"
    if not ln.exists() and not ln.is_symlink():
        ln.symlink_to("/apex/com.android.runtime/bin/linker")

    rt_dst = ROM / "system/system/apex/com.android.runtime.apex"
    copy_merge(REF / "system/system/apex/com.android.runtime.apex", rt_dst)
    strip_fsv_and_oat(rt_dst)

    vndk30_dst = ROM / "system_ext/apex/com.android.vndk.v30.apex"
    copy_merge(REF / "system_ext/apex/com.android.vndk.v30.apex", vndk30_dst)

    vintf = ROM / "system_ext/etc/vintf/manifest.xml"
    vtxt = vintf.read_text(encoding="utf-8")
    if "<version>30</version>" not in vtxt:
        vtxt = vtxt.replace(
            "</manifest>",
            "    <vendor-ndk>\n        <version>30</version>\n    </vendor-ndk>\n</manifest>",
        )
        vintf.write_text(vtxt, encoding="utf-8")

    for base in ("system/system", "system_ext", "product"):
        for name in ("30.0.cil", "30.0.compat.cil"):
            src = REF / base / "etc/selinux/mapping" / name
            if src.exists():
                copy_merge(src, ROM / base / "etc/selinux/mapping" / name)


# ---------------------------------------------------------------------------
# Step 3: munch hardware assets, overlays, camera, Malicious, IMS/QtiTelephony, debloat
# ---------------------------------------------------------------------------

def apply_munch_assets_and_debloat() -> dict:
    print("=== Step 3: Applying munch assets, IMS HIDL stack, and light debloat ===")
    copy_replace(ASSETS / "device_features", ROM / "product/etc/device_features")
    copy_replace(ASSETS / "displayconfig", ROM / "product/etc/displayconfig")

    for ov in (
        "AospFrameworkResOverlay.apk",
        "DevicesAndroidOverlay.apk",
        "MiuiFrameworkResOverlay.apk",
        "GestureLineOverlay.apk",
        "ProjectKiSettingsOverlay.apk",
    ):
        copy_replace(ASSETS / "overlays" / ov, ROM / "product/overlay" / ov)

    copy_replace(ASSETS / "MiuiCamera", ROM / "product/priv-app/MiuiCamera")
    iphone_cam = ROOT / "fixes/camera-smooth-zoom-20261123/MiuiCamera-iphone-zoom.apk"
    if iphone_cam.is_file():
        copy_replace(iphone_cam, ROM / "product/priv-app/MiuiCamera/MiuiCamera.apk")
        strip_fsv_and_oat(ROM / "product/priv-app/MiuiCamera/MiuiCamera.apk")
    copy_replace(
        ASSETS / "malicious/MaliciousSettings.apk",
        ROM / "product/priv-app/MaliciousSettings/MaliciousSettings.apk",
    )
    copy_replace(
        ASSETS / "malicious/privapp-permissions-malicious.xml",
        ROM / "product/etc/permissions/privapp-permissions-malicious.xml",
    )

    # Dual-stack HIDL + AIDL IMS & QtiTelephony from reference/full (for OTP/VoLTE on munch)
    for rel_apk in (
        "system_ext/priv-app/ims/ims.apk",
        "system_ext/priv-app/QtiTelephony/QtiTelephony.apk",
    ):
        dst = ROM / rel_apk
        copy_replace(REF / rel_apk, dst)
        strip_fsv_and_oat(dst)
    copy_replace(
        REF / "system_ext/priv-app/ims/lib/arm64/libimscamera_jni.so",
        ROM / "system_ext/priv-app/ims/lib/arm64/libimscamera_jni.so",
    )
    copy_replace(
        REF / "system_ext/lib64/libimsmedia_jni.so",
        ROM / "system_ext/lib64/libimsmedia_jni.so",
    )

    # Update system_ext_fs_config & file_contexts for ims lib + removed oat/
    fs_cfg = ROM / "config/system_ext_fs_config"
    fc_cfg = ROM / "config/system_ext_file_contexts"
    fs_lines = [
        ln for ln in fs_cfg.read_text(encoding="utf-8").splitlines()
        if not ln.startswith(("system_ext/priv-app/ims/oat", "system_ext/priv-app/QtiTelephony/oat"))
    ]
    new_fs = "system_ext/priv-app/ims/lib/arm64/libimscamera_jni.so 0 0 0644"
    if new_fs not in fs_lines:
        anchor = "system_ext/priv-app/ims/lib/arm64/libSurfaceUtil_jni.so"
        idx = next((i for i, l in enumerate(fs_lines) if l.startswith(anchor)), len(fs_lines) - 1)
        fs_lines.insert(idx + 1, new_fs)
    fs_cfg.write_text("\n".join(fs_lines) + "\n", encoding="utf-8")

    fc_lines = [
        ln for ln in fc_cfg.read_text(encoding="utf-8").splitlines()
        if not ln.startswith((r"/system_ext/priv\-app/ims/oat", r"/system_ext/priv\-app/QtiTelephony/oat"))
    ]
    new_fc = r"/system_ext/priv\-app/ims/lib/arm64/libimscamera_jni\.so u:object_r:system_lib_file:s0"
    if new_fc not in fc_lines:
        anchor_fc = r"/system_ext/priv\-app/ims/lib/arm64/libSurfaceUtil_jni\.so"
        idx = next((i for i, l in enumerate(fc_lines) if l.startswith(anchor_fc)), len(fc_lines) - 1)
        fc_lines.insert(idx + 1, new_fc)
    fc_cfg.write_text("\n".join(fc_lines) + "\n", encoding="utf-8")

    # Light debloat + unused HongKong rear-screen assets
    debloat_targets = [
        *OPTIONAL_APP_DEBLOAT,
        "product/app/Drive",
        "product/app/Meet",
        "product/app/YTMusic",
        "mi_ext/product/app/GoogleOne_arm64",
        "mi_ext/product/app/GameCenterGlobal",
        "mi_ext/product/app/MIUIMiPicks",
        "mi_ext/product/priv-app/AppFinder",
        "mi_ext/product/data-app/MISTORE_OVERSEA",
        "mi_ext/product/data-app/MICOMMUNITY_OVERSEA",
        "mi_ext/product/data-app/GlobalWPSLITE",
        "product/media/bootanimation-back.zip",
        "product/etc/precust_theme/theme/.data/content/rearscreen",
    ]
    removed = []
    for rel in debloat_targets:
        p = ROM / rel
        if p.is_dir():
            sz = sum(f.stat().st_size for f in p.rglob("*") if f.is_file() and not f.is_symlink())
            shutil.rmtree(p)
            removed.append({"path": rel, "bytes": sz})
        elif p.is_file():
            sz = p.stat().st_size
            p.unlink()
            removed.append({"path": rel, "bytes": sz})

    return {"debloat_removed": removed}


# ---------------------------------------------------------------------------
# Step 4: Props, init ART 4/2, SurfaceFlinger 1000ms, Malicious SELinux prop_contexts
# ---------------------------------------------------------------------------

def update_props_file(path: Path, values: dict[str, str]) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    out = []
    seen = set()
    for line in lines:
        if "=" in line and not line.lstrip().startswith("#"):
            k = line.split("=", 1)[0]
            if k in values:
                if k not in seen:
                    out.append(f"{k}={values[k]}")
                    seen.add(k)
                continue
        out.append(line)
    for k, v in values.items():
        if k not in seen:
            out.append(f"{k}={v}")
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def apply_props_and_init() -> None:
    print("=== Step 4: Configuring props, ART 4/2, SurfaceFlinger 1000ms, property_contexts ===")
    update_props_file(
        ROM / "product/etc/build.prop",
        {
            "ro.product.product.brand": "Xiaomi",
            "ro.product.product.manufacturer": "Xiaomi",
            "ro.product.product.device": "munch",
            "ro.product.product.model": "POCO F4",
            "ro.product.product.marketname": "POCO F4",
            "ro.product.product.name": "munch_global",
            "ro.product.build.fingerprint": "Xiaomi/munch_global/munch:17/CP2A.260605.016/OS4.0.5.0.XFRMIXM:user/release-keys",
            "ro.build.flavor": "munch_global-user",
            "ro.build.description": "munch_global-user 17 CP2A.260605.016 OS4.0.5.0.XFRMIXM release-keys",
            "ro.sf.lcd_density": "440",
            "persist.miui.density_v2": "440",
            "ro.miui.notch": "1",
            "ro.dalvik.vm.enable_uffd_gc": "false",
            "dalvik.vm.boot-dex2oat-threads": "8",
            "dalvik.vm.dex2oat-threads": "4",
            "dalvik.vm.background-dex2oat-threads": "2",
            "dalvik.vm.image-dex2oat-threads": "8",
            "dalvik.vm.dex2oat-minidebuginfo": "false",
            "ro.surface_flinger.set_idle_timer_ms": "1000",
            "ro.surface_flinger.set_touch_timer_ms": "1000",
            "ro.surface_flinger.set_display_power_timer_ms": "1000",
        },
    )
    update_props_file(
        ROM / "system_ext/etc/build.prop",
        {"ro.product.system_ext.manufacturer": "Xiaomi"},
    )
    update_props_file(
        ROM / "system/system/build.prop",
        {
            "ro.product.property_source_order": "product,odm,vendor,system_ext,system",
            "dalvik.vm.dex2oat-minidebuginfo": "false",
        },
    )
    update_props_file(
        ROM / "mi_ext/etc/build.prop",
        {
            "ro.product.mod_device": "munch_global",
            "ro.miui.build.region": "global",
            "ro.vendor.miui.support_esim": "false",
            "ro.vendor.build.ab_ota_partitions": "boot,dtbo,mi_ext,odm,product,system,system_ext,vbmeta,vbmeta_system,vendor,vendor_boot",
        },
    )

    ext_rc = ROM / "system_ext/etc/init/init.miui.ext.rc"
    txt = ext_rc.read_text(encoding="utf-8")
    txt = txt.replace(
        "setprop dalvik.vm.dex2oat-threads ${system_perf_init.dex2oat-threads}",
        "setprop dalvik.vm.dex2oat-threads 4",
    ).replace(
        "setprop dalvik.vm.background-dex2oat-threads ${system_perf_init.bg-dex2oat-threads}",
        "setprop dalvik.vm.background-dex2oat-threads 2",
    )
    ext_rc.write_text(txt, encoding="utf-8")

    # Malicious SELinux property_contexts
    pc = ROM / "product/etc/selinux/product_property_contexts"
    lines = pc.read_text(encoding="utf-8").splitlines()
    existing = {l.split()[0] for l in lines if l.strip() and not l.lstrip().startswith("#")}
    extra = [f"{k:<44}{ctx}" for k, ctx in mal.KI_PROPS if k not in existing]
    if extra:
        pc.write_text("\n".join(lines + extra) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Step 5: Integrate App Mods (Installer V3, AOD v4.0, Rust Launcher v1.4, SystemUI Plugin, Security V8)
# ---------------------------------------------------------------------------

def merge_privapp_xml(target_xml: Path, pkg: str, mod_xml_bytes: bytes) -> list[str]:
    tree = ET.parse(target_xml)
    node = tree.find(f".//privapp-permissions[@package='{pkg}']")
    assert node is not None, f"Missing {pkg} in {target_xml}"
    mod = ET.fromstring(mod_xml_bytes)
    mod_node = mod.find(f".//privapp-permissions[@package='{pkg}']")
    assert mod_node is not None, f"Missing {pkg} in mod XML"
    existing = {p.attrib["name"] for p in node.findall("permission")}
    added = []
    for perm in mod_node.findall("permission"):
        name = perm.attrib["name"]
        if name not in existing:
            ET.SubElement(node, "permission", {"name": name})
            existing.add(name)
            added.append(name)
    tree.write(target_xml, encoding="utf-8", xml_declaration=True)
    return added


def integrate_app_mods() -> dict:
    print("=== Step 5: Integrating Installer V3, AOD v4.0, Rust Launcher v1.4, SystemUI Plugin, Security V8 ===")
    info = {}

    # 1) New UI Package Installer V3
    inst_zip = UNDUHAN / "New_UI_Package_InstallerV3@kashis_cringey_stuffs.zip"
    inst_apk = ROM / "system/system/priv-app/GooglePackageInstaller/GooglePackageInstaller.apk"
    with zipfile.ZipFile(inst_zip) as z:
        with z.open("files/GooglePackageInstaller.apk") as s, inst_apk.open("wb") as d:
            shutil.copyfileobj(s, d)
        added_inst = merge_privapp_xml(
            ROM / "system/system/etc/permissions/privapp-permissions-gms-international-system.xml",
            "com.google.android.packageinstaller",
            z.read("files/privapp_whitelist_kashi.pkginstaller.xml"),
        )
    strip_fsv_and_oat(inst_apk)
    info["installer_v3_added_perms"] = added_inst

    # 2) HyperOS 4 AOD v4.0
    aod_zip = UNDUHAN / "HyperOS4_AOD_v4.0@kashis_cringey_stuffs.zip"
    aod_dir = ROM / "product/priv-app/MIUIAod"
    aod_apk = aod_dir / "MIUIAod.apk"
    aod_lib = aod_dir / "lib/arm64"
    shutil.rmtree(aod_dir / "oat", ignore_errors=True)
    shutil.rmtree(aod_dir / "lib", ignore_errors=True)
    aod_lib.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(aod_zip) as z:
        with z.open("files/MIUIAod.apk") as s, aod_apk.open("wb") as d:
            shutil.copyfileobj(s, d)
    strip_fsv_and_oat(aod_apk)
    aod_libs = []
    with zipfile.ZipFile(aod_apk) as za:
        for n in sorted(za.namelist()):
            if n.startswith("lib/arm64-v8a/") and n.endswith(".so"):
                so = aod_lib / Path(n).name
                with za.open(n) as s, so.open("wb") as d:
                    shutil.copyfileobj(s, d)
                aod_libs.append(so.name)
    assert len(aod_libs) == 5, aod_libs
    info["aod_v4_libs"] = aod_libs

    # 3) Rust Launcher v1.4
    rl_zip = UNDUHAN / "HyperOS4_RustLauncherMod_v1.4.zip"
    home_apk = ROM / "product/priv-app/MiuiHome/MiuiHome.apk"
    ext_dir = ROM / "product/priv-app/HyperLauncherExt"
    ext_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(rl_zip) as z:
        with z.open("files/MiuiHome.apk") as s, home_apk.open("wb") as d:
            shutil.copyfileobj(s, d)
        with z.open("files/HyperLauncherExt.apk") as s, (ext_dir / "HyperLauncherExt.apk").open("wb") as d:
            shutil.copyfileobj(s, d)
        for xml_name in (
            "privapp-permissions-com.miui.home-mod.xml",
            "privapp-permissions-com.miui.home.kashi.ext.xml",
        ):
            (ROM / "product/etc/permissions" / xml_name).write_bytes(
                z.read(f"system/product/etc/permissions/{xml_name}")
            )
    strip_fsv_and_oat(home_apk)
    info["rust_launcher_v1_4"] = True

    # 5) HyperOS Security V8
    sc_zip = UNDUHAN / "HyperOS_SecurityV8@kashis_cringey_stuffs.zip"
    sc_dir = ROM / "product/priv-app/MIUISecurityCenterGlobal"
    sc_apk = sc_dir / "MIUISecurityCenterGlobal.apk"
    sc_lib = sc_dir / "lib/arm64"
    shutil.rmtree(sc_dir / "oat", ignore_errors=True)
    shutil.rmtree(sc_dir / "lib", ignore_errors=True)
    sc_lib.mkdir(parents=True, exist_ok=True)
    sc_libs = []
    with zipfile.ZipFile(sc_zip) as z:
        with z.open("files/MIUISecurityCenter.apk") as s, sc_apk.open("wb") as d:
            shutil.copyfileobj(s, d)
        for n in sorted(z.namelist()):
            if n.startswith("files/lib/arm64/") and n.endswith(".so"):
                so = sc_lib / Path(n).name
                with z.open(n) as s, so.open("wb") as d:
                    shutil.copyfileobj(s, d)
                sc_libs.append(so.name)
        added_sc = merge_privapp_xml(
            ROM / "product/etc/permissions/privapp-permissions-product.xml",
            "com.miui.securitycenter",
            z.read("system/product/etc/permissions/privapp_whitelist_com.miui.securitycenter.xml"),
        )
    strip_fsv_and_oat(sc_apk)
    info["security_v8_libs"] = sc_libs
    info["security_v8_added_perms"] = added_sc
    return info


# ---------------------------------------------------------------------------
# Step 6: Bytecode Patches (Brightness + CorePatch + Malicious + IME + FP + AOD guard)
# ---------------------------------------------------------------------------

HYPER_RES_REMAP = {
    0x010E015D: 0x010E015C,
    0x010E0160: 0x010E015F,
    0x010E0162: 0x010E0161,
    0x010E0164: 0x010E0163,
}


def decode_str(d: dm.DexMutator, idx: int) -> str:
    return dm.decode_mutf8_item(d.strings[idx])


def find_method_ci(d: dm.DexMutator, cls: str, mn: str, params: tuple[str, ...] | None = None):
    smap = {v: k for k, v in d.decoded_str_to_id.items()}
    def tstr(tid): return smap[d.types[tid]]
    cd = d._find_class_def(cls)
    cdata = d.class_data_by_off[cd[6]]
    for mid, acc, coff in cdata["dmethods"] + cdata["vmethods"]:
        if smap[d.methods[mid][2]] == mn:
            sh, rt, ps = d.protos[d.methods[mid][1]]
            pt = tuple(tstr(p) for p in ps)
            if params is None or pt == params:
                return d.code_by_off[coff], tstr(rt), pt
    raise KeyError(f"{cls}->{mn}{params}")


def remap_brightness_consts(raw: bytes, pairs: list[tuple[str, str]]) -> bytes:
    cur = raw
    for cls, mn in pairs:
        while True:
            d = dm.DexMutator(cur)
            cd = d._find_class_def(cls)
            cdata = d.class_data_by_off[cd[6]]
            did_one = False
            found = 0
            for mid, _, coff in cdata["dmethods"] + cdata["vmethods"]:
                if not coff or decode_str(d, d.methods[mid][2]) != mn:
                    continue
                ci = d.code_by_off[coff]
                for off_u, _k, rw in dm._decode_insns(ci.units):
                    if (rw[0] & 0xFF) == 0x14 and len(rw) == 3:
                        val = rw[1] | (rw[2] << 16)
                        if val in HYPER_RES_REMAP:
                            nv = HYPER_RES_REMAP[val]
                            rt = d.protos[d.methods[mid][1]][1]
                            pts = d.protos[d.methods[mid][1]][2]
                            d.patch_method_at(
                                cls,
                                mn,
                                decode_str(d, d.types[rt]),
                                tuple(decode_str(d, d.types[p]) for p in pts),
                                [rw[0], nv & 0xFFFF, (nv >> 16) & 0xFFFF],
                                at_u=off_u,
                                replace_units=3,
                            )
                            cur = d.build()
                            did_one = True
                            found += 1
                            break
                        elif val in HYPER_RES_REMAP.values():
                            found += 1
                if did_one:
                    break
            if not did_one:
                assert found > 0, f"No brightness const in {cls}->{mn}"
                break
    return cur


def patch_all_jars(ms_mf_only: bool = False) -> None:
    print("=== Step 6: Patching framework.jar, services.jar, miui-services.jar, miui-framework.jar ===")
    fw = ROM / "system/system/framework/framework.jar"
    sv = ROM / "system/system/framework/services.jar"
    ms = ROM / "system_ext/framework/miui-services.jar"
    mf = ROM / "system_ext/framework/miui-framework.jar"

    # ------------------------------------------------------------------
    # A) framework.jar
    # ------------------------------------------------------------------
    ki = "Lcom/projectki/KiHooks;"

    def fw_c0(raw: bytes) -> bytes:
        d = dm.DexMutator(raw)
        # CorePatch: SigningDetails.checkCapability(SigningDetails, I)Z (v6=flags)
        d.patch_method_at(
            "Landroid/content/pm/SigningDetails;", "checkCapability", "Z",
            ("Landroid/content/pm/SigningDetails;", "I"),
            [0x4012, 0x0632, 0x0008, 0x0013, 0x0010, 0x0632, 0x0004, 0x1012, 0x000F],
            at_u=0, replace_units=0,
        )
        # CorePatch: SigningDetails.checkCapabilityRecover(SigningDetails, I)Z (v7=flags)
        d.patch_method_at(
            "Landroid/content/pm/SigningDetails;", "checkCapabilityRecover", "Z",
            ("Landroid/content/pm/SigningDetails;", "I"),
            [0x4012, 0x0732, 0x0008, 0x0013, 0x0010, 0x0732, 0x0004, 0x1012, 0x000F],
            at_u=0, replace_units=0,
        )
        # Malicious: Instrumentation.newApplication x2
        a1 = dm.Asm(d)
        a1.invoke_static([2], ki, "onNewApplication", "V", ("Landroid/content/Context;",))
        d.patch_method_at(
            "Landroid/app/Instrumentation;", "newApplication", "Landroid/app/Application;",
            ("Ljava/lang/Class;", "Landroid/content/Context;"), a1.units(), at_u=0,
        )
        a2 = dm.Asm(d)
        a2.invoke_static([4], ki, "onNewApplication", "V", ("Landroid/content/Context;",))
        d.patch_method_at(
            "Landroid/app/Instrumentation;", "newApplication", "Landroid/app/Application;",
            ("Ljava/lang/ClassLoader;", "Ljava/lang/String;", "Landroid/content/Context;"), a2.units(), at_u=0,
        )
        # Malicious: ApplicationPackageManager.hasSystemFeature(String, I)Z (v5=name)
        ahs = dm.Asm(d)
        ahs.invoke_static([5], ki, "overrideSystemFeature", "Ljava/lang/Boolean;", ("Ljava/lang/String;",))
        ahs.move_result_obj(0)
        ahs.if_eqz(0, "orig")
        ahs.invoke_virtual([0], "Ljava/lang/Boolean;", "booleanValue", "Z", ())
        ahs.move_result(1)
        ahs.return_val(1)
        ahs.label("orig")
        d.patch_method_at(
            "Landroid/app/ApplicationPackageManager;", "hasSystemFeature", "Z",
            ("Ljava/lang/String;", "I"), ahs.units(), at_u=0,
        )
        return d.build()

    def fw_c3(raw: bytes) -> bytes:
        raw = remap_brightness_consts(raw, [
            ("Landroid/os/PowerManager;", "getDefaultScreenBrightnessSetting"),
            ("Landroid/os/PowerManager;", "getMaximumScreenBrightnessSetting"),
            ("Landroid/os/PowerManager;", "getMinimumScreenBrightnessSetting"),
        ])
        d = dm.DexMutator(raw)
        for fn in ("BRAND", "MANUFACTURER", "DEVICE", "PRODUCT", "MODEL", "HARDWARE", "ID", "FINGERPRINT"):
            d.clear_field_final("Landroid/os/Build;", fn)
        d.set_method_access(
            "Landroid/os/SystemProperties;", "native_get", "Ljava/lang/String;",
            ("Ljava/lang/String;", "Ljava/lang/String;"), 0x109,
        )
        for params in (("Ljava/lang/String;",), ("Ljava/lang/String;", "Ljava/lang/String;")):
            asp = dm.Asm(d)
            asp.invoke_static([1], ki, "spoofProp", "Ljava/lang/String;", ("Ljava/lang/String;",))
            asp.move_result_obj(0)
            asp.if_eqz(0, "orig")
            asp.return_obj(0)
            asp.label("orig")
            d.patch_method_at("Landroid/os/SystemProperties;", "get", "Ljava/lang/String;", params, asp.units(), at_u=0)

        aspb = dm.Asm(d)
        aspb.invoke_static([1], ki, "spoofPropBool", "Ljava/lang/Boolean;", ("Ljava/lang/String;",))
        aspb.move_result_obj(0)
        aspb.if_eqz(0, "orig")
        aspb.invoke_virtual([0], "Ljava/lang/Boolean;", "booleanValue", "Z", ())
        aspb.move_result(0)
        aspb.return_val(0)
        aspb.label("orig")
        d.patch_method_at("Landroid/os/SystemProperties;", "getBoolean", "Z", ("Ljava/lang/String;", "Z"), aspb.units(), at_u=0)

        aspi = dm.Asm(d)
        aspi.invoke_static([1], ki, "spoofPropInt", "Ljava/lang/Integer;", ("Ljava/lang/String;",))
        aspi.move_result_obj(0)
        aspi.if_eqz(0, "orig")
        aspi.invoke_virtual([0], "Ljava/lang/Integer;", "intValue", "I", ())
        aspi.move_result(0)
        aspi.return_val(0)
        aspi.label("orig")
        d.patch_method_at("Landroid/os/SystemProperties;", "getInt", "I", ("Ljava/lang/String;", "I"), aspi.units(), at_u=0)

        aspl = dm.Asm(d)
        aspl.invoke_static([2], ki, "spoofPropLong", "Ljava/lang/Long;", ("Ljava/lang/String;",))
        aspl.move_result_obj(0)
        aspl.if_eqz(0, "orig")
        aspl.invoke_virtual([0], "Ljava/lang/Long;", "longValue", "J", ())
        aspl.move_result_wide(0)
        aspl.return_wide(0)
        aspl.label("orig")
        d.patch_method_at("Landroid/os/SystemProperties;", "getLong", "J", ("Ljava/lang/String;", "J"), aspl.units(), at_u=0)

        ah = dm.Asm(d)
        ah.invoke_static([2, 4, 5], ki, "filterHandlerDelay", "J", ("Landroid/os/Handler;", "J"))
        ah.move_result_wide(4)
        d.patch_method_at("Landroid/os/Handler;", "sendMessageDelayed", "Z", ("Landroid/os/Message;", "J"), ah.units(), at_u=0)

        ac = dm.Asm(d)
        ac.iget_wide(0, 4, "Landroid/os/CountDownTimer;", "mMillisInFuture", "J")
        ac.invoke_static([4, 0, 1], ki, "filterCountdownMillis", "J", ("Landroid/os/CountDownTimer;", "J"))
        ac.move_result_wide(0)
        ac.iput_wide(0, 4, "Landroid/os/CountDownTimer;", "mMillisInFuture", "J")
        d.patch_method_at("Landroid/os/CountDownTimer;", "start", "Landroid/os/CountDownTimer;", (), ac.units(), at_u=0, new_outs=3)

        for scls, nreg in (("Landroid/provider/Settings$Global;", 4), ("Landroid/provider/Settings$Secure;", 6)):
            ahd = dm.Asm(d)
            ahd.invoke_static([nreg], ki, "hideDevSetting", "Ljava/lang/String;", ("Ljava/lang/String;",))
            ahd.move_result_obj(0)
            ahd.if_eqz(0, "orig")
            ahd.return_obj(0)
            ahd.label("orig")
            d.patch_method_at(scls, "getStringForUser", "Ljava/lang/String;", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I"), ahd.units(), at_u=0)
        return d.build()

    def fw_c4(raw: bytes) -> bytes:
        d = dm.DexMutator(raw)
        # CorePatch
        d.patch_method_at("Landroid/util/apk/ApkSigningBlockUtils;", "verifyIntegrity", "V", ("Ljava/util/Map;", "Ljava/io/RandomAccessFile;", "Landroid/util/apk/SignatureInfo;"), [0x000E], at_u=0)
        d.patch_method_at("Landroid/util/apk/ApkSigningBlockUtils;", "verifyIntegrityFor1MbChunkBasedAlgorithm", "V", ("Ljava/util/Map;", "Ljava/io/FileDescriptor;", "Landroid/util/apk/SignatureInfo;"), [0x000E], at_u=0)
        d.patch_method_at("Landroid/util/apk/ApkSigningBlockUtils;", "verifyIntegrityForVerityBasedAlgorithm", "V", ("[B", "Ljava/io/RandomAccessFile;", "Landroid/util/apk/SignatureInfo;"), [0x000E], at_u=0)
        mid_copy = d.ensure_method("Ljava/util/Arrays;", "copyOfRange", "[B", ("[B", "I", "I"))
        d.patch_method_at(
            "Landroid/util/apk/ApkSigningBlockUtils;", "parseVerityDigestAndVerifySourceLength", "[B",
            ("[B", "J", "Landroid/util/apk/SignatureInfo;"),
            [0x0012, 0x0113, 0x0020, 0x3071, mid_copy, 0x0109, 0x000C, 0x0011],
            at_u=0,
        )
        d.patch_method_at("Landroid/util/apk/ApkSignatureVerifier;", "getMinimumSignatureSchemeVersionForTargetSdk", "I", ("I",), [0x1012, 0x000F], at_u=0)
        d.patch_method_at("Landroid/util/jar/StrictJarVerifier;", "verifyMessageDigest", "Z", ("[B", "[B"), [0x1012, 0x000F], at_u=0)
        d.patch_method_at("Landroid/util/jar/StrictJarVerifier;", "verify", "Z", ("Ljava/util/jar/Attributes;", "Ljava/lang/String;", "[B", "I", "I", "Z", "Z"), [0x1012, 0x000F], at_u=0)

        ci_vb, _, _ = find_method_ci(d, "Landroid/util/jar/StrictJarVerifier;", "verifyBytes", ("[B", "[B"))
        assert (ci_vb.units[11] & 0xFF) == 0x6E
        mid_gsi = d.ensure_method("Lsun/security/pkcs/PKCS7;", "getSignerInfos", "[Lsun/security/pkcs/SignerInfo;", ())
        d.patch_method_at("Landroid/util/jar/StrictJarVerifier;", "verifyBytes", "[Ljava/security/cert/Certificate;", ("[B", "[B"), [0x106E, mid_gsi, 0x0001], at_u=11, replace_units=3)

        ci_init, _, _ = find_method_ci(d, "Landroid/util/jar/StrictJarVerifier;", "<init>", ("Ljava/lang/String;", "Landroid/util/jar/StrictJarManifest;", "Ljava/util/HashMap;", "Z"))
        assert ci_init.units[37] == 0x265C
        fid_rb = d.ensure_field("Landroid/util/jar/StrictJarVerifier;", "signatureSchemeRollbackProtectionsEnforced", "Z")
        d.patch_method_at("Landroid/util/jar/StrictJarVerifier;", "<init>", "V", ("Ljava/lang/String;", "Landroid/util/jar/StrictJarManifest;", "Ljava/util/HashMap;", "Z"), [0x0012, 0x205C, fid_rb], at_u=37, replace_units=2)

        # Malicious SurfaceControl + CarrierConfigManager
        asct = dm.Asm(d)
        asct.invoke_static([11], ki, "filterSecure", "Z", ("Z",))
        asct.move_result(11)
        d.patch_method_at("Landroid/view/SurfaceControl$Transaction;", "setSecure", "Landroid/view/SurfaceControl$Transaction;", ("Landroid/view/SurfaceControl;", "Z"), asct.units(), at_u=0)

        ascb = dm.Asm(d)
        ascb.invoke_static([2], ki, "filterSecure", "Z", ("Z",))
        ascb.move_result(2)
        d.patch_method_at("Landroid/view/SurfaceControl$Builder;", "setSecure", "Landroid/view/SurfaceControl$Builder;", ("Z",), ascb.units(), at_u=0, replace_units=1, new_outs=1)

        for ccm in ("Landroid/telephony/CarrierConfigManager;", "Landroid/telephony/UniCarrierConfigManager;", "Landroid/telephony/UniCarrierConfigManagerExt;"):
            acr = dm.Asm(d)
            acr.invoke_static([0], ki, "fixCallRec", "V", ("Landroid/os/PersistableBundle;",))
            d.patch_method_at(ccm, "getDefaultConfig", "Landroid/os/PersistableBundle;", (), acr.units(), at_u=7)
        return d.build()

    def fw_c5(raw: bytes) -> bytes:
        return remap_brightness_consts(raw, [("Lcom/android/internal/display/BrightnessSynchronizer;", "<clinit>")])

    if not ms_mf_only:
        rewrite_jar_dexes(fw, {
            "classes.dex": fw_c0,
            "classes3.dex": fw_c3,
            "classes4.dex": fw_c4,
            "classes5.dex": fw_c5,
            "classes7.dex": lambda _: mal.build_ki_hooks_dex(),
        })
        strip_fsv_and_oat(fw)
        for b in (ROM / "system/system/framework").glob("boot*"):
            b.unlink()
        for b in (ROM / "system/system/framework/arm64").glob("boot*"):
            if (ROM / "system/system/framework/arm64").exists():
                b.unlink()
        print("Patched framework.jar cleanly.")

    # ------------------------------------------------------------------
    # B) services.jar
    # ------------------------------------------------------------------
    def sv_c2(raw: bytes) -> bytes:
        raw = remap_brightness_consts(raw, [
            ("Lcom/android/server/display/DisplayDeviceConfig;", "loadBrightnessConstraintsFromConfigXml"),
            ("Lcom/android/server/display/DisplayDeviceConfig;", "loadBrightnessDefaultFromConfigXml"),
        ])
        d = dm.DexMutator(raw)
        pmp = dm.Asm(d)
        pmp.invoke_static([], "Lcom/projectki/ServerHooks;", "isNoSec", "Z", ())
        pmp.move_result(0)
        pmp.return_val(0)
        d.patch_method_at(
            "Lcom/android/server/media/projection/MediaProjectionManagerService$MediaProjection;",
            "canProjectSecureVideo", "Z", (), pmp.units(), at_u=0, replace_units=2,
        )
        return d.build()

    def sv_c3(raw: bytes) -> bytes:
        raw = remap_brightness_consts(raw, [("Lcom/android/server/power/PowerManagerService;", "<init>")])
        d = dm.DexMutator(raw)
        # CorePatch hooks
        d.patch_method_at("Lcom/android/server/pm/ScanPackageUtils;", "assertMinSignatureSchemeIsValid", "V", ("Lcom/android/server/pm/pkg/AndroidPackage;", "I"), [0x000E], at_u=0)
        d.patch_method_at(
            "Lcom/android/server/pm/PackageManagerServiceUtils;", "verifySignatures", "Z",
            ("Lcom/android/server/pm/PackageSetting;", "Lcom/android/server/pm/SharedUserSetting;", "Lcom/android/server/pm/PackageSetting;", "Landroid/content/pm/SigningDetails;", "Z", "Z", "Z"),
            [0x0012, 0x000F], at_u=0,
        )
        d.patch_method_at("Lcom/android/server/pm/PackageManagerServiceUtils;", "isDowngradePermitted", "Z", ("I", "Z"), [0x1012, 0x000F], at_u=0)
        for params in (
            ("J", "I", "[Ljava/lang/String;", "[I", "Landroid/content/pm/PackageInfoLite;"),
            ("Lcom/android/server/pm/PackageSetting;", "Landroid/content/pm/PackageInfoLite;"),
            ("Lcom/android/server/pm/pkg/AndroidPackage;", "Landroid/content/pm/PackageInfoLite;"),
        ):
            d.patch_method_at("Lcom/android/server/pm/PackageManagerServiceUtils;", "checkDowngrade", "V", params, [0x000E], at_u=0)

        ci_ds, _, _ = find_method_ci(d, "Lcom/android/server/pm/InstallPackageHelper;", "doesSignatureMatchForPermissions", ("Ljava/lang/String;", "Lcom/android/internal/pm/parsing/pkg/ParsedPackage;", "I"))
        assert ci_ds.units[62] == 0x0438
        d.patch_method_at("Lcom/android/server/pm/InstallPackageHelper;", "doesSignatureMatchForPermissions", "Z", ("Ljava/lang/String;", "Lcom/android/internal/pm/parsing/pkg/ParsedPackage;", "I"), [0x0438, 0x0003, 0x040F], at_u=62)

        ci_cl, _, _ = find_method_ci(d, "Lcom/android/server/pm/ReconcilePackageUtils;", "<clinit>", ())
        assert ci_cl.units[11] == 0x0012
        d.patch_method_at("Lcom/android/server/pm/ReconcilePackageUtils;", "<clinit>", "V", (), [0x1012], at_u=11, replace_units=1)
        return d.build()

    def sv_c4(raw: bytes) -> bytes:
        d = dm.DexMutator(raw)
        so_cls = "Lcom/android/server/wm/WindowManagerService$SettingsObserver;"
        wms_cls = "Lcom/android/server/wm/WindowManagerService;"

        # Bypass ro.debuggable check dynamically + rename disable_secure_windows -> disable_secure_windowx
        ci_uds, _, _ = find_method_ci(d, so_cls, "updateDisableSecureWindows", ())
        assert ci_uds.units[7:10] == [0x0039, 0x0003, 0x000E], f"Unexpected updateDisableSecureWindows@7: {ci_uds.units[:12]}"
        d.patch_method_at(so_cls, "updateDisableSecureWindows", "V", (), [0x0000, 0x0000, 0x0000], at_u=7, replace_units=3)

        ci_init, _, _ = find_method_ci(d, so_cls, "<init>", (wms_cls,))
        end_init = len(ci_init.units) - 1
        assert ci_init.units[end_init] == 0x000E
        p_init = dm.Asm(d)
        p_init.iget_obj(0, 5, wms_cls, "mContext", "Landroid/content/Context;")
        p_init.invoke_static([0, 4], "Lcom/projectki/ServerHooks;", "onInitObserver", "V", ("Landroid/content/Context;", "Landroid/database/ContentObserver;"))
        d.patch_method_at(so_cls, "<init>", "V", (wms_cls,), p_init.units(), at_u=end_init)

        ci_load, _, _ = find_method_ci(d, so_cls, "loadSettings", ())
        end_load = len(ci_load.units) - 1
        assert ci_load.units[end_load] == 0x000E
        p_load = dm.Asm(d)
        p_load.iget_obj(0, 0, so_cls, "this$0", wms_cls)
        p_load.iget_obj(0, 0, wms_cls, "mContext", "Landroid/content/Context;")
        p_load.invoke_static([0], "Lcom/projectki/ServerHooks;", "syncAll", "V", ("Landroid/content/Context;",))
        d.patch_method_at(so_cls, "loadSettings", "V", (), p_load.units(), at_u=end_load)

        ci_chg, _, _ = find_method_ci(d, so_cls, "onChange", ("Z", "Landroid/net/Uri;"))
        assert ci_chg.units[:3] == [0x0639, 0x0003, 0x000E]
        p_chg = dm.Asm(d)
        p_chg.iget_obj(0, 4, so_cls, "this$0", wms_cls)
        p_chg.iget_obj(0, 0, wms_cls, "mContext", "Landroid/content/Context;")
        p_chg.invoke_static([0, 6], "Lcom/projectki/ServerHooks;", "onChange", "V", ("Landroid/content/Context;", "Landroid/net/Uri;"))
        d.patch_method_at(so_cls, "onChange", "V", ("Z", "Landroid/net/Uri;"), p_chg.units(), at_u=3)

        out = bytearray(d.build())
        # Same-length, same-sort-order key rename: disable_secure_windows -> disable_secure_windowx
        assert out.count(b"disable_secure_windows") == 1
        pos = out.index(b"disable_secure_windows")
        out[pos : pos + len(b"disable_secure_windows")] = b"disable_secure_windowx"
        out[12:32] = hashlib.sha1(out[32:]).digest()
        struct.pack_into("<I", out, 8, zlib.adler32(out[12:]) & 0xFFFFFFFF)
        return bytes(out)

    if not ms_mf_only:
        rewrite_jar_dexes(sv, {
            "classes2.dex": sv_c2,
            "classes3.dex": sv_c3,
            "classes4.dex": sv_c4,
            "classes5.dex": lambda _: mal.build_server_hooks_dex(),
        })
        strip_fsv_and_oat(sv)
        print("Patched services.jar cleanly.")

    # ------------------------------------------------------------------
    # C) miui-services.jar
    # ------------------------------------------------------------------
    def ms_c0(raw: bytes) -> bytes:
        raw = remap_brightness_consts(raw, [
            ("Lcom/android/server/MiuiUiModeManagerServiceStubImpl;", "<clinit>"),
            ("Lcom/android/server/display/BrightnessSynchronizerImpl;", "<clinit>"),
            ("Lcom/android/server/display/DozeAutoBrightnessController$3;", "onSensorChanged"),
            ("Lcom/android/server/display/DozeAutoBrightnessController;", "updateAutoBrightness"),
            ("Lcom/android/server/display/DozeAutoBrightnessController;", "updateDataToSensorhub"),
            ("Lcom/android/server/display/RampRateController;", "<init>"),
        ])
        d = dm.DexMutator(raw)
        # 1) IME leash stall fix
        d.patch_method_at(
            "Lcom/android/server/wm/MiuiSplitInputMethodImpl;",
            "reissueImeControlOnLeashReadyIfNeeded", "V",
            ("Lcom/android/server/wm/ImeInsetsSourceProvider;", "Lcom/android/server/wm/InsetsControlTarget;", "Z"),
            [0x000E], at_u=0,
        )
        # 2) AOD v4.0 non-native full_screen_aod_on=0 bootloop guard
        for cls_desc, mn, ps, off in (
            ("Lcom/android/server/power/PowerManagerServiceImpl;", "updateFullAodModeLocked", (), 14),
            ("Lcom/android/server/display/brightness/strategy/DozeBrightnessStrategyImpl;", "updateAodMode", ("I",), 41),
            ("Lcom/android/server/wm/WallpaperControllerImpl;", "updateAonStatus", (), 16),
        ):
            ci, rt, _ = find_method_ci(d, cls_desc, mn, ps)
            assert ci.units[off] == 0x000A, f"Expected move-result v0 at {cls_desc}->{mn}@{off}"
            d.patch_method_at(cls_desc, mn, rt, ps, [0x0012], at_u=off, replace_units=1)
        # 3) Side-fingerprint screen-off fix:
        # PowerFingerprintServiceStubImpl.isDefaultPressUnlock() -> 0
        d.patch_method_at(
            "Lcom/android/server/biometrics/sensors/fingerprint/PowerFingerprintServiceStubImpl;",
            "isDefaultPressUnlock", "I", (), [0x0012, 0x000F], at_u=0,
        )

        # 4) In-place fixed-length patches on built DEX (Fingerprint onAcquired + FLAG_SECURE guards)
        buf = bytearray(d.build())
        dm2 = dm.DexMutator(bytes(buf))
        smap2 = {v: k for k, v in dm2.decoded_str_to_id.items()}

        fp_entry = dm2._find_method_entry(
            "Lcom/android/server/biometrics/sensors/fingerprint/FingerprintServiceStubImpl;",
            "handleAcquiredInfo", "V",
            ("I", "I", "Landroid/content/Context;", "Lcom/android/server/biometrics/sensors/BiometricScheduler;", "I"),
        )
        fp_coff = fp_entry[2]
        ci_fp = dm2.code_by_off[fp_coff]
        on_acq_offs = []
        for off_u, kop, rw in dm._decode_insns(ci_fp.units):
            if kop == "m16":
                ct, _, ni = dm2.methods[rw[1]]
                if smap2[dm2.types[ct]] == "Lcom/android/server/biometrics/sensors/AuthenticationClient;" and smap2[ni] == "onAcquired":
                    on_acq_offs.append(off_u)
        assert len(on_acq_offs) == 2, f"Expected 2 AuthenticationClient.onAcquired calls, got {on_acq_offs}"
        for off_u in on_acq_offs:
            struct.pack_into("<3H", buf, fp_coff + 16 + off_u * 2, 0x0000, 0x0000, 0x0000)

        is_sec_mid = next(
            mi for mi, (ci, pi, ni) in enumerate(dm2.methods)
            if smap2[dm2.types[ci]] == "Lcom/android/server/wm/WindowState;"
            and smap2[ni] == "isSecureLocked" and not dm2.protos[pi][2]
        )
        lp_flags_fid = next(
            fi for fi, (ci, _ti, ni) in enumerate(dm2.fields)
            if smap2[dm2.types[ci]] == "Landroid/view/WindowManager$LayoutParams;"
            and smap2[ni] == "flags"
        )
        # Patch lambda$notAllowCaptureDisplay$14 (0xd5 0x2000 -> const/4 v0, 0; nop)
        ci_lam = find_method_ci(dm2, "Lcom/android/server/wm/WindowManagerServiceImpl;", "lambda$notAllowCaptureDisplay$14", ("Lcom/android/server/wm/WindowState;",))[0]
        lam_entry = dm2._find_method_entry("Lcom/android/server/wm/WindowManagerServiceImpl;", "lambda$notAllowCaptureDisplay$14", "Z", ("Lcom/android/server/wm/WindowState;",))
        lam_coff = lam_entry[2]
        lam_hits = [pos for pos, _k, rw in dm._decode_insns(ci_lam.units) if (rw[0] & 0xFF) == 0xD5 and rw[1] == 0x2000]
        assert len(lam_hits) == 1
        lam_pos = lam_hits[0]
        assert ci_lam.units[lam_pos] == 0x00D5
        struct.pack_into("<HH", buf, lam_coff + 16 + lam_pos * 2, 0x0012, 0x0000)

        # Patch 4 PreStartingManager 6-unit blocks: iget-obj vD, vW, mAttrs; iget vD, vD, flags; and-int/lit16 vD, vD, 0x2000
        for mn in ("canCaptureActivity", "captureSplashLayer", "getBuffer", "skipCaptureLayer"):
            cd = dm2._find_class_def("Lcom/android/server/wm/PreStartingManager;")
            cdata = dm2.class_data_by_off[cd[6]]
            matched_block = False
            for mid, _acc, coff in cdata["dmethods"] + cdata["vmethods"]:
                if smap2[dm2.methods[mid][2]] != mn:
                    continue
                ci = dm2.code_by_off[coff]
                insns = dm._decode_insns(ci.units)
                for idx, (pos, _k, rw) in enumerate(insns):
                    if (rw[0] & 0xFF) == 0xD5 and rw[1] == 0x2000 and idx >= 2:
                        p_getattrs, _, u_attrs = insns[idx - 2]
                        _, _, u_flags = insns[idx - 1]
                        if (u_attrs[0] & 0xFF) == 0x54 and (u_flags[0] & 0xFF) == 0x52 and u_flags[1] == lp_flags_fid:
                            wreg = (u_attrs[0] >> 12) & 0xF
                            dreg = (u_attrs[0] >> 8) & 0xF
                            assert p_getattrs + 6 == pos + 2
                            byte_off = coff + 16 + p_getattrs * 2
                            struct.pack_into(
                                "<6H", buf, byte_off,
                                0x106E, is_sec_mid, wreg, 0x000A | (dreg << 8), 0x0000, 0x0000,
                            )
                            matched_block = True
                            break
                if matched_block:
                    break
            assert matched_block, f"Failed to find PreStartingManager.{mn} 6-unit flags&0x2000 block"

        buf[12:32] = hashlib.sha1(buf[32:]).digest()
        struct.pack_into("<I", buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)
        return bytes(buf)

    def ms_c1(raw: bytes) -> bytes:
        return remap_brightness_consts(raw, [("Lcom/miui/server/input/knock/checker/KnockGestureHorizontalBrightness$BrightnessUtils;", "<clinit>")])

    rewrite_jar_dexes(ms, {"classes.dex": ms_c0, "classes2.dex": ms_c1})
    strip_fsv_and_oat(ms)
    print("Patched miui-services.jar cleanly.")

    # ------------------------------------------------------------------
    # D) miui-framework.jar
    # ------------------------------------------------------------------
    def mf_c0(raw: bytes) -> bytes:
        d = dm.DexMutator(raw)
        d.patch_method_at("Landroid/view/ViewRootImplStubImpl;", "shouldApplyInsetsChangedWhenCancel", "Z", ("I",), [0x1012, 0x000F], at_u=0)
        return d.build()

    rewrite_jar_dexes(mf, {"classes.dex": mf_c0})
    strip_fsv_and_oat(mf)
    print("Patched miui-framework.jar cleanly.")


def main() -> None:
    if "--ms-mf-only" in sys.argv:
        patch_all_jars(ms_mf_only=True)
        print("DONE ms+mf patches!")
        return
    swap_donor_partitions()
    apply_compat_layer()
    debloat_info = apply_munch_assets_and_debloat()
    apply_props_and_init()
    mods_info = integrate_app_mods()
    patch_all_jars()

    report = {
        "donor": "hongkong_global_images_OS4.0.5.0.XFRMIXM_20261113.0000.00_17.0_global_9863d2134f.tgz",
        "target": "POCO F4 (munch, OS1.0.8.0.ULMIDXM vendor + Ki-kernel v1.6 + TWRP)",
        "compat_layer": "32-bit lib/linker + dual-ABI runtime.apex + vndk v30 + SELinux 30.0.cil + uffd_gc=false",
        "ims_qtitelephony_hidl_dualstack": True,
        "corepatch_builtin": True,
        "malicious_settings": True,
        **debloat_info,
        **mods_info,
    }
    (ROOT / "reports/hongkong-port-integration.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print("DONE port_hongkong_base.py!")


if __name__ == "__main__":
    main()
