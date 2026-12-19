#!/usr/bin/env python3
"""Re-integrate all 4 Kashi modules from /home/kiki/Unduhan/n/ cleanly into port/ROM."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET
import zipfile

WORK = Path("/home/kiki/port-rom/work")
ROM = WORK / "port/ROM"
SRC_DIR = Path("/home/kiki/Unduhan/n")
BACKUP = WORK / "backups/unduhan-n-20261206"

AOD_ZIP = SRC_DIR / "HyperOS4_AOD_v4.0@kashis_cringey_stuffs.zip"
RUST_ZIP = SRC_DIR / "HyperOS4_RustLauncherMod_v1.4.zip"
AV_ZIP = SRC_DIR / "HyperOS_AppVaultV5@kashis_cringey_stuffs.zip"
PI_ZIP = SRC_DIR / "New_UI_Package_InstallerV3@kashis_cringey_stuffs.zip"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sync_file(dst: Path, data: bytes, mode: int = 0o644) -> bool:
    if dst.is_file() and dst.read_bytes() == data:
        os.chmod(dst, mode)
        return False
    if dst.is_file():
        bkp = BACKUP / dst.relative_to(ROM)
        if not bkp.exists():
            bkp.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dst, bkp)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)
    os.chmod(dst, mode)
    return True


def clean_app_dir(apk_path: Path) -> None:
    app_dir = apk_path.parent
    shutil.rmtree(app_dir / "oat", ignore_errors=True)
    fsv = apk_path.with_name(apk_path.name + ".fsv_meta")
    if fsv.exists():
        fsv.unlink()
    os.utime(app_dir, None)


def main() -> None:
    # 1. AOD v4.0
    with zipfile.ZipFile(AOD_ZIP) as z:
        aod_apk = ROM / "product/priv-app/MIUIAod/MIUIAod.apk"
        aod_changed = sync_file(aod_apk, z.read("files/MIUIAod.apk"))
        clean_app_dir(aod_apk)
        aod_xml = z.read("system/product/etc/permissions/privapp_whitelist_com.miui.aod.xml")
        ET.fromstring(aod_xml)
        aod_xml_changed = sync_file(ROM / "product/etc/permissions/privapp_whitelist_com.miui.aod.xml", aod_xml)

    munch_xml = ROM / "product/etc/device_features/munch.xml"
    text = munch_xml.read_text(encoding="utf-8")
    if 'name="aod_support_keycode_goto_dismiss"' not in text:
        text = text.replace(
            "</features>",
            '    <bool name="aod_support_keycode_goto_dismiss">true</bool>\n</features>',
        )
        munch_xml.write_text(text, encoding="utf-8")
        print("Added aod_support_keycode_goto_dismiss to munch.xml")

    # 2. RustLauncherMod v1.4 (unmodified MiuiHome.apk + HyperLauncherExt.apk + perms)
    with zipfile.ZipFile(RUST_ZIP) as z:
        home_apk = ROM / "product/priv-app/MiuiHome/MiuiHome.apk"
        home_changed = sync_file(home_apk, z.read("files/MiuiHome.apk"))
        clean_app_dir(home_apk)

        ext_apk = ROM / "product/priv-app/HyperLauncherExt/HyperLauncherExt.apk"
        ext_changed = sync_file(ext_apk, z.read("files/HyperLauncherExt.apk"))
        clean_app_dir(ext_apk)

        for perm_name in ("privapp-permissions-com.miui.home-mod.xml", "privapp-permissions-com.miui.home.kashi.ext.xml"):
            p_bytes = z.read(f"system/product/etc/permissions/{perm_name}")
            ET.fromstring(p_bytes)
            sync_file(ROM / "product/etc/permissions" / perm_name, p_bytes)

    # 3. AppVault V5
    with zipfile.ZipFile(AV_ZIP) as z:
        av_apk = ROM / "product/priv-app/MIUIPersonalAssistantPhoneOS2NoBeta/MIUIPersonalAssistantPhoneOS2NoBeta.apk"
        av_bytes = z.read("files/AppVault.apk")
        av_changed = sync_file(av_apk, av_bytes)
        clean_app_dir(av_apk)
        av_xml = z.read("system/etc/permissions/privapp_whitelist_com.miui.personalassistant.xml")
        ET.fromstring(av_xml)
        sync_file(ROM / "product/etc/permissions/privapp_whitelist_com.miui.personalassistant.xml", av_xml)
        with zipfile.ZipFile(av_apk) as zapk:
            lib_dir = av_apk.parent / "lib/arm64"
            lib_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(lib_dir, 0o755)
            for name in zapk.namelist():
                if name.startswith("lib/arm64-v8a/") and name.endswith(".so"):
                    sync_file(lib_dir / Path(name).name, zapk.read(name))

    # 4. New UI Package Installer V3 (GooglePackageInstaller)
    with zipfile.ZipFile(PI_ZIP) as z:
        pi_apk = ROM / "system/system/priv-app/GooglePackageInstaller/GooglePackageInstaller.apk"
        pi_changed = sync_file(pi_apk, z.read("files/GooglePackageInstaller.apk"))
        clean_app_dir(pi_apk)
        pi_xml = z.read("files/privapp_whitelist_kashi.pkginstaller.xml")
        ET.fromstring(pi_xml)
        pi_xml_changed = sync_file(ROM / "system/system/etc/permissions/privapp_whitelist_kashi.pkginstaller.xml", pi_xml)

    print(
        f"Done: AOD(apk={aod_changed}, xml={aod_xml_changed}), "
        f"Rust(home={home_changed}, ext={ext_changed}), "
        f"AppVault(apk={av_changed}), "
        f"PkgInstaller(apk={pi_changed}, xml={pi_xml_changed})"
    )


if __name__ == "__main__":
    main()
