#!/usr/bin/env python3
"""Integrate HyperOS ThemeManager V7 and HyperOS AppVault V5 into ROM/product."""
from __future__ import annotations

import hashlib
import os
import shutil
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

WORK = Path("/home/kiki/port-rom/work")
ROM = WORK / "port/ROM"
BACKUP = WORK / "backups/thememanager-appvault-20261201"

TM_ZIP = Path("/home/kiki/Unduhan/HyperOS_ThemeManagerV7@kashis_cringey_stuffs.zip")
AV_ZIP = Path("/home/kiki/Unduhan/HyperOS_AppVaultV5@kashis_cringey_stuffs.zip")

TM_DIR = ROM / "product/app/MIUIThemeManagerGlobal"
TM_APK = TM_DIR / "MIUIThemeManagerGlobal.apk"
AV_DIR = ROM / "product/priv-app/MIUIPersonalAssistantPhoneOS2NoBeta"
AV_APK = AV_DIR / "MIUIPersonalAssistantPhoneOS2NoBeta.apk"
AV_XML = ROM / "product/etc/permissions/privapp_whitelist_com.miui.personalassistant.xml"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sync_file(dst: Path, data: bytes, mode: int = 0o644) -> bool:
    if dst.is_file() and dst.read_bytes() == data:
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)
    os.chmod(dst, mode)
    return True


def strip_stale_metadata(app_dir: Path, apk_path: Path) -> None:
    shutil.rmtree(app_dir / "oat", ignore_errors=True)
    fsv = apk_path.with_name(apk_path.name + ".fsv_meta")
    if fsv.exists():
        fsv.unlink()


def sync_libs_from_zip(z: zipfile.ZipFile, mapping: dict[str, Path]) -> list[str]:
    synced = []
    for name in sorted(z.namelist()):
        if not name.endswith(".so"):
            continue
        for prefix, out_dir in mapping.items():
            if name.startswith(prefix):
                rel = Path(name).name
                out_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(out_dir, 0o755)
                sync_file(out_dir / rel, z.read(name), 0o644)
                synced.append(f"{out_dir.name}/{rel}")
    return synced


def integrate_thememanager() -> dict:
    assert TM_ZIP.is_file(), f"Missing {TM_ZIP}"
    assert TM_APK.is_file(), f"Missing target {TM_APK}"
    bkp = BACKUP / "product/app/MIUIThemeManagerGlobal/MIUIThemeManagerGlobal.apk"
    if not bkp.exists():
        bkp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(TM_APK, bkp)

    with zipfile.ZipFile(TM_ZIP) as z:
        apk_bytes = z.read("files/MIUIThemeManager.apk")
        changed = sync_file(TM_APK, apk_bytes, 0o644)
        strip_stale_metadata(TM_DIR, TM_APK)
        expected_arm64 = {Path(n).name for n in z.namelist() if n.startswith("files/lib/arm64/") and n.endswith(".so")}
        expected_arm = {Path(n).name for n in z.namelist() if n.startswith("files/lib/arm/") and n.endswith(".so")}
        # Remove unexpected libs if re-run with a clean reset needed
        for abi_dir, expected in ((TM_DIR / "lib/arm64", expected_arm64), (TM_DIR / "lib/arm", expected_arm)):
            if abi_dir.is_dir():
                for f in abi_dir.iterdir():
                    if f.name not in expected:
                        f.unlink()
        libs = sync_libs_from_zip(
            z,
            {
                "files/lib/arm64/": TM_DIR / "lib/arm64",
                "files/lib/arm/": TM_DIR / "lib/arm",
            },
        )
    # PackageCacher validates cluster directory mtime; keep >= APK mtime for dirty flashers.
    if changed or TM_DIR.stat().st_mtime < TM_APK.stat().st_mtime:
        os.utime(TM_DIR, None)
    assert len(libs) == 12, f"Expected 12 libs (9 arm64 + 3 arm), got {libs}"
    return {"apk": str(TM_APK), "bytes": len(apk_bytes), "sha256": sha256_bytes(apk_bytes), "changed": changed, "libs": libs}


def integrate_appvault() -> dict:
    assert AV_ZIP.is_file(), f"Missing {AV_ZIP}"
    with zipfile.ZipFile(AV_ZIP) as z:
        apk_bytes = z.read("files/AppVault.apk")
        xml_bytes = z.read("system/etc/permissions/privapp_whitelist_com.miui.personalassistant.xml")
        ET.fromstring(xml_bytes)

        changed_apk = sync_file(AV_APK, apk_bytes, 0o644)
        changed_xml = sync_file(AV_XML, xml_bytes, 0o644)
        strip_stale_metadata(AV_DIR, AV_APK)

        with zipfile.ZipFile(AV_APK) as zapk:
            libs = sync_libs_from_zip(zapk, {"lib/arm64-v8a/": AV_DIR / "lib/arm64"})

    if changed_apk or AV_DIR.stat().st_mtime < AV_APK.stat().st_mtime:
        os.utime(AV_DIR, None)
    assert len(libs) == 3, f"Expected 3 arm64 libs in AppVault, got {libs}"
    return {
        "apk": str(AV_APK),
        "bytes": len(apk_bytes),
        "sha256": sha256_bytes(apk_bytes),
        "changed_apk": changed_apk,
        "xml": str(AV_XML),
        "changed_xml": changed_xml,
        "libs": libs,
    }


def main() -> None:
    BACKUP.mkdir(parents=True, exist_ok=True)
    tm = integrate_thememanager()
    av = integrate_appvault()
    print("[OK] ThemeManagerV7:", tm)
    print("[OK] AppVaultV5:", av)


if __name__ == "__main__":
    main()
