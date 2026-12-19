#!/usr/bin/env python3
"""Integrate [LLions] HyperOS Gallery & File Manager mods into product/ defaults."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path("/home/kiki/port-rom")
SCRIPTS_DIR = REPO_ROOT / "work" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from apply_f4_charge_smooth_clean import rewrite_apk_preserving_sigblock
from apply_freestyle_cc_20261123 import verify_apk
from integrate_thememanager_appvault_20261201 import (
    sha256_bytes,
    strip_stale_metadata,
    sync_file,
    sync_libs_from_zip,
)

GALLERY_SRC = Path("/home/kiki/Unduhan/[LLions] HyperOS Gallery Mod v4.3.1.16.apk")
FILEMANAGER_SRC = Path("/home/kiki/Unduhan/[LLions] HyperOS File Manager Mod v9.2.3.2.apk")

PRODUCT_DIR = REPO_ROOT / "work" / "port" / "ROM" / "product"
GALLERY_DIR = PRODUCT_DIR / "priv-app" / "MIUIGalleryGlobal"
GALLERY_DST = GALLERY_DIR / "MIUIGalleryGlobal.apk"
FILEMANAGER_DIR = PRODUCT_DIR / "app" / "MIUIFileExplorerGlobal"
FILEMANAGER_DST = FILEMANAGER_DIR / "MIUIFileExplorerGlobal.apk"

BACKUP_DIR = REPO_ROOT / "work" / "backups" / "llions-gallery-filemanager-20261201"
REPORT_PATH = REPO_ROOT / "work" / "reports" / "llions-gallery-filemanager-20261201.json"


AAPT2 = Path(
    shutil.which("aapt2")
    or "/home/kiki/port-rom/work/tools/android-build/sdk/build-tools/36.0.0/aapt2"
)


def aapt2_badging(apk_path: Path) -> dict[str, object]:
    out = subprocess.check_output(
        [str(AAPT2), "dump", "badging", str(apk_path)], text=True, stderr=subprocess.STDOUT
    )
    info: dict[str, object] = {"package": None, "versionCode": None, "versionName": None, "native_code": None}
    for line in out.splitlines():
        if line.startswith("package:"):
            for token in line.split():
                if token.startswith("name="):
                    info["package"] = token.split("=", 1)[1].strip("'")
                elif token.startswith("versionCode="):
                    info["versionCode"] = token.split("=", 1)[1].strip("'")
                elif token.startswith("versionName="):
                    info["versionName"] = token.split("=", 1)[1].strip("'")
        elif line.startswith("native-code:"):
            info["native_code"] = line.split(":", 1)[1].strip()
    return info


def backup_stock_once(current_apk: Path, backup_name: str) -> dict[str, object]:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    backup_path = BACKUP_DIR / backup_name
    if backup_path.exists():
        return {"backup_path": str(backup_path), "created": False, "sha256": sha256_bytes(backup_path.read_bytes())}
    assert current_apk.is_file(), f"Missing current ROM APK to back up: {current_apk}"
    badge = aapt2_badging(current_apk)
    ver_name = str(badge.get("versionName") or "")
    assert not ver_name.startswith("LION-"), (
        f"Refusing to back up already-modded APK at {current_apk} ({ver_name}) without existing stock backup"
    )
    raw = current_apk.read_bytes()
    sync_file(backup_path, raw, 0o644)
    return {
        "backup_path": str(backup_path),
        "created": True,
        "sha256": sha256_bytes(raw),
        "stock_badging": badge,
    }


def ensure_dir_mtime_ge_apk(app_dir: Path, apk_path: Path) -> bool:
    if app_dir.stat().st_mtime < apk_path.stat().st_mtime:
        os.utime(app_dir, None)
        return True
    return False


def sync_gallery() -> dict[str, object]:
    assert GALLERY_SRC.is_file(), f"Missing source: {GALLERY_SRC}"
    backup_info = backup_stock_once(GALLERY_DST, "MIUIGalleryGlobal.apk")

    raw = GALLERY_SRC.read_bytes()
    apk_changed = sync_file(GALLERY_DST, raw, 0o644)

    lib_mapping = {
        "lib/arm64-v8a/": GALLERY_DIR / "lib" / "arm64",
        "lib/armeabi-v7a/": GALLERY_DIR / "lib" / "arm",
    }
    with zipfile.ZipFile(GALLERY_DST, "r") as zf:
        synced_libs = sync_libs_from_zip(zf, lib_mapping)
        expected_arm64 = {Path(n).name for n in zf.namelist() if n.startswith("lib/arm64-v8a/") and n.endswith(".so")}
        expected_arm = {Path(n).name for n in zf.namelist() if n.startswith("lib/armeabi-v7a/") and n.endswith(".so")}

    # Prune any unexpected files and ensure clean EROFS/SELinux-friendly permissions.
    (GALLERY_DIR / "lib").chmod(0o755)
    for abi_dir, expected_names in ((lib_mapping["lib/arm64-v8a/"], expected_arm64), (lib_mapping["lib/armeabi-v7a/"], expected_arm)):
        abi_dir.chmod(0o755)
        for p in abi_dir.iterdir():
            if p.name not in expected_names:
                if p.is_dir():
                    shutil.rmtree(p)
                else:
                    p.unlink()
            else:
                p.chmod(0o644)

    actual_arm64 = sorted(p.name for p in lib_mapping["lib/arm64-v8a/"].iterdir() if p.is_file())
    actual_arm = sorted(p.name for p in lib_mapping["lib/armeabi-v7a/"].iterdir() if p.is_file())
    assert set(actual_arm64) == expected_arm64 and len(actual_arm64) == 24, f"Unexpected arm64 libs: {len(actual_arm64)}"
    assert set(actual_arm) == expected_arm and len(actual_arm) == 20, f"Unexpected arm libs: {len(actual_arm)}"

    strip_stale_metadata(GALLERY_DIR, GALLERY_DST)
    bumped_mtime = ensure_dir_mtime_ge_apk(GALLERY_DIR, GALLERY_DST)

    verify = verify_apk(GALLERY_DST)
    badge = aapt2_badging(GALLERY_DST)
    assert badge["package"] == "com.miui.gallery", badge
    assert badge["versionCode"] == "4030116", badge
    assert badge["versionName"] == "LION-4.3.1.16", badge
    assert not (GALLERY_DIR / "oat").exists()
    assert GALLERY_DIR.stat().st_mtime >= GALLERY_DST.stat().st_mtime

    return {
        "backup": backup_info,
        "src": str(GALLERY_SRC),
        "dst": str(GALLERY_DST),
        "size": len(raw),
        "sha256": sha256_bytes(raw),
        "apk_changed": apk_changed,
        "synced_libs_count": len(synced_libs),
        "arm64_libs_count": len(actual_arm64),
        "arm_libs_count": len(actual_arm),
        "bumped_dir_mtime": bumped_mtime,
        "badging": badge,
        "verify": verify,
    }


def sync_filemanager() -> dict[str, object]:
    assert FILEMANAGER_SRC.is_file(), f"Missing source: {FILEMANAGER_SRC}"
    backup_info = backup_stock_once(FILEMANAGER_DST, "MIUIFileExplorerGlobal.apk")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_apk = Path(tmpdir) / "MIUIFileExplorerGlobal.apk"
        rewrite_apk_preserving_sigblock(FILEMANAGER_SRC, tmp_apk, {})
        tmp_verify = verify_apk(tmp_apk)
        aligned_bytes = tmp_apk.read_bytes()

    apk_changed = sync_file(FILEMANAGER_DST, aligned_bytes, 0o644)

    stale_lib = FILEMANAGER_DIR / "lib"
    removed_stale_lib = False
    if stale_lib.exists():
        shutil.rmtree(stale_lib)
        removed_stale_lib = True

    strip_stale_metadata(FILEMANAGER_DIR, FILEMANAGER_DST)
    bumped_mtime = ensure_dir_mtime_ge_apk(FILEMANAGER_DIR, FILEMANAGER_DST)

    verify = verify_apk(FILEMANAGER_DST)
    badge = aapt2_badging(FILEMANAGER_DST)
    assert badge["package"] == "com.android.fileexplorer", badge
    assert badge["versionCode"] == "9232", badge
    assert badge["versionName"] == "LION-9.2.3.2", badge
    assert not (FILEMANAGER_DIR / "oat").exists()
    assert not (FILEMANAGER_DIR / "lib").exists()
    assert FILEMANAGER_DIR.stat().st_mtime >= FILEMANAGER_DST.stat().st_mtime

    return {
        "backup": backup_info,
        "src": str(FILEMANAGER_SRC),
        "dst": str(FILEMANAGER_DST),
        "size": len(aligned_bytes),
        "sha256": sha256_bytes(aligned_bytes),
        "src_sha256": sha256_bytes(FILEMANAGER_SRC.read_bytes()),
        "apk_changed": apk_changed,
        "removed_stale_lib": removed_stale_lib,
        "bumped_dir_mtime": bumped_mtime,
        "badging": badge,
        "tmp_verify": tmp_verify,
        "verify": verify,
    }


def main() -> None:
    report = {
        "gallery": sync_gallery(),
        "filemanager": sync_filemanager(),
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
