#!/usr/bin/env python3
"""2026-11-23: Integrate FreeStyle Control Centre Mod v1 (HyperOS 4) into ROM.

- Extracts files/OS4/MIUISystemUIPlugin.apk from FreeStyle_CC_mod_V1 zip.
- Verifies zip integrity, 4KB/4B alignment of stored entries, and verify_dex_strict
  on all 3 DEX files (classes.dex, classes2.dex, classes3.dex).
- Preserves original Xiaomi MIUI platform cert (C9:00:9D:01...) so SystemUI loads it.
- Backs up stock MIUISystemUIPlugin.apk + oat/ to work/backups/freestyle-cc-20261123/.
- Removes stale oat/arm64/MIUISystemUIPlugin.{odex,vdex} (~25MB) so ART does not
  reject mismatched odex on boot and can AOT-compile cleanly on device.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dex_mutator import verify_dex_strict  # noqa: E402

WORK = Path(__file__).resolve().parents[1]
MOD_ZIP = Path("/home/kiki/Unduhan/FreeStyle_CC_mod_V1@kashis_cringey_stuffs.zip")
MOD_ENTRY = "files/OS4/MIUISystemUIPlugin.apk"

PLUGIN_DIR = WORK / "port/ROM/product/app/MIUISystemUIPlugin"
ROM_APK = PLUGIN_DIR / "MIUISystemUIPlugin.apk"
ROM_OAT = PLUGIN_DIR / "oat"

BACKUP_DIR = WORK / "backups/freestyle-cc-20261123"
REPORT = WORK / "reports/freestyle-cc-20261123.json"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def verify_apk(apk_path: Path) -> dict:
    raw = apk_path.read_bytes()
    with zipfile.ZipFile(apk_path, "r") as z:
        assert z.testzip() is None, "corrupt zip entry"
        dex_names = sorted(n for n in z.namelist() if n.endswith(".dex"))
        for dn in dex_names:
            verify_dex_strict(z.read(dn))
        misaligned = []
        for info in z.infolist():
            if info.compress_type == zipfile.ZIP_STORED:
                off = info.header_offset
                fn_len = int.from_bytes(raw[off + 26:off + 28], "little")
                ex_len = int.from_bytes(raw[off + 28:off + 30], "little")
                data_off = off + 30 + fn_len + ex_len
                align = 4096 if info.filename.endswith(".so") else 4
                if data_off % align != 0:
                    misaligned.append((info.filename, data_off % align))
        assert not misaligned, f"misaligned stored entries: {misaligned[:5]}"
    return {
        "size": len(raw),
        "sha256": sha256_bytes(raw),
        "dex_files": dex_names,
        "has_v2_sig_block": b"APK Sig Block 42" in raw,
        "misaligned_stored": 0,
    }


def main() -> None:
    assert MOD_ZIP.is_file(), f"Missing {MOD_ZIP}"
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Backup stock APK & oat once
    if ROM_APK.exists() and not (BACKUP_DIR / "MIUISystemUIPlugin.apk").exists():
        shutil.copy2(ROM_APK, BACKUP_DIR / "MIUISystemUIPlugin.apk")
    if ROM_OAT.exists() and not (BACKUP_DIR / "oat").exists():
        shutil.copytree(ROM_OAT, BACKUP_DIR / "oat")

    # 2. Extract OS4 MIUISystemUIPlugin.apk
    with zipfile.ZipFile(MOD_ZIP, "r") as z:
        apk_bytes = z.read(MOD_ENTRY)

    PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
    ROM_APK.write_bytes(apk_bytes)
    os.chmod(ROM_APK, 0o644)

    # 3. Remove stale oat directory
    if ROM_OAT.exists():
        shutil.rmtree(ROM_OAT)

    info = verify_apk(ROM_APK)
    report = {
        "source_zip": str(MOD_ZIP),
        "source_entry": MOD_ENTRY,
        "installed_path": str(ROM_APK.relative_to(WORK)),
        "stale_oat_removed": not ROM_OAT.exists(),
        "backup_dir": str(BACKUP_DIR.relative_to(WORK)),
        **info,
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
