#!/usr/bin/env python3
"""2026-11-23: Replace Google Dialer/Messages/Contacts with Xiaomi HyperOS 4 Dialer,
InCallUI, and Global SMS (MiuiMmsGlobal) in the ROM tree.

Sources (all Android 17 / SDK 37 / HyperOS 4):
- MIUIContactsT.apk (com.android.contacts) from work/reference/full/product/priv-app/
- InCallUI.apk (com.android.incallui) from work/reference/full/product/priv-app/
- MiuiMmsGlobal.apk (com.android.mms) from work/debloat-backup/mi_ext/product/priv-app/
- privapp-permissions-xiaomi-comms.xml from work/reference/full/product/etc/permissions/

Removes (with backup to work/backups/xiaomi-dialer-sms-20261123/):
- mi_ext/product/priv-app/GoogleDialer_arm64
- mi_ext/product/priv-app/Messages_arm64_xxhdpi
- mi_ext/product/app/GoogleContacts
- mi_ext/product/priv-app/Contacts (0-byte stub)
- mi_ext/product/priv-app/Dialer (0-byte stub)
- mi_ext/product/app/messaging (0-byte stub)
- GmsConfigOverlayComms.apk & GmsTelecommOverlay.apk (from mi_ext and/or product overlay)
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import zipfile
from pathlib import Path

WORK = Path(__file__).resolve().parents[1]
ROM = WORK / "port/ROM"
BACKUP = WORK / "backups/xiaomi-dialer-sms-20261123"
REPORT = WORK / "reports/xiaomi-dialer-sms-20261123.json"

SRC_APKS = {
    "MIUIContactsT": WORK / "reference/full/product/priv-app/MIUIContactsT/MIUIContactsT.apk",
    "InCallUI": WORK / "reference/full/product/priv-app/InCallUI/InCallUI.apk",
    "MiuiMmsGlobal": WORK / "debloat-backup/mi_ext/product/priv-app/MiuiMmsGlobal/MiuiMmsGlobal.apk",
}

REMOVE_PATHS = [
    ROM / "mi_ext/product/priv-app/GoogleDialer_arm64",
    ROM / "mi_ext/product/priv-app/Messages_arm64_xxhdpi",
    ROM / "mi_ext/product/app/GoogleContacts",
    ROM / "mi_ext/product/priv-app/Contacts",
    ROM / "mi_ext/product/priv-app/Dialer",
    ROM / "mi_ext/product/app/messaging",
    ROM / "mi_ext/product/overlay/GmsConfigOverlayComms.apk",
    ROM / "mi_ext/product/overlay/GmsTelecommOverlay.apk",
    ROM / "product/overlay/GmsConfigOverlayComms.apk",
    ROM / "product/overlay/GmsTelecommOverlay.apk",
]

PRIVAPP_XML = """<?xml version="1.0" encoding="utf-8"?>
<permissions>
   <privapp-permissions package="com.android.contacts">
      <permission name="android.permission.CALL_PRIVILEGED" />
      <permission name="android.permission.READ_PHONE_STATE" />
      <permission name="android.permission.MODIFY_PHONE_STATE" />
      <permission name="android.permission.ALLOW_ANY_CODEC_FOR_PLAYBACK" />
      <permission name="android.permission.REBOOT" />
      <permission name="android.permission.UPDATE_DEVICE_STATS" />
      <permission name="android.permission.WRITE_APN_SETTINGS" />
      <permission name="android.permission.WRITE_SECURE_SETTINGS" />
      <permission name="android.permission.BIND_DIRECTORY_SEARCH" />
      <permission name="android.permission.READ_PRIVILEGED_PHONE_STATE" />
      <permission name="android.permission.INTERACT_ACROSS_USERS" />
      <permission name="android.permission.READ_CLIPBOARD_IN_BACKGROUND" />
   </privapp-permissions>
   <privapp-permissions package="com.android.incallui">
      <permission name="android.permission.READ_PRIVILEGED_PHONE_STATE" />
      <permission name="android.permission.READ_PHONE_STATE" />
      <permission name="android.permission.MODIFY_PHONE_STATE" />
      <permission name="android.permission.CONTROL_INCALL_EXPERIENCE" />
      <permission name="android.permission.STOP_APP_SWITCHES" />
      <permission name="android.permission.MOUNT_UNMOUNT_FILESYSTEMS" />
      <permission name="android.permission.STATUS_BAR" />
      <permission name="android.permission.CAPTURE_AUDIO_OUTPUT" />
      <permission name="android.permission.CALL_PRIVILEGED" />
      <permission name="android.permission.WRITE_MEDIA_STORAGE" />
      <permission name="android.permission.INTERACT_ACROSS_USERS" />
      <permission name="android.permission.MANAGE_USERS" />
      <permission name="android.permission.START_ACTIVITIES_FROM_BACKGROUND" />
      <permission name="android.permission.BIND_SCREENING_SERVICE" />
   </privapp-permissions>
   <privapp-permissions package="com.android.mms">
      <permission name="android.permission.READ_PRIVILEGED_PHONE_STATE" />
      <permission name="android.permission.READ_PHONE_STATE" />
      <permission name="android.permission.CALL_PRIVILEGED" />
      <permission name="android.permission.GET_ACCOUNTS_PRIVILEGED" />
      <permission name="android.permission.WRITE_SECURE_SETTINGS" />
      <permission name="android.permission.SEND_SMS_NO_CONFIRMATION" />
      <permission name="android.permission.SEND_RESPOND_VIA_MESSAGE" />
      <permission name="android.permission.UPDATE_APP_OPS_STATS" />
      <permission name="android.permission.MODIFY_PHONE_STATE" />
      <permission name="android.permission.WRITE_MEDIA_STORAGE" />
      <permission name="android.permission.MANAGE_USERS" />
      <permission name="android.permission.WRITE_APN_SETTINGS" />
      <permission name="android.permission.INTERACT_ACROSS_USERS" />
      <permission name="android.permission.SCHEDULE_EXACT_ALARM" />
   </privapp-permissions>
</permissions>
"""


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> None:
    BACKUP.mkdir(parents=True, exist_ok=True)
    removed = []
    for p in REMOVE_PATHS:
        if not p.exists():
            continue
        rel = p.relative_to(ROM)
        dst_bak = BACKUP / rel
        if not dst_bak.exists():
            dst_bak.parent.mkdir(parents=True, exist_ok=True)
            if p.is_dir():
                shutil.copytree(p, dst_bak)
            else:
                shutil.copy2(p, dst_bak)
        if p.is_dir():
            shutil.rmtree(p)
        else:
            p.unlink()
        removed.append(str(rel))

    installed = {}
    for name, src in SRC_APKS.items():
        assert src.is_file(), f"Missing {src}"
        with zipfile.ZipFile(src, "r") as z:
            assert z.testzip() is None, f"Corrupt zip {src}"
        dst_dir = ROM / "product/priv-app" / name
        dst_dir.mkdir(parents=True, exist_ok=True)
        dst = dst_dir / f"{name}.apk"
        shutil.copy2(src, dst)
        os.chmod(dst, 0o644)
        oat = dst_dir / "oat"
        if oat.exists():
            shutil.rmtree(oat)
        installed[name] = {
            "dest": str(dst.relative_to(ROM)),
            "size": dst.stat().st_size,
            "sha256": sha256(dst),
        }

    perm_path = ROM / "product/etc/permissions/privapp-permissions-xiaomi-comms.xml"
    perm_path.write_text(PRIVAPP_XML, encoding="utf-8")
    os.chmod(perm_path, 0o644)

    report = {
        "installed": installed,
        "privapp_permissions": str(perm_path.relative_to(ROM)),
        "removed_and_backed_up": removed,
        "backup_dir": str(BACKUP.relative_to(WORK)),
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
