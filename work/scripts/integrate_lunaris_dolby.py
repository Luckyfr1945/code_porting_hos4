#!/usr/bin/env python3
"""
Integrate the LunarisDolby UI (vendor_lunaris_dolby, built by build_lunaris_dolby_app.py) on top of munch's own
Dolby DAX3 stack (DAX3_3.6.0.12_r1: effect "dap" 9d4921da-8225-4f29-aefa-39537a04bcaa / DAP_offload +
vendor.dolby.hardware.dms@2.0, tuned for munch). Verified on the phone 2026-11-22: the app attaches to DAP_offload
on session 0 and reads/writes profile + EQ parameters.

The repo's ODM blobs (OPLUS PAFM00 tuning) are NOT installed: on munch's VNDK 30 vendor they miss
libstagefright_foundation-v33 (needed by libdlbdsservice_v3_6, the DAX HAL core), libbase_shim, dolbycodec_shim,
libsfplugin_ccodec_utils and android.hardware.graphics.allocator-V2/common-V7 NDK libs.

ROM tree changes
 1. system_ext/priv-app/LunarisDolby/LunarisDolby.apk          (Android.bp: system_ext_specific, privileged)
 2. system_ext/etc/permissions/privapp-permissions-dolby.xml    (dolby.mk; PACKAGE_USAGE_STATS)
 3. system_ext/etc/sysconfig/preinstalled-packages-platform-dolby.xml (Android.bp prebuilt_etc)
 4. vendor/overlay/XiaomiDolbyResCommon.apk                     (RRO, Xiaomi DAX profile names; upstream puts it in
    /odm/overlay, munch's odm image has no overlay dir, /vendor/overlay is the same preinstalled-overlay class)
 5. system_ext/etc/selinux/system_ext_mac_permissions.xml: the LunarisDolby signing certificate -> seinfo
    "platform". The app has sharedUserId=android.uid.system; without the platform seinfo seapp_contexts has no
    match for uid 1000 and zygote aborts (seen on the phone). Not part of the compiled policy: no sepolicy rebuild.
 6. MusicFX removed (Android.bp overrides: MusicFX, AudioFX; AudioFX is not in this ROM).
 7. MiSound (com.miui.misound) removed so only LunarisDolby drives the shared Dolby effect (owner's choice).
Everything removed is kept under the backup dir; originals are restored first on every run (idempotent).
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

WORK = Path("/home/kiki/port-rom/work")
ROM = WORK / "port/ROM"
SRC = WORK / "munch-assets/lunaris-dolby"
BUILD = WORK / "munch-assets/lunaris-dolby-build"
BACKUP = WORK / "backups/lunaris-dolby-20261122"
REPORT = WORK / "reports/lunaris-dolby-20261122.json"
KEYTOOL = WORK / "tools/android-build/jdk21/bin/keytool"
KEYDIR = WORK / "keys/lunaris-dolby"
MAC = "system_ext/etc/selinux/system_ext_mac_permissions.xml"
REMOVE_DIRS = ["system/system/priv-app/MusicFX", "product/app/MiSound"]
INSTALL = {
    BUILD / "LunarisDolby.apk": "system_ext/priv-app/LunarisDolby/LunarisDolby.apk",
    SRC / "configs/permissions/privapp-permissions-dolby.xml": "system_ext/etc/permissions/privapp-permissions-dolby.xml",
    SRC / "LunarisDolby/preinstalled-packages-platform-dolby.xml":
        "system_ext/etc/sysconfig/preinstalled-packages-platform-dolby.xml",
    BUILD / "XiaomiDolbyResCommon.apk": "vendor/overlay/XiaomiDolbyResCommon.apk",
}


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def cert_hex() -> str:
    props = dict(l.split("=", 1) for l in (KEYDIR / "signing.properties").read_text().splitlines() if "=" in l)
    der = subprocess.run([str(KEYTOOL), "-exportcert", "-keystore", props["storeFile"], "-storepass",
                          props["storePassword"], "-alias", props["keyAlias"]], check=True, capture_output=True).stdout
    assert der[:1] == b"\x30", "expected a DER certificate"
    return der.hex()


def backup_file(rel: str) -> Path:
    src, dst = ROM / rel, BACKUP / rel
    if not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return dst


def remove_dir(rel: str) -> str:
    src, dst = ROM / rel, BACKUP / rel
    if src.exists():
        if dst.exists():
            shutil.rmtree(src)
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
    assert dst.is_dir() and not src.exists(), rel
    return str(dst)


def patch_mac_permissions(cert: str) -> str:
    original = backup_file(MAC).read_text(encoding="iso-8859-1")
    assert "<policy>" in original or "<policy/>" in original or "</policy>" in original
    signer = (f'<!-- LunarisDolby (sharedUserId android.uid.system, signed with keys/lunaris-dolby) -->'
              f'<signer signature="{cert}"><seinfo value="platform"/></signer>')
    text = original.replace("<policy></policy>", f"<policy>{signer}</policy>") if "<policy></policy>" in original \
        else original.replace("</policy>", f"{signer}</policy>")
    assert signer in text and text.count("<policy") == 1
    (ROM / MAC).write_text(text, encoding="iso-8859-1")
    return sha256(ROM / MAC)


def main() -> None:
    info = json.loads((BUILD / "BUILD-INFO.json").read_text())
    for apk in ("LunarisDolby.apk", "XiaomiDolbyResCommon.apk"):
        assert sha256(BUILD / apk) == info[apk]["sha256"], f"{apk} differs from BUILD-INFO.json"
    installed = {}
    for src, rel in INSTALL.items():
        dst = ROM / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        dst.chmod(0o644)
        installed[rel] = sha256(dst)
    cert = cert_hex()
    report = {
        "source": (SRC / "SOURCE.txt").read_text().strip().splitlines(),
        "build_info": info,
        "installed": installed,
        "mac_permissions": {"path": MAC, "sha256": patch_mac_permissions(cert),
                            "cert_sha256": hashlib.sha256(bytes.fromhex(cert)).hexdigest(), "seinfo": "platform"},
        "removed_to_backup": [remove_dir(rel) for rel in REMOVE_DIRS],
        "not_installed": "vendor_lunaris_dolby ODM blobs/VINTF/sepolicy (missing VNDK 33 deps on munch); "
                         "munch's native DAX3 3.6.0.12 stack is used",
        "selinux_cil_changed": False,
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in ("installed", "mac_permissions", "removed_to_backup")}, indent=2))


if __name__ == "__main__":
    main()
