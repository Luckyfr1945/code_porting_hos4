#!/usr/bin/env python3
"""2026-11-29: Apply Circle to Search (CTS) fix to ROM services.jar & verify CTS assets.

Fixes AOSP/HyperOS Android 17 VoiceInteractionManagerService early-boot race where
isAssistStructureEnabledInternal(userId) returns false when RoleManager has not yet
assigned ROLE_ASSISTANT during first boot, permanently writing assist_structure_enabled=0
and assist_screenshot_enabled=0 into Settings.Secure.
"""
from __future__ import annotations

import hashlib
import pathlib
import subprocess
import sys
import tempfile
import zipfile

SCRIPTS = pathlib.Path(__file__).resolve().parent
WORK = SCRIPTS.parent
ROM = WORK / "port/ROM"
SERVICES_JAR = ROM / "system/system/framework/services.jar"
OAT_DIR = ROM / "system/system/framework/oat/arm64"
JADX = WORK / "tools/jadx-1.5.6/bin/jadx"

CORE_ANNOTATOR = WORK / "recovery-package/cts/core_annotator.fb"
EXPECTED_CORE_ANNOTATOR_SHA1 = "df5edec5329f90431796843d91eb68692cb3d93a"

TARGET_CLASS = "Lcom/android/server/voiceinteraction/VoiceInteractionManagerService$VoiceInteractionManagerServiceStub;"
TARGET_METHOD = "isAssistStructureEnabledInternal"

sys.path.insert(0, str(SCRIPTS))
import dex_mutator as dm


def patch_services_jar() -> bool:
    """Patch isAssistStructureEnabledInternal in services.jar/classes3.dex idempotently."""
    with zipfile.ZipFile(SERVICES_JAR, "r") as zin:
        dex = zin.read("classes3.dex")

    m = dm.DexMutator(dex)
    entry = m._find_method_entry(TARGET_CLASS, TARGET_METHOD, "Z", ("I",))
    units = m.code_by_off[entry[2]].units

    # Already patched: const/4 v1,#0 ; if-nez v0,+4 ; const/4 v1,#1 ; return v1
    if units[:9] == [0x2070, 0xEB08, 0x0076, 0x000C, 0x0112, 0x0039, 0x0004, 0x1112, 0x010F]:
        print("services.jar classes3.dex already patched for CTS assist race.")
        return False

    assert units[3:8] == [0x000C, 0x0112, 0x0039, 0x0003, 0x010F], (
        f"Unexpected prologue in {TARGET_METHOD}: {[hex(u) for u in units[:10]]}"
    )

    m.patch_method_at(
        TARGET_CLASS,
        TARGET_METHOD,
        "Z",
        ("I",),
        prefix_units=[0x1112, 0x010F],
        at_u=7,
        replace_units=1,
    )
    new_dex = m.build()
    dm.verify_dex_strict(new_dex)

    # Decompile-verify patched method before committing to services.jar
    with tempfile.TemporaryDirectory(prefix="ki-cts-vims-") as td:
        dp = pathlib.Path(td) / "classes3.dex"
        dp.write_bytes(new_dex)
        out = pathlib.Path(td) / "out"
        subprocess.run(
            [
                str(JADX),
                "-d",
                str(out),
                "--no-res",
                "--single-class",
                "com.android.server.voiceinteraction.VoiceInteractionManagerService",
                str(dp),
            ],
            check=True,
            capture_output=True,
        )
        java_src = (
            out / "sources/com/android/server/voiceinteraction/VoiceInteractionManagerService.java"
        ).read_text(encoding="utf-8")
        assert "if (assistantRoleHolderForUser == null) {\n                return true;\n            }" in java_src, (
            "jadx verification failed: expected return true on null role holder"
        )

    tmp_jar = SERVICES_JAR.with_suffix(".jar.tmp")
    with zipfile.ZipFile(SERVICES_JAR, "r") as zin, zipfile.ZipFile(tmp_jar, "w") as zout:
        for info in zin.infolist():
            data = new_dex if info.filename == "classes3.dex" else zin.read(info.filename)
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, data)
    tmp_jar.replace(SERVICES_JAR)

    if OAT_DIR.exists():
        for oat in OAT_DIR.glob("services.*"):
            oat.unlink()
            print("Removed stale oat:", oat.name)
    print(f"Patched {SERVICES_JAR} (classes3.dex -> {TARGET_METHOD})")
    return True


def verify_rom_cts_assets() -> None:
    """Confirm required CTS overlays, VelvetCtS, NetworkStack RRO, and staged core_annotator.fb exist."""
    required = [
        ROM / "product/priv-app/VelvetCtS/VelvetCtS.apk",
        ROM / "product/overlay/CircleToSearchOverlay.apk",
        ROM / "product/overlay/GmsConfigOverlayGSA.apk",
        ROM / "product/overlay/KiNetworkStackOverlay.apk",
        ROM / "product/etc/sysconfig/sysconfig_contextual_search.xml",
        CORE_ANNOTATOR,
    ]
    for path in required:
        assert path.is_file(), f"Missing CTS asset: {path}"
    sha1 = hashlib.sha1(CORE_ANNOTATOR.read_bytes()).hexdigest()
    assert sha1 == EXPECTED_CORE_ANNOTATOR_SHA1, f"Bad core_annotator.fb SHA1: {sha1}"
    print(f"Verified all ROM CTS assets and core_annotator.fb (sha1={sha1})")


def main() -> None:
    verify_rom_cts_assets()
    patch_services_jar()


if __name__ == "__main__":
    main()
