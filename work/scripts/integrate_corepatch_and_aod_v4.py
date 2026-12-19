#!/usr/bin/env python3
"""
Integrate native Built-in CorePatch + HyperOS 4 AOD v4.0 into the ROM tree:
1. Back up framework.jar, services.jar, miui-services.jar, MIUIAod.apk, and munch.xml
   into /home/kiki/port-rom/work/backups/corepatch-aod-20261118/ (if not already backed up).
2. Port LSPosed/CorePatch natively into framework.jar (classes.dex, classes4.dex) and
   services.jar (classes3.dex) while preserving CertCapabilities.PUBLIC_KEY (4) for
   isPlatformSigned() and CertCapabilities.PERMISSION (16) for signature permissions,
   plus cross-package duplicate permission protection in doesSignatureMatchForPermissions.
3. Integrate HyperOS4_AOD_v4.0 into /product/priv-app/MIUIAod/MIUIAod.apk + 5 arm64-v8a
   JNI libraries, remove stale oat/, enable the 6 AOD device_features bools in munch.xml
   (without adding support_aod_fullscreen), and neutralize full_screen_aod_on in
   miui-services.jar so non-native full-screen AOD can never trigger a Display HAL bootloop.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dex_mutator

ROOT = Path("/home/kiki/port-rom/work")
ROM = ROOT / "port/ROM"
BACKUP_DIR = ROOT / "backups/corepatch-aod-20261118"
AOD_ZIP = Path("/home/kiki/Unduhan/HyperOS4_AOD_v4.0@kashis_cringey_stuffs.zip")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_backups() -> None:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    targets = {
        "framework.jar": ROM / "system/system/framework/framework.jar",
        "services.jar": ROM / "system/system/framework/services.jar",
        "miui-services.jar": ROM / "system_ext/framework/miui-services.jar",
        "MIUIAod.apk": ROM / "product/priv-app/MIUIAod/MIUIAod.apk",
        "munch.xml": ROM / "product/etc/device_features/munch.xml",
    }
    for name, src in targets.items():
        dst = BACKUP_DIR / name
        if not dst.exists():
            shutil.copy2(src, dst)
            print(f"Backed up {src} -> {dst}")


def rewrite_jar_dexes(jar_path: Path, mutators: dict[str, callable]) -> None:
    tmp = jar_path.with_suffix(".jar.tmp")
    with zipfile.ZipFile(jar_path, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            if info.filename in mutators:
                raw = mutators[info.filename](raw)
                dex_mutator.verify_dex_strict(raw)
            ni = zipfile.ZipInfo(info.filename, date_time=(2009, 1, 1, 0, 0, 0))
            ni.compress_type = info.compress_type
            ni.external_attr = info.external_attr
            if ni.compress_type == zipfile.ZIP_STORED:
                hdr_end = zout.fp.tell() + 30 + len(ni.filename.encode("utf-8"))
                pad = (4 - (hdr_end % 4)) % 4
                ni.extra = b"\x00" * pad
            zout.writestr(ni, raw)
    tmp.replace(jar_path)
    fsv = jar_path.with_name(jar_path.name + ".fsv_meta")
    if fsv.exists():
        fsv.unlink()


def patch_framework_jar() -> dict:
    # Always start from clean pre-CorePatch backup so re-runs are idempotent while keeping prior fixes
    shutil.copy2(BACKUP_DIR / "framework.jar", ROM / "system/system/framework/framework.jar")
    jar_path = ROM / "system/system/framework/framework.jar"

    def mutate_classes(raw: bytes) -> bytes:
        dm = dex_mutator.DexMutator(raw)
        # SigningDetails.checkCapability(SigningDetails, int)Z (regs=7, ins=3 -> flags=v6)
        # Bypass unless flags == 4 (PUBLIC_KEY / isPlatformSigned) or flags == 16 (PERMISSION)
        dm.patch_method_at(
            "Landroid/content/pm/SigningDetails;",
            "checkCapability",
            "Z",
            ("Landroid/content/pm/SigningDetails;", "I"),
            [
                0x4012,          # 0: const/4 v0, 4
                0x0632, 0x0008,  # 1: if-eq v6, v0, +8 (-> u=9, original code)
                0x0013, 0x0010,  # 3: const/16 v0, 16
                0x0632, 0x0004,  # 5: if-eq v6, v0, +4 (-> u=9, original code)
                0x1012,          # 7: const/4 v0, 1
                0x000F,          # 8: return v0
            ],
            at_u=0,
            replace_units=0,
        )
        # SigningDetails.checkCapabilityRecover(SigningDetails, int)Z (regs=8, ins=3 -> flags=v7)
        dm.patch_method_at(
            "Landroid/content/pm/SigningDetails;",
            "checkCapabilityRecover",
            "Z",
            ("Landroid/content/pm/SigningDetails;", "I"),
            [
                0x4012,          # 0: const/4 v0, 4
                0x0732, 0x0008,  # 1: if-eq v7, v0, +8 (-> u=9, original code)
                0x0013, 0x0010,  # 3: const/16 v0, 16
                0x0732, 0x0004,  # 5: if-eq v7, v0, +4 (-> u=9, original code)
                0x1012,          # 7: const/4 v0, 1
                0x000F,          # 8: return v0
            ],
            at_u=0,
            replace_units=0,
        )
        return dm.build()

    def mutate_classes4(raw: bytes) -> bytes:
        dm = dex_mutator.DexMutator(raw)
        # 1-3. ApkSigningBlockUtils integrity digest checks -> return-void
        dm.patch_method_at(
            "Landroid/util/apk/ApkSigningBlockUtils;",
            "verifyIntegrity",
            "V",
            ("Ljava/util/Map;", "Ljava/io/RandomAccessFile;", "Landroid/util/apk/SignatureInfo;"),
            [0x000E],
            at_u=0,
            replace_units=0,
        )
        dm.patch_method_at(
            "Landroid/util/apk/ApkSigningBlockUtils;",
            "verifyIntegrityFor1MbChunkBasedAlgorithm",
            "V",
            ("Ljava/util/Map;", "Ljava/io/FileDescriptor;", "Landroid/util/apk/SignatureInfo;"),
            [0x000E],
            at_u=0,
            replace_units=0,
        )
        dm.patch_method_at(
            "Landroid/util/apk/ApkSigningBlockUtils;",
            "verifyIntegrityForVerityBasedAlgorithm",
            "V",
            ("[B", "Ljava/io/RandomAccessFile;", "Landroid/util/apk/SignatureInfo;"),
            [0x000E],
            at_u=0,
            replace_units=0,
        )
        # 4. parseVerityDigestAndVerifySourceLength([BJLandroid/util/apk/SignatureInfo;)[B (p0=v9)
        mid_copy = dm.ensure_method("Ljava/util/Arrays;", "copyOfRange", "[B", ("[B", "I", "I"))
        dm.patch_method_at(
            "Landroid/util/apk/ApkSigningBlockUtils;",
            "parseVerityDigestAndVerifySourceLength",
            "[B",
            ("[B", "J", "Landroid/util/apk/SignatureInfo;"),
            [
                0x0012,                    # const/4 v0, 0
                0x0113, 0x0020,            # const/16 v1, 32
                0x3071, mid_copy, 0x0109,  # invoke-static {v9, v0, v1}, Arrays.copyOfRange([BII)[B
                0x000C,                    # move-result-object v0
                0x0011,                    # return-object v0
            ],
            at_u=0,
            replace_units=0,
        )
        # 5. ApkSignatureVerifier.getMinimumSignatureSchemeVersionForTargetSdk(I)I -> return 1
        dm.patch_method_at(
            "Landroid/util/apk/ApkSignatureVerifier;",
            "getMinimumSignatureSchemeVersionForTargetSdk",
            "I",
            ("I",),
            [0x1012, 0x000F],
            at_u=0,
            replace_units=0,
        )
        # 6-7. StrictJarVerifier digest checks -> return true
        dm.patch_method_at(
            "Landroid/util/jar/StrictJarVerifier;",
            "verifyMessageDigest",
            "Z",
            ("[B", "[B"),
            [0x1012, 0x000F],
            at_u=0,
            replace_units=0,
        )
        dm.patch_method_at(
            "Landroid/util/jar/StrictJarVerifier;",
            "verify",
            "Z",
            ("Ljava/util/jar/Attributes;", "Ljava/lang/String;", "[B", "I", "I", "Z", "Z"),
            [0x1012, 0x000F],
            at_u=0,
            replace_units=0,
        )
        # 8. StrictJarVerifier.verifyBytes([B[B)[Certificate:
        # Replace PKCS7.verify([B) at offset 11 (len 3) with PKCS7.getSignerInfos()
        ci_vb = dm.code_by_off[
            dm._find_method_entry(
                "Landroid/util/jar/StrictJarVerifier;",
                "verifyBytes",
                "[Ljava/security/cert/Certificate;",
                ("[B", "[B"),
            )[2]
        ]
        assert (ci_vb.units[11] & 0xFF) == 0x6E, f"Unexpected op at verifyBytes@11: {hex(ci_vb.units[11])}"
        mid_gsi = dm.ensure_method(
            "Lsun/security/pkcs/PKCS7;",
            "getSignerInfos",
            "[Lsun/security/pkcs/SignerInfo;",
            (),
        )
        dm.patch_method_at(
            "Landroid/util/jar/StrictJarVerifier;",
            "verifyBytes",
            "[Ljava/security/cert/Certificate;",
            ("[B", "[B"),
            [0x106E, mid_gsi, 0x0001],  # invoke-virtual {v1}, PKCS7->getSignerInfos()[SignerInfo;
            at_u=11,
            replace_units=3,
        )
        # 9. StrictJarVerifier.<init>: force signatureSchemeRollbackProtectionsEnforced = false
        ci_init = dm.code_by_off[
            dm._find_method_entry(
                "Landroid/util/jar/StrictJarVerifier;",
                "<init>",
                "V",
                (
                    "Ljava/lang/String;",
                    "Landroid/util/jar/StrictJarManifest;",
                    "Ljava/util/HashMap;",
                    "Z",
                ),
            )[2]
        ]
        assert ci_init.units[37] == 0x265C, f"Unexpected op at <init>@37: {hex(ci_init.units[37])}"
        fid_rb = dm.ensure_field(
            "Landroid/util/jar/StrictJarVerifier;",
            "signatureSchemeRollbackProtectionsEnforced",
            "Z",
        )
        dm.patch_method_at(
            "Landroid/util/jar/StrictJarVerifier;",
            "<init>",
            "V",
            (
                "Ljava/lang/String;",
                "Landroid/util/jar/StrictJarManifest;",
                "Ljava/util/HashMap;",
                "Z",
            ),
            [
                0x0012,          # const/4 v0, 0
                0x205C, fid_rb,  # iput-boolean v0, v2, signatureSchemeRollbackProtectionsEnforced:Z
            ],
            at_u=37,
            replace_units=2,
        )
        return dm.build()

    rewrite_jar_dexes(jar_path, {"classes.dex": mutate_classes, "classes4.dex": mutate_classes4})
    print("Patched framework.jar with native CorePatch hooks.")
    return {"path": str(jar_path), "sha256": sha256_file(jar_path)}


def patch_services_jar() -> dict:
    shutil.copy2(BACKUP_DIR / "services.jar", ROM / "system/system/framework/services.jar")
    jar_path = ROM / "system/system/framework/services.jar"

    def mutate_classes3(raw: bytes) -> bytes:
        dm = dex_mutator.DexMutator(raw)
        # 1. ScanPackageUtils.assertMinSignatureSchemeIsValid -> return-void
        dm.patch_method_at(
            "Lcom/android/server/pm/ScanPackageUtils;",
            "assertMinSignatureSchemeIsValid",
            "V",
            ("Lcom/android/server/pm/pkg/AndroidPackage;", "I"),
            [0x000E],
            at_u=0,
            replace_units=0,
        )
        # 2. PackageManagerServiceUtils.verifySignatures -> return false (0)
        dm.patch_method_at(
            "Lcom/android/server/pm/PackageManagerServiceUtils;",
            "verifySignatures",
            "Z",
            (
                "Lcom/android/server/pm/PackageSetting;",
                "Lcom/android/server/pm/SharedUserSetting;",
                "Lcom/android/server/pm/PackageSetting;",
                "Landroid/content/pm/SigningDetails;",
                "Z",
                "Z",
                "Z",
            ),
            [0x0012, 0x000F],
            at_u=0,
            replace_units=0,
        )
        # 3. PackageManagerServiceUtils.isDowngradePermitted(IZ)Z -> return true (1)
        dm.patch_method_at(
            "Lcom/android/server/pm/PackageManagerServiceUtils;",
            "isDowngradePermitted",
            "Z",
            ("I", "Z"),
            [0x1012, 0x000F],
            at_u=0,
            replace_units=0,
        )
        # 4. PackageManagerServiceUtils.checkDowngrade (all 3 overloads) -> return-void
        for params in (
            ("J", "I", "[Ljava/lang/String;", "[I", "Landroid/content/pm/PackageInfoLite;"),
            ("Lcom/android/server/pm/PackageSetting;", "Landroid/content/pm/PackageInfoLite;"),
            ("Lcom/android/server/pm/pkg/AndroidPackage;", "Landroid/content/pm/PackageInfoLite;"),
        ):
            dm.patch_method_at(
                "Lcom/android/server/pm/PackageManagerServiceUtils;",
                "checkDowngrade",
                "V",
                params,
                [0x000E],
                at_u=0,
                replace_units=0,
            )
        # 5. InstallPackageHelper.doesSignatureMatchForPermissions:
        # At u=62 (right after v4 = pkgName.equals(parsedPkg.getPackageName())):
        # if v4 != 0 (same package update), return true; else fall through to real PUBLIC_KEY=4 check.
        ci_ds = dm.code_by_off[
            dm._find_method_entry(
                "Lcom/android/server/pm/InstallPackageHelper;",
                "doesSignatureMatchForPermissions",
                "Z",
                ("Ljava/lang/String;", "Lcom/android/internal/pm/parsing/pkg/ParsedPackage;", "I"),
            )[2]
        ]
        assert ci_ds.units[62] == 0x0438, f"Unexpected op at doesSignatureMatchForPermissions@62: {hex(ci_ds.units[62])}"
        dm.patch_method_at(
            "Lcom/android/server/pm/InstallPackageHelper;",
            "doesSignatureMatchForPermissions",
            "Z",
            ("Ljava/lang/String;", "Lcom/android/internal/pm/parsing/pkg/ParsedPackage;", "I"),
            [
                0x0438, 0x0003,  # if-eqz v4, +3 (-> original u=62)
                0x040F,          # return v4 (true)
            ],
            at_u=62,
            replace_units=0,
        )
        # 6. ReconcilePackageUtils.<clinit>(): ALLOW_NON_PRELOADS_SYSTEM_SHAREDUIDS = true
        ci_cl = dm.code_by_off[
            dm._find_method_entry(
                "Lcom/android/server/pm/ReconcilePackageUtils;",
                "<clinit>",
                "V",
                (),
            )[2]
        ]
        assert ci_cl.units[11] == 0x0012, f"Unexpected op at ReconcilePackageUtils.<clinit>@11: {hex(ci_cl.units[11])}"
        dm.patch_method_at(
            "Lcom/android/server/pm/ReconcilePackageUtils;",
            "<clinit>",
            "V",
            (),
            [0x1012],  # const/4 v0, 1
            at_u=11,
            replace_units=1,
        )
        return dm.build()

    rewrite_jar_dexes(jar_path, {"classes3.dex": mutate_classes3})
    print("Patched services.jar with native CorePatch hooks.")
    return {"path": str(jar_path), "sha256": sha256_file(jar_path)}


def patch_miui_services_jar() -> dict:
    shutil.copy2(BACKUP_DIR / "miui-services.jar", ROM / "system_ext/framework/miui-services.jar")
    jar_path = ROM / "system_ext/framework/miui-services.jar"

    def mutate_classes(raw: bytes) -> bytes:
        dm = dex_mutator.DexMutator(raw)
        targets = [
            ("Lcom/android/server/power/PowerManagerServiceImpl;", "updateFullAodModeLocked", "V", (), 14),
            ("Lcom/android/server/display/brightness/strategy/DozeBrightnessStrategyImpl;", "updateAodMode", "V", ("I",), 41),
            ("Lcom/android/server/wm/WallpaperControllerImpl;", "updateAonStatus", "V", (), 16),
        ]
        for cls_desc, mname, ret_desc, params, off in targets:
            ci = dm.code_by_off[dm._find_method_entry(cls_desc, mname, ret_desc, params)[2]]
            assert ci.units[off] == 0x000A, f"Expected move-result v0 (0x000a) in {cls_desc}->{mname}@{off}, got {hex(ci.units[off])}"
            dm.patch_method_at(cls_desc, mname, ret_desc, params, [0x0012], at_u=off, replace_units=1)
        return dm.build()

    rewrite_jar_dexes(jar_path, {"classes.dex": mutate_classes})
    print("Patched miui-services.jar to force full_screen_aod_on = 0 (non-native full-AOD bootloop guard).")
    return {"path": str(jar_path), "sha256": sha256_file(jar_path)}


def integrate_aod_v4() -> dict:
    aod_dir = ROM / "product/priv-app/MIUIAod"
    apk_dst = aod_dir / "MIUIAod.apk"
    lib_dir = aod_dir / "lib/arm64"
    shutil.rmtree(aod_dir / "oat", ignore_errors=True)
    shutil.rmtree(aod_dir / "lib", ignore_errors=True)
    lib_dir.mkdir(parents=True, exist_ok=True)

    extracted_libs = []
    with zipfile.ZipFile(AOD_ZIP, "r") as zmod:
        with zmod.open("files/MIUIAod.apk") as src, apk_dst.open("wb") as dst:
            shutil.copyfileobj(src, dst)

    with zipfile.ZipFile(apk_dst, "r") as zapk:
        for name in sorted(zapk.namelist()):
            if name.startswith("lib/arm64-v8a/") and name.endswith(".so"):
                so_name = Path(name).name
                out_so = lib_dir / so_name
                with zapk.open(name) as s, out_so.open("wb") as d:
                    shutil.copyfileobj(s, d)
                extracted_libs.append(so_name)

    assert len(extracted_libs) == 5, f"Expected 5 arm64-v8a libs in MIUIAod.apk, got {extracted_libs}"

    # Update munch.xml with the 6 AOD bool flags (do NOT add support_aod_fullscreen!)
    shutil.copy2(BACKUP_DIR / "munch.xml", ROM / "product/etc/device_features/munch.xml")
    munch_xml = ROM / "product/etc/device_features/munch.xml"
    xml_text = munch_xml.read_text(encoding="utf-8")
    required_bools = [
        "support_aod",
        "support_aod_notification_animate",
        "aod_support_keycode_goto_dismiss",
        "support_screen_color_persist",
        "doze_display_state_supported",
        "doze_proximity_check_before_pulse_intent",
    ]
    added_bools = []
    updated_bools = []
    for key in required_bools:
        pat = re.compile(rf'(<bool\s+name="{re.escape(key)}"\s*>)([^<]*)(</bool>)')
        if pat.search(xml_text):
            new_text = pat.sub(rf"\g<1>true\g<3>", xml_text)
            if new_text != xml_text:
                updated_bools.append(key)
                xml_text = new_text
        else:
            insert_line = f'    <bool name="{key}">true</bool>\n'
            xml_text = xml_text.replace("</features>", insert_line + "</features>", 1)
            added_bools.append(key)

    assert 'name="support_aod_fullscreen"' not in xml_text, "support_aod_fullscreen must remain absent on munch!"
    munch_xml.write_text(xml_text, encoding="utf-8")
    print(f"Integrated MIUIAod v4.0 ({len(extracted_libs)} libs); munch.xml added={added_bools}, updated={updated_bools}")
    return {
        "apk_path": str(apk_dst),
        "apk_sha256": sha256_file(apk_dst),
        "extracted_arm64_libs": extracted_libs,
        "munch_xml_added_bools": added_bools,
        "munch_xml_updated_bools": updated_bools,
        "support_aod_fullscreen_absent": True,
    }


def main() -> None:
    ensure_backups()
    fw_info = patch_framework_jar()
    sv_info = patch_services_jar()
    ms_info = patch_miui_services_jar()
    aod_info = integrate_aod_v4()

    report = {
        "corepatch_builtin": {
            "framework_jar": fw_info,
            "services_jar": sv_info,
            "preserved_capabilities": ["PUBLIC_KEY (4) for isPlatformSigned", "PERMISSION (16) for signature permissions"],
            "cross_package_duplicate_permission_guard": True,
        },
        "hyperos4_aod_v4": {
            **aod_info,
            "miui_services_jar": ms_info,
            "privapp_enforcement_disabled": False,
        },
    }
    out_report = ROOT / "reports/corepatch-aod-integration-20261118.json"
    out_report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("Wrote report:", out_report)


if __name__ == "__main__":
    main()
