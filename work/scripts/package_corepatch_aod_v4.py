#!/usr/bin/env python3
"""
Package kiproject-HOS4-port-CorePatch-AODv4.zip from verified EROFS partitions + super.img.zst.
Updates BUILD-MANIFEST.json, IMAGE-PROVENANCE.json, APP-INTEGRATIONS-20261118.json,
README-ID.txt, and build.env (with exact SUPER_ZIP_OFFSET verification, CRC testzip(),
and .zip.sha256).
"""
from __future__ import annotations

import hashlib
import json
import struct
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_ZIP = ROOT / "output/kiproject-HOS4-port-InstallerV3.zip"
OUT_ZIP = ROOT / "output/kiproject-HOS4-port-CorePatch-AODv4.zip"
ZSTD_SUPER = ROOT / "recovery-package/super.img.zst"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    compression = json.loads((ROOT / "reports/recovery-super-compression.json").read_text())
    super_build = json.loads((ROOT / "reports/super-build.json").read_text())
    cp_aod = json.loads((ROOT / "reports/corepatch-aod-integration-20261118.json").read_text())

    part_hashes = {}
    for p in ("system", "system_ext", "product"):
        img = ROOT / "output" / f"{p}.img"
        part_hashes[p] = {"bytes": img.stat().st_size, "sha256": sha256_file(img)}

    with zipfile.ZipFile(SRC_ZIP, "r") as src:
        data = {i.filename: src.read(i) for i in src.infolist() if i.filename != "super.img.zst"}

        # 1. BUILD-MANIFEST.json
        manifest = json.loads(data["BUILD-MANIFEST.json"])
        manifest["device_boot_tested"] = False
        manifest["device_installer_tested"] = False
        manifest["super"] = compression
        manifest["partition_layout"] = super_build
        mod_parts = sorted(set(manifest["derived_image_provenance"]["modified_partitions"]) | {"system", "system_ext", "product"})
        manifest["derived_image_provenance"]["modified_partitions"] = mod_parts
        for p, info in part_hashes.items():
            manifest["derived_image_provenance"]["partitions"][p] = info
        manifest["app_integrations"]["builtin_corepatch"] = {
            "source": "https://github.com/LSPosed/CorePatch (native bytecode port)",
            "targets": ["/system/framework/framework.jar", "/system/framework/services.jar"],
            "preserved_capabilities": cp_aod["corepatch_builtin"]["preserved_capabilities"],
            "cross_package_duplicate_permission_guard": True,
            "boot_tested": False,
        }
        manifest["app_integrations"]["hyperos4_aod_v4"] = {
            "package": "com.miui.aod",
            "version_name": "DEV-2458.3.0.1-10231109",
            "version_code": 22458301,
            "location": "/product/priv-app/MIUIAod/MIUIAod.apk",
            "native_libs": cp_aod["hyperos4_aod_v4"]["extracted_arm64_libs"],
            "device_features_added": cp_aod["hyperos4_aod_v4"]["munch_xml_added_bools"],
            "fullscreen_aod_bootloop_guard_in_miui_services": True,
            "privapp_enforcement_disabled": False,
            "boot_tested": False,
        }
        manifest["limitations"].insert(
            0,
            "Built-in CorePatch (framework.jar/services.jar) and HyperOS4 AOD v4.0 (product/system_ext) integrated and host-verified; not yet flashed or boot-tested on device.",
        )
        data["BUILD-MANIFEST.json"] = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8")

        # 2. IMAGE-PROVENANCE.json
        provenance = json.loads(data["IMAGE-PROVENANCE.json"])
        provenance["modified_partitions"] = mod_parts
        for p, info in part_hashes.items():
            provenance["partitions"][p] = info
        data["IMAGE-PROVENANCE.json"] = json.dumps(provenance, indent=2).encode("utf-8")

        # 3. APP-INTEGRATIONS-20261118.json
        integrations = json.loads(data["APP-INTEGRATIONS-20261118.json"])
        integrations["boot_tested"] = False
        integrations["builtin_corepatch"] = manifest["app_integrations"]["builtin_corepatch"]
        integrations["hyperos4_aod_v4"] = manifest["app_integrations"]["hyperos4_aod_v4"]
        data["APP-INTEGRATIONS-20261118.json"] = json.dumps(integrations, indent=2).encode("utf-8")

        # 4. README-ID.txt
        readme = data["README-ID.txt"].decode("utf-8")
        readme = readme.replace(
            "NewUI Package Installer V3 integrated into system partition. AOD mod is not included.\n",
            "Integrasi tambahan (18 November 2026):\n"
            "- NewUI Package Installer V3 terintegrasi di partisi system dengan allowlist izin resmi.\n"
            "- Built-in CorePatch (native port ke framework.jar & services.jar): mendukung instalasi APK modifikasi digest, skema v1, beda signature, dan downgrade tanpa Zygisk/LSPosed (tetap menjaga keamanan PUBLIC_KEY=4 isPlatformSigned & PERMISSION=16).\n"
            "- HyperOS 4 AOD v4.0 terintegrasi di /product/priv-app/MIUIAod beserta 5 library native arm64, 6 flag AOD di munch.xml, dan proteksi anti-bootloop full_screen_aod_on=0 di miui-services.jar. Belum diuji boot di perangkat.\n",
        )
        data["README-ID.txt"] = readme.encode("utf-8")

        # 5. build.env with exact SUPER_ZIP_OFFSET
        data["build.env"] = (
            f"INSTALLER_REVISION='20261118-COREPATCH-AODV4'\n"
            f"SUPER_BYTES={compression['raw_bytes']}\n"
            f"SUPER_SHA256='{compression['raw_sha256']}'\n"
            f"STAGING_KIB=393472\n"
            f"SUPER_ZIP_OFFSET={0:<20d}\n"
            f"SUPER_ZIP_BYTES={compression['zstd_bytes']:<20d}\n"
        ).encode("utf-8")

        names = sorted(data) + ["super.img.zst"]

        def compute_super_offset() -> int:
            total = 0
            for name in names:
                size = ZSTD_SUPER.stat().st_size if name == "super.img.zst" else len(data[name])
                total += 30 + len(name.encode("utf-8")) + (20 if size > zipfile.ZIP64_LIMIT else 0)
                if name != "super.img.zst":
                    total += size
            return total

        expected_offset = compute_super_offset()
        data["build.env"] = data["build.env"].replace(
            f"{0:<20d}".encode("utf-8"),
            f"{expected_offset:<20d}".encode("utf-8"),
            1,
        )

        partial = OUT_ZIP.with_suffix(".zip.partial")
        with zipfile.ZipFile(partial, "w", zipfile.ZIP_STORED, allowZip64=True) as out:
            for name in names[:-1]:
                src_info = src.getinfo(name)
                ni = zipfile.ZipInfo(name, date_time=src_info.date_time)
                ni.compress_type = zipfile.ZIP_STORED
                ni.external_attr = src_info.external_attr
                out.writestr(ni, data[name])
            out.write(ZSTD_SUPER, "super.img.zst")

        with zipfile.ZipFile(partial, "r") as check:
            info = check.getinfo("super.img.zst")
            with partial.open("rb") as f:
                f.seek(info.header_offset)
                header = f.read(30)
            nlen, elen = struct.unpack_from("<HH", header, 26)
            actual_offset = info.header_offset + 30 + nlen + elen
            assert actual_offset == expected_offset, f"SUPER_ZIP_OFFSET mismatch: {actual_offset} != {expected_offset}"
            assert info.file_size == compression["zstd_bytes"], "super.img.zst size mismatch"
            assert check.testzip() is None, "ZIP CRC testzip failed"

        partial.replace(OUT_ZIP)
        zip_sha = sha256_file(OUT_ZIP)
        OUT_ZIP.with_suffix(".zip.sha256").write_text(f"{zip_sha}  {OUT_ZIP.name}\n", encoding="utf-8")
        print(f"Packaged & verified: {OUT_ZIP} ({OUT_ZIP.stat().st_size} bytes)")
        print(f"SHA-256: {zip_sha}")


if __name__ == "__main__":
    main()
