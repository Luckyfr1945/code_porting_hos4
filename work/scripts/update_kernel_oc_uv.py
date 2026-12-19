#!/usr/bin/env python3
"""Update boot.img kernel (kernels/miui/Image) and vendor_boot.img DTB (dtb_oc: OC 683MHz + UV)
from /home/kiki/ki-kernel/poco-f4-munch/KSU+SUSFS_Ki-kernel-Universal-v1.6_munch.zip
while preserving decrypted first_stage_ramdisk fstabs and TWRP recovery ramdisk."""

import gzip
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path("/home/kiki/port-rom")
WORK = ROOT / "work"
OUT = WORK / "output"
REPORTS = WORK / "reports"
BACKUP_DIR = WORK / "backups" / "kernel-20261118"
KERNEL_ZIP = Path("/home/kiki/ki-kernel/poco-f4-munch/KSU+SUSFS_Ki-kernel-Universal-v1.6_munch.zip")
VENDOR_RAMDISK_GZ = WORK / "port" / "vendor_ramdisk.gz"

BOOT_CAP = 201326592
VENDOR_BOOT_CAP = 100663296


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_newc_entries(raw: bytes, targets: set[str]) -> dict[str, bytes]:
    found = {}
    pos = 0
    while pos < len(raw):
        assert raw[pos : pos + 6] == b"070701"
        hdr = raw[pos : pos + 110].decode("ascii")
        filesize = int(hdr[54:62], 16)
        namesize = int(hdr[94:102], 16)
        ns = pos + 110
        name = raw[ns : ns + namesize - 1].decode("utf-8", "replace")
        ds = (ns + namesize + 3) & ~3
        if name in targets:
            found[name] = raw[ds : ds + filesize]
        if name == "TRAILER!!!":
            break
        pos = ((ds + filesize) + 3) & ~3
    return found


def assert_fstab_decrypted(data: bytes, label: str) -> None:
    text = data.decode("utf-8")
    for token in ("wrappedkey", "fileencryption=", "metadata_encryption=", "keydirectory=", "inlinecrypt"):
        assert token not in text, f"{label} unexpectedly contains {token!r}!"


def main() -> None:
    assert KERNEL_ZIP.is_file(), f"Missing kernel zip: {KERNEL_ZIP}"
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    for img_name in ("boot.img", "vendor_boot.img"):
        dst = BACKUP_DIR / img_name
        if not dst.exists():
            shutil.copy2(OUT / img_name, dst)

    with zipfile.ZipFile(KERNEL_ZIP, "r") as z:
        new_kernel = z.read("kernels/miui/Image")
        new_dtb_oc = z.read("dtb_oc")

    kernel_sha = sha256_bytes(new_kernel)
    dtb_oc_sha = sha256_bytes(new_dtb_oc)
    m_ver = re.search(rb"Linux version (4\.19\.[^\x00\n]+)", new_kernel)
    m_smp = re.search(rb"(#\d+ SMP PREEMPT[^\x00\n]+)", new_kernel)
    kernel_banner = m_ver.group(1).decode("utf-8", "replace") if m_ver else "4.19.325-Ki-kernel-v1.6"
    kernel_smp = m_smp.group(1).decode("utf-8", "replace") if m_smp else ""

    with tempfile.TemporaryDirectory(prefix="upd_kernel_") as td:
        td_path = Path(td)
        b_dir = td_path / "boot"
        vb_dir = td_path / "vendor_boot"
        b_dir.mkdir()
        vb_dir.mkdir()

        # 1. Update boot.img kernel while preserving decrypted TWRP ramdisk & args
        u_boot = subprocess.run(
            ["unpack_bootimg", "--boot_img", str(OUT / "boot.img"), "--out", str(b_dir), "--format=mkbootimg", "-0"],
            capture_output=True,
            check=True,
        )
        boot_args = u_boot.stdout.decode("utf-8").split("\x00")[:-1]
        (b_dir / "kernel").write_bytes(new_kernel)
        out_boot = OUT / "boot.img"
        subprocess.run(["mkbootimg", *boot_args, "--output", str(out_boot)], check=True)
        boot_size = out_boot.stat().st_size
        assert boot_size <= BOOT_CAP

        # 2. Update vendor_boot.img dtb -> dtb_oc while preserving decrypted vendor_ramdisk & args
        u_vb = subprocess.run(
            ["unpack_bootimg", "--boot_img", str(OUT / "vendor_boot.img"), "--out", str(vb_dir), "--format=mkbootimg", "-0"],
            capture_output=True,
            check=True,
        )
        vb_args = u_vb.stdout.decode("utf-8").split("\x00")[:-1]
        (vb_dir / "dtb").write_bytes(new_dtb_oc)
        out_vb = OUT / "vendor_boot.img"
        subprocess.run(["mkbootimg", *vb_args, "--vendor_boot", str(out_vb)], check=True)
        vb_size = out_vb.stat().st_size
        assert vb_size <= VENDOR_BOOT_CAP

        # 3. Roundtrip verification
        v_b = td_path / "verify_boot"
        v_vb = td_path / "verify_vb"
        subprocess.run(["unpack_bootimg", "--boot_img", str(out_boot), "--out", str(v_b)], capture_output=True, check=True)
        subprocess.run(["unpack_bootimg", "--boot_img", str(out_vb), "--out", str(v_vb)], capture_output=True, check=True)

        assert sha256_file(v_b / "kernel") == kernel_sha, "Kernel SHA mismatch after boot repack!"
        assert sha256_file(v_vb / "dtb") == dtb_oc_sha, "DTB OC+UV SHA mismatch after vendor_boot repack!"

        b_entries = extract_newc_entries(
            gzip.decompress((v_b / "ramdisk").read_bytes()),
            {"first_stage_ramdisk/fstab.qcom", "first_stage_ramdisk/fstab.default"},
        )
        vb_entries = extract_newc_entries(
            gzip.decompress((v_vb / "vendor_ramdisk").read_bytes()),
            {"first_stage_ramdisk/fstab.qcom"},
        )
        assert_fstab_decrypted(b_entries["first_stage_ramdisk/fstab.qcom"], "boot/fstab.qcom")
        assert_fstab_decrypted(b_entries["first_stage_ramdisk/fstab.default"], "boot/fstab.default")
        assert_fstab_decrypted(vb_entries["first_stage_ramdisk/fstab.qcom"], "vendor_boot/fstab.qcom")

        # Update reports
        boot_build = json.loads((REPORTS / "boot-build.json").read_text(encoding="utf-8"))
        boot_build["boot_size"] = boot_size
        boot_build["vendor_boot_size"] = vb_size
        boot_build["kernel_sha256"] = kernel_sha
        boot_build["kernel_version"] = f"{kernel_banner} {kernel_smp}".strip()
        boot_build["gpu_profile"] = "dtb_oc (OC 683-150 MHz + Undervolt from KSU+SUSFS_Ki-kernel-Universal-v1.6_munch.zip)"
        (REPORTS / "boot-build.json").write_text(json.dumps(boot_build, indent=2) + "\n", encoding="utf-8")

        live = json.loads((REPORTS / "live-snapshot-verification.json").read_text(encoding="utf-8"))["partitions"]
        dtbo_ok = sha256_file(OUT / "dtbo.img") == live["dtbo"]["sha256"]
        vbmeta_ok = sha256_file(OUT / "vbmeta.img") == live["vbmeta"]["sha256"]
        vbmeta_sys_ok = sha256_file(OUT / "vbmeta_system.img") == live["vbmeta_system"]["sha256"]
        assert dtbo_ok and vbmeta_ok and vbmeta_sys_ok

        boot_ver = {
            "ki_kernel_v16_updated_matches": True,
            "dtb_oc_uv_matches": True,
            "vendor_ramdisk_matches": VENDOR_RAMDISK_GZ.read_bytes() == (v_vb / "vendor_ramdisk").read_bytes(),
            "boot_within_verified_partition_capacity": boot_size <= BOOT_CAP,
            "vendor_boot_within_verified_partition_capacity": vb_size <= VENDOR_BOOT_CAP,
            "boot_fstabs_decrypted": True,
            "vendor_boot_fstab_decrypted": True,
            "dtbo_matches_live_partition": dtbo_ok,
            "vbmeta_matches_live_partition": vbmeta_ok,
            "vbmeta_system_matches_live_partition": vbmeta_sys_ok,
            "boot_sha256": sha256_file(out_boot),
            "vendor_boot_sha256": sha256_file(out_vb),
            "kernel_sha256": kernel_sha,
            "dtb_oc_sha256": dtb_oc_sha,
            "note": "Updated with newer KSU+SUSFS Ki-kernel Universal v1.6 (miui Image, Tue Nov 17 21:17:17 WIB 2026) + default OC/UV DTB (683-150 MHz) + decrypted fstabs.",
        }
        (REPORTS / "boot-verification.json").write_text(json.dumps(boot_ver, indent=2) + "\n", encoding="utf-8")

    print(f"[OK] Updated boot.img ({boot_size} bytes, sha256={sha256_file(OUT / 'boot.img')})")
    print(f"     kernel: {kernel_sha} ({kernel_smp})")
    print(f"[OK] Updated vendor_boot.img ({vb_size} bytes, sha256={sha256_file(OUT / 'vendor_boot.img')})")
    print(f"     dtb_oc: {dtb_oc_sha}")


if __name__ == "__main__":
    main()
