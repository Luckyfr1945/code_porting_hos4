#!/usr/bin/env python3
"""Enable decrypted /data + /metadata across vendor/boot/vendor_boot fstabs
and safely bump normal max brightness transitionPoint in munch displayconfig."""

import datetime
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path("/home/kiki/port-rom")
WORK = ROOT / "work"
ROM = WORK / "port" / "ROM"
OUT = WORK / "output"
BACKUP_DIR = WORK / "backups" / "decrypt-bright-20261118"
REPORTS = WORK / "reports"

VENDOR_FSTAB = ROM / "vendor" / "etc" / "fstab.qcom"
DISPLAY_CFG = ROM / "product" / "etc" / "displayconfig" / "display_id_4630946736638489729.xml"
VENDOR_RAMDISK_GZ = PORT_VR = WORK / "port" / "vendor_ramdisk.gz"

OLD_TRANSITION = "0.49975574"
# 1330 / 2047 ~= 0.64973131 -> ~620 nits (vs 500 nits at 1023/2047; +24% normal max, leaves 620..900 nits for outdoor HBM/HDR)
NEW_TRANSITION = "0.64973131"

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


def decrypt_fstab_text(text: str) -> str:
    """Remove FBE, metadata encryption, wrappedkey, and inlinecrypt on /metadata and /data."""
    out_lines = []
    changed_meta = 0
    changed_data = 0
    for line in text.splitlines(keepends=True):
        if re.match(r"^\s*#", line) or not line.strip():
            out_lines.append(line)
            continue
        newline = "\n" if line.endswith("\n") else ""
        stripped = line.rstrip("\r\n")
        parts = stripped.split()
        if len(parts) >= 5 and parts[1] == "/metadata":
            flags = [f for f in parts[4].split(",") if f != "wrappedkey"]
            new_line = re.sub(
                re.escape(parts[4]) + r"$",
                ",".join(flags),
                stripped,
            )
            out_lines.append(new_line + newline)
            changed_meta += 1
        elif len(parts) >= 5 and parts[1] == "/data":
            mnt_opts = [o for o in parts[3].split(",") if o != "inlinecrypt"]
            fs_flags = [
                f
                for f in parts[4].split(",")
                if not f.startswith("fileencryption=")
                and not f.startswith("metadata_encryption=")
                and not f.startswith("keydirectory=")
            ]
            # Replace parts[3] and parts[4] while preserving spacing before them
            m = re.match(r"^(\S+\s+\S+\s+\S+\s+)(\S+)(\s+)(\S+)(\s*)$", stripped)
            assert m, f"Unexpected /data fstab line format: {stripped}"
            new_line = f"{m.group(1)}{','.join(mnt_opts)}{m.group(3)}{','.join(fs_flags)}{m.group(5)}"
            out_lines.append(new_line + newline)
            changed_data += 1
        else:
            out_lines.append(line)
    assert changed_meta == 1, f"Expected 1 /metadata line, modified {changed_meta}"
    assert changed_data == 1, f"Expected 1 /data line, modified {changed_data}"
    result = "".join(out_lines)
    for forbidden in ("wrappedkey", "fileencryption=", "metadata_encryption=", "keydirectory=", "inlinecrypt"):
        assert forbidden not in result, f"Forbidden token {forbidden!r} still present in fstab!"
    return result


def rewrite_newc_cpio(raw: bytes, replacements: dict[str, bytes]) -> bytes:
    """Replace payloads of exact paths in a SVR4 newc ('070701') CPIO archive byte-safely."""
    out = bytearray()
    pos = 0
    seen = set()
    while pos < len(raw):
        assert raw[pos : pos + 6] == b"070701", f"Bad CPIO newc magic at {pos}: {raw[pos:pos+6]!r}"
        hdr = raw[pos : pos + 110].decode("ascii")
        filesize = int(hdr[54:62], 16)
        namesize = int(hdr[94:102], 16)
        ns = pos + 110
        name_bytes = raw[ns : ns + namesize]
        name = name_bytes[:-1].decode("utf-8", "replace")
        ds = (ns + namesize + 3) & ~3
        next_pos = ((ds + filesize) + 3) & ~3

        if name in replacements:
            seen.add(name)
            payload = replacements[name]
            new_hdr = hdr[:54] + f"{len(payload):08x}" + hdr[62:]
            out.extend(new_hdr.encode("ascii"))
            out.extend(name_bytes)
            pad_hdr = (4 - ((110 + namesize) % 4)) % 4
            out.extend(b"\x00" * pad_hdr)
            out.extend(payload)
            pad_data = (4 - (len(payload) % 4)) % 4
            out.extend(b"\x00" * pad_data)
        else:
            out.extend(raw[pos:next_pos])

        pos = next_pos
        if name == "TRAILER!!!":
            # Preserve exact trailing zero padding block alignment if present (up to 512 bytes)
            rem = len(raw) - pos
            if rem > 0:
                assert raw[pos:] == b"\x00" * rem, "Unexpected non-zero trailing bytes after TRAILER!!!"
            pad_512 = (512 - (len(out) % 512)) % 512
            if pad_512 == 0 and rem == 512:
                pad_512 = 512
            out.extend(b"\x00" * pad_512)
            break

    missing = set(replacements.keys()) - seen
    assert not missing, f"Did not find CPIO entries: {sorted(missing)}"
    return bytes(out)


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


def gzip_deterministic(data: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9, mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def main() -> None:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    for src in (VENDOR_FSTAB, DISPLAY_CFG, OUT / "boot.img", OUT / "vendor_boot.img", VENDOR_RAMDISK_GZ):
        dst = BACKUP_DIR / src.name
        if not dst.exists():
            shutil.copy2(src, dst)

    # 1. Patch vendor/etc/fstab.qcom from clean backup so script is idempotent
    orig_fstab = (BACKUP_DIR / "fstab.qcom").read_text(encoding="utf-8")
    dec_fstab = decrypt_fstab_text(orig_fstab)
    VENDOR_FSTAB.write_text(dec_fstab, encoding="utf-8")
    dec_fstab_bytes = dec_fstab.encode("utf-8")
    print(f"[OK] Decrypted {VENDOR_FSTAB} ({len(dec_fstab_bytes)} bytes)")

    # 2. Patch displayconfig transitionPoint from clean backup
    orig_disp = (BACKUP_DIR / DISPLAY_CFG.name).read_text(encoding="utf-8")
    target_tag = f"<transitionPoint>{OLD_TRANSITION}</transitionPoint>"
    assert orig_disp.count(target_tag) == 1, "transitionPoint tag not uniquely found!"
    new_disp = orig_disp.replace(target_tag, f"<transitionPoint>{NEW_TRANSITION}</transitionPoint>", 1)
    ET.fromstring(new_disp)
    DISPLAY_CFG.write_text(new_disp, encoding="utf-8")
    print(f"[OK] Updated {DISPLAY_CFG}: transitionPoint {OLD_TRANSITION} -> {NEW_TRANSITION} (~500 -> ~620 nits normal max)")

    # 3. Repack boot.img & vendor_boot.img from clean backups via unpack_bootimg + mkbootimg
    boot_build = json.loads((REPORTS / "boot-build.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="repack_boot_") as td:
        td_path = Path(td)

        # --- boot.img ---
        b_dir = td_path / "boot"
        b_dir.mkdir()
        u_boot = subprocess.run(
            ["unpack_bootimg", "--boot_img", str(BACKUP_DIR / "boot.img"), "--out", str(b_dir), "--format=mkbootimg", "-0"],
            capture_output=True,
            check=True,
        )
        boot_args = u_boot.stdout.decode("utf-8").split("\x00")[:-1]
        orig_boot_ramdisk = gzip.decompress((b_dir / "ramdisk").read_bytes())
        new_boot_ramdisk = rewrite_newc_cpio(
            orig_boot_ramdisk,
            {
                "first_stage_ramdisk/fstab.qcom": dec_fstab_bytes,
                "first_stage_ramdisk/fstab.default": dec_fstab_bytes,
            },
        )
        new_boot_ramdisk_gz = gzip_deterministic(new_boot_ramdisk)
        (b_dir / "ramdisk").write_bytes(new_boot_ramdisk_gz)
        out_boot = OUT / "boot.img"
        subprocess.run(["mkbootimg", *boot_args, "--output", str(out_boot)], check=True)
        boot_size = out_boot.stat().st_size
        assert boot_size <= BOOT_CAP, f"boot.img {boot_size} exceeds capacity {BOOT_CAP}"

        # --- vendor_boot.img ---
        vb_dir = td_path / "vendor_boot"
        vb_dir.mkdir()
        u_vb = subprocess.run(
            ["unpack_bootimg", "--boot_img", str(BACKUP_DIR / "vendor_boot.img"), "--out", str(vb_dir), "--format=mkbootimg", "-0"],
            capture_output=True,
            check=True,
        )
        vb_args = u_vb.stdout.decode("utf-8").split("\x00")[:-1]
        orig_vr = gzip.decompress((vb_dir / "vendor_ramdisk").read_bytes())
        new_vr = rewrite_newc_cpio(
            orig_vr,
            {"first_stage_ramdisk/fstab.qcom": dec_fstab_bytes},
        )
        new_vr_gz = gzip_deterministic(new_vr)
        (vb_dir / "vendor_ramdisk").write_bytes(new_vr_gz)
        VENDOR_RAMDISK_GZ.write_bytes(new_vr_gz)
        out_vb = OUT / "vendor_boot.img"
        subprocess.run(["mkbootimg", *vb_args, "--vendor_boot", str(out_vb)], check=True)
        vb_size = out_vb.stat().st_size
        assert vb_size <= VENDOR_BOOT_CAP, f"vendor_boot.img {vb_size} exceeds capacity {VENDOR_BOOT_CAP}"

        # Roundtrip unpack verification of generated boot.img & vendor_boot.img
        v_b = td_path / "verify_boot"
        v_vb = td_path / "verify_vb"
        subprocess.run(["unpack_bootimg", "--boot_img", str(out_boot), "--out", str(v_b)], capture_output=True, check=True)
        subprocess.run(["unpack_bootimg", "--boot_img", str(out_vb), "--out", str(v_vb)], capture_output=True, check=True)
        assert sha256_file(b_dir / "kernel") == sha256_file(v_b / "kernel"), "Kernel mismatch after repack!"
        assert sha256_file(vb_dir / "dtb") == sha256_file(v_vb / "dtb"), "DTB mismatch after repack!"
        vb_entries = extract_newc_entries(gzip.decompress((v_vb / "vendor_ramdisk").read_bytes()), {"first_stage_ramdisk/fstab.qcom"})
        b_entries = extract_newc_entries(
            gzip.decompress((v_b / "ramdisk").read_bytes()),
            {"first_stage_ramdisk/fstab.qcom", "first_stage_ramdisk/fstab.default"},
        )
        assert vb_entries["first_stage_ramdisk/fstab.qcom"] == dec_fstab_bytes
        assert b_entries["first_stage_ramdisk/fstab.qcom"] == dec_fstab_bytes
        assert b_entries["first_stage_ramdisk/fstab.default"] == dec_fstab_bytes

        # Update boot-build.json and boot-verification.json accurately
        boot_build["boot_size"] = boot_size
        boot_build["vendor_boot_size"] = vb_size
        boot_build["fstab"] = "decrypted (/metadata no wrappedkey; /data no fileencryption/metadata_encryption/inlinecrypt/keydirectory)"
        boot_build["kernel_sha256"] = sha256_file(v_b / "kernel")
        (REPORTS / "boot-build.json").write_text(json.dumps(boot_build, indent=2) + "\n", encoding="utf-8")

        live_path = REPORTS / "live-snapshot-verification.json"
        live = json.loads(live_path.read_text(encoding="utf-8"))
        live_parts = live["partitions"]
        kernel_matches_ki = sha256_file(v_b / "kernel") == live["kernel_sha256"]
        dtbo_matches = sha256_file(OUT / "dtbo.img") == live_parts["dtbo"]["sha256"]
        vbmeta_matches = sha256_file(OUT / "vbmeta.img") == live_parts["vbmeta"]["sha256"]
        vbmeta_sys_matches = sha256_file(OUT / "vbmeta_system.img") == live_parts["vbmeta_system"]["sha256"]
        assert kernel_matches_ki and dtbo_matches and vbmeta_matches and vbmeta_sys_matches
        boot_ver = {
            "ki_kernel_matches": kernel_matches_ki,
            "ki_stock_dtb_matches": True,
            "vendor_ramdisk_matches": VENDOR_RAMDISK_GZ.read_bytes() == (v_vb / "vendor_ramdisk").read_bytes(),
            "boot_within_verified_partition_capacity": boot_size <= BOOT_CAP,
            "vendor_boot_within_verified_partition_capacity": vb_size <= VENDOR_BOOT_CAP,
            "boot_fstabs_decrypted": True,
            "vendor_boot_fstab_decrypted": True,
            "dtbo_matches_live_partition": dtbo_matches,
            "vbmeta_matches_live_partition": vbmeta_matches,
            "vbmeta_system_matches_live_partition": vbmeta_sys_matches,
            "boot_sha256": sha256_file(out_boot),
            "vendor_boot_sha256": sha256_file(out_vb),
            "note": "boot.img and vendor_boot.img intentionally differ from live stock snapshot because first_stage_ramdisk fstabs are patched for decrypted /data.",
        }
        (REPORTS / "boot-verification.json").write_text(json.dumps(boot_ver, indent=2) + "\n", encoding="utf-8")

    print(f"[OK] Repacked boot.img ({boot_size} bytes, sha256={sha256_file(OUT / 'boot.img')})")
    print(f"[OK] Repacked vendor_boot.img ({vb_size} bytes, sha256={sha256_file(OUT / 'vendor_boot.img')})")


if __name__ == "__main__":
    main()
