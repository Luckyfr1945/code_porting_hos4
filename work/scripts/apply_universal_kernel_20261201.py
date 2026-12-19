#!/usr/bin/env python3
"""
Prepare KiProject HyperOS 4 (munch) for Universal Kernel compatibility (4.19 & 5.10):
1. product/etc/build.prop: add ro.miui.build.region=global & ro.mi.os.version.name=OS4.0
   so AnyKernel3 installers (RE404/Reki/Ki-kernel) detect MIUI/HyperOS even without mi_ext.
2. vendor/bin/init.qcom.{post,early}_boot.sh: fix kernel version comparison bug where
   5.10 failed ($KernelVersionA -ge 4 && $KernelVersionB -ge 19) and misrouted to <=4.14;
   also select lz4/zstd ZRAM comp_algorithm only when listed by kernel.
3. system_ext/etc/init/hyper_bpfloader.rc: remove reboot_on_failure so custom kernels
   without Xiaomi-specific kprobes/tracepoints cannot bootloop.
4. vendor/etc/fstab.qcom + vendor_boot.img ramdisk: switch logical/mi_ext entries to ext4
   for universal mounting across kernels lacking CONFIG_EROFS_FS (e.g. Oxygen+ 5.10,
   FakeDreamer, PitchKernel).
5. output/boot.img: remove stale e404_args=... cmdline residue.
6. Safely slim ~510 MiB (backed up once) so uncompressed EXT4 images fit in munch's 8.5 GiB super.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path("/home/kiki/port-rom/work")
ROM = ROOT / "port" / "ROM"
OUT = ROOT / "output"
BACKUP = ROOT / "backups" / "universal-kernel-20261201"
DEBLOAT = ROOT / "debloat-backup" / "universal-ext4-20261201"
REPORT = ROOT / "reports" / "universal-kernel-20261201.json"

BEGIN_PROP = "# begin ki-universal-kernel-20261201"
END_PROP = "# end ki-universal-kernel-20261201"

LOGICAL_PARTS = ("system", "system_ext", "product", "vendor", "odm")


def backup_once(path: Path, rel: str) -> None:
    dst = BACKUP / rel
    if not dst.exists() and path.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dst)


def move_to_debloat_once(rel: str) -> int:
    src = ROM / rel
    if not src.exists():
        return 0
    size = src.stat().st_size if src.is_file() else sum(
        f.stat().st_size for f in src.rglob("*") if f.is_file() and not f.is_symlink()
    )
    dst = DEBLOAT / rel
    if dst.exists():
        shutil.rmtree(src) if src.is_dir() else src.unlink()
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
    return size


def patch_product_props() -> dict:
    rel = "product/etc/build.prop"
    p = ROM / rel
    backup_once(p, rel)
    txt = p.read_text(encoding="utf-8")
    txt = re.sub(rf"\n?{re.escape(BEGIN_PROP)}.*?{re.escape(END_PROP)}\n?", "\n", txt, flags=re.DOTALL)
    props = [
        ("ro.miui.build.region", "global"),
        ("ro.mi.os.version.name", "OS4.0"),
    ]
    for k, _ in props:
        txt = re.sub(rf"(?m)^{re.escape(k)}=.*\n?", "", txt)
    block = "\n".join([
        BEGIN_PROP,
        "# Universal AnyKernel3 MIUI/HyperOS detection (even when mi_ext is unmounted in recovery)",
        *(f"{k}={v}" for k, v in props),
        END_PROP,
    ])
    p.write_text(txt.rstrip("\n") + "\n\n" + block + "\n", encoding="utf-8")
    return dict(props)


def patch_qcom_version_checks() -> dict:
    res = {}
    ver_parse_old = (
        "KernelVersionStr=`cat /proc/sys/kernel/osrelease`\n"
        "KernelVersionS=${KernelVersionStr:2:2}\n"
        "KernelVersionA=${KernelVersionStr:0:1}\n"
        "KernelVersionB=${KernelVersionS%.*}"
    )
    ver_parse_new = (
        "KernelVersionStr=`cat /proc/sys/kernel/osrelease`\n"
        "KernelVersionA=${KernelVersionStr%%.*}\n"
        "KernelVersionRest=${KernelVersionStr#*.}\n"
        "KernelVersionB=${KernelVersionRest%%.*}\n"
        "KernelVersionB=${KernelVersionB%%-*}\n"
        "KernelVersionNum=$(( ${KernelVersionA:-0} * 1000 + ${KernelVersionB:-0} ))"
    )

    # 1. init.qcom.early_boot.sh (indented 17 spaces)
    rel_early = "vendor/bin/init.qcom.early_boot.sh"
    pe = ROM / rel_early
    backup_once(pe, rel_early)
    te = pe.read_text(encoding="utf-8")
    if "KernelVersionNum" not in te:
        assert ver_parse_old.replace("\n", "\n                 ") in te, "early_boot version parse not found"
        te = te.replace(
            ver_parse_old.replace("\n", "\n                 "),
            ver_parse_new.replace("\n", "\n                 "),
            1,
        )
        te = te.replace(
            "[ $KernelVersionA -ge 4 ] && [ $KernelVersionB -ge 14 ]",
            "[ $KernelVersionNum -ge 4014 ]",
        )
        pe.write_text(te, encoding="utf-8")
    res["early_boot_fixed"] = "KernelVersionNum" in pe.read_text(encoding="utf-8")

    # 2. init.qcom.post_boot.sh
    rel_post = "vendor/bin/init.qcom.post_boot.sh"
    pp = ROM / rel_post
    backup_once(pp, rel_post)
    tp = pp.read_text(encoding="utf-8")
    if "KernelVersionNum" not in tp:
        assert ver_parse_old in tp, "post_boot version parse not found"
        tp = tp.replace(ver_parse_old, ver_parse_new, 1)
        # Also initialize KernelVersionNum at top before helper functions in case any caller precedes L809
        top_anchor = "function 8953_sched_dcvs_eas()"
        assert top_anchor in tp, "post_boot top anchor not found"
        tp = tp.replace(top_anchor, ver_parse_new + "\n\n" + top_anchor, 1)
        replacements = [
            ("[ $KernelVersionA -ge 4 ] && [ $KernelVersionB -ge 19 ]", "[ $KernelVersionNum -ge 4019 ]"),
            ("[ $KernelVersionA -ge 4 ] && [ $KernelVersionB -ge 14 ]", "[ $KernelVersionNum -ge 4014 ]"),
            ("[ $KernelVersionA -ge 4 ] && [ $KernelVersionB -ge 9 ]", "[ $KernelVersionNum -ge 4009 ]"),
            ("[ $KernelVersionA -ge 4 ] && [ $KernelVersionB -le 14 ]", "[ $KernelVersionNum -ge 4000 ] && [ $KernelVersionNum -le 4014 ]"),
            ("[ $KernelVersionA -le 4 ] && [ $KernelVersionB -le 9 ]", "[ $KernelVersionNum -le 4009 ]"),
        ]
        for old_s, new_s in replacements:
            tp = tp.replace(old_s, new_s)

        # Universal ZRAM comp_algorithm selection (lz4 -> zstd -> kernel default lzo)
        old_zram = (
            "    if [ -f /sys/block/zram0/comp_algorithm ]; then\n"
            "        echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null\n"
            "    fi"
        )
        new_zram = (
            "    if [ -f /sys/block/zram0/comp_algorithm ]; then\n"
            "        zram_algos=`cat /sys/block/zram0/comp_algorithm 2>/dev/null`\n"
            "        case \" $zram_algos \" in\n"
            "            *\" lz4 \"*) echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null ;;\n"
            "            *\" zstd \"*) echo zstd > /sys/block/zram0/comp_algorithm 2>/dev/null ;;\n"
            "        esac\n"
            "    fi"
        )
        assert old_zram in tp, "zram comp_algorithm block not found"
        tp = tp.replace(old_zram, new_zram, 1)
        pp.write_text(tp, encoding="utf-8")
    final_tp = pp.read_text(encoding="utf-8")
    assert "$KernelVersionB -ge" not in final_tp and "$KernelVersionB -le" not in final_tp
    res["post_boot_fixed"] = True
    return res


def patch_hyper_bpfloader() -> dict:
    rel = "system_ext/etc/init/hyper_bpfloader.rc"
    p = ROM / rel
    backup_once(p, rel)
    txt = p.read_text(encoding="utf-8")
    old_line = "    reboot_on_failure reboot,hyper-bpfloader-failed\n"
    if old_line in txt:
        txt = txt.replace(old_line, "    # KiProject: keep optional on non-Xiaomi custom kernels\n", 1)
        p.write_text(txt, encoding="utf-8")
    return {"reboot_on_failure_removed": old_line not in p.read_text(encoding="utf-8")}


def rewrite_fstab_ext4(text: str) -> str:
    out_lines = []
    for line in text.splitlines():
        cols = line.split()
        if len(cols) >= 3 and cols[0] in LOGICAL_PARTS and cols[2] == "erofs":
            # Drop redundant erofs entry; keep ext4 entry right below it
            continue
        if len(cols) >= 3 and cols[0] == "mi_ext" and cols[2] == "erofs":
            continue
        if len(cols) >= 4 and cols[0] == "/mnt/vendor/mi_ext" and cols[1] == "/mi_ext" and cols[2] == "erofs":
            line = line.replace("\terofs\t", "\text4\t").replace(" erofs ", " ext4 ", 1)
            line = re.sub(r"\berofs\b", "ext4", line, count=1)
        out_lines.append(line)
    return "\n".join(out_lines) + "\n"


def patch_fstab_and_vendor_boot() -> dict:
    rel_fstab = "vendor/etc/fstab.qcom"
    fp = ROM / rel_fstab
    backup_once(fp, rel_fstab)
    new_fstab = rewrite_fstab_ext4(fp.read_text(encoding="utf-8"))
    # Sanity check all 6 partitions remain as ext4
    for part in (*LOGICAL_PARTS, "mi_ext"):
        assert re.search(rf"(?m)^{part}\s+\S+\s+ext4\s+", new_fstab), f"Missing ext4 fstab row for {part}"
    assert "\terofs\t" not in new_fstab and " erofs " not in new_fstab, "Remaining erofs line in fstab.qcom"
    fp.write_text(new_fstab, encoding="utf-8")

    # Update vendor_ramdisk.gz + rebuild output/vendor_boot.img preserving dtb and header fields
    vrd = ROOT / "port" / "vendor_ramdisk.gz"
    vboot = OUT / "vendor_boot.img"
    backup_once(vrd, "vendor_ramdisk.gz")
    backup_once(vboot, "vendor_boot.img")

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        unpacked = td_p / "vboot_unpacked"
        args_raw = subprocess.check_output(
            ["unpack_bootimg", "--boot_img", str(vboot), "--out", str(unpacked), "--format", "mkbootimg", "-0"]
        )
        args = [x.decode() for x in args_raw.rstrip(b"\0").split(b"\0")]

        rd_extract = td_p / "rd"
        rd_extract.mkdir()
        subprocess.run(["cpio", "-idmu", "--quiet"], cwd=rd_extract, input=gzip.decompress(vboot_rd := (unpacked / "vendor_ramdisk").read_bytes()), check=True)
        (rd_extract / "first_stage_ramdisk" / "fstab.qcom").write_text(new_fstab, encoding="utf-8")

        files_list = sorted(str(p.relative_to(rd_extract)) for p in rd_extract.rglob("*"))
        cpio_bytes = subprocess.check_output(
            ["cpio", "-o", "-H", "newc", "--quiet", "-R", "0:0"],
            cwd=rd_extract,
            input=("\n".join(files_list) + "\n").encode(),
        )
        new_rd_gz = td_p / "vendor_ramdisk.gz"
        with new_rd_gz.open("wb") as f:
            with gzip.GzipFile(fileobj=f, mode="wb", mtime=0) as gz:
                gz.write(cpio_bytes)
        shutil.copy2(new_rd_gz, vrd)

        # Replace --vendor_ramdisk path in mkbootimg args
        idx = args.index("--vendor_ramdisk")
        args[idx + 1] = str(new_rd_gz)
        new_vboot = td_p / "vendor_boot.img"
        subprocess.run(["mkbootimg", *args, "--vendor_boot", str(new_vboot)], check=True)
        shutil.copy2(new_vboot, vboot)

    return {"fstab_ext4_only": True, "vendor_boot_size": vboot.stat().st_size}


def clean_boot_cmdline() -> dict:
    boot = OUT / "boot.img"
    backup_once(boot, "boot.img")
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        unpacked = td_p / "boot_unpacked"
        args_raw = subprocess.check_output(
            ["unpack_bootimg", "--boot_img", str(boot), "--out", str(unpacked), "--format", "mkbootimg", "-0"]
        )
        args = [x.decode() for x in args_raw.rstrip(b"\0").split(b"\0")]
        idx = args.index("--cmdline")
        tokens = [t for t in args[idx + 1].split() if not t.startswith("e404_args=")]
        args[idx + 1] = " ".join(tokens)
        p_idx = args.index("--os_patch_level")
        args[p_idx + 1] = "2127-12"
        new_boot = td_p / "boot.img"
        subprocess.run(["mkbootimg", *args, "-o", str(new_boot)], check=True)
        shutil.copy2(new_boot, boot)
    return {"cmdline": " ".join(tokens), "os_patch_level": "2127-12", "boot_size": boot.stat().st_size}


def remove_xml_elements(xml_path: Path, tag: str, attr: str, banned: set[str]) -> int:
    if not xml_path.exists():
        return 0
    txt = xml_path.read_text(encoding="utf-8")
    root = ET.fromstring(txt)
    removed = 0
    for elem in list(root):
        if elem.tag == tag and elem.attrib.get(attr) in banned:
            root.remove(elem)
            removed += 1
    if removed:
        ET.indent(root, space="    ")
        xml_path.write_text('<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n", encoding="utf-8")
    return removed


def slim_for_ext4() -> dict:
    removed_bytes = 0
    items = []

    # 1. Unused SM8350..SM8850 Hexagon HTP blobs (munch SM8250 uses V66 Dsp only)
    for f in sorted((ROM / "system_ext/lib64/litert").glob("*V[678][0-9]*")):
        if "V66" not in f.name:
            rel = f.relative_to(ROM).as_posix()
            b = move_to_debloat_once(rel)
            if b:
                removed_bytes += b
                items.append(rel)

    # 2. AVF/pKVM virt.apex MUST stay because SystemServiceRegistry.<clinit> invokes
    #    VirtualizationFrameworkInitializer.registerServiceWrappers() unconditionally.
    virt_rel = "system/system/apex/com.android.virt.apex"
    virt_bak = DEBLOAT / virt_rel
    virt_dst = ROM / virt_rel
    if virt_bak.exists() and not virt_dst.exists():
        virt_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(virt_bak), str(virt_dst))

    # 3. Prebuilt oat under product/* and system_ext/{app,priv-app} (keep framework oat for fast boot)
    for base_rel in [
        "product/app", "product/priv-app", "product/framework", "product/prebuilts",
        "system_ext/app", "system_ext/priv-app",
    ]:
        base = ROM / base_rel
        if not base.exists():
            continue
        for oat_dir in sorted(base.rglob("oat")):
            if oat_dir.is_dir():
                rel = oat_dir.relative_to(ROM).as_posix()
                b = move_to_debloat_once(rel)
                if b:
                    removed_bytes += b
                    items.append(rel)

    # 4. Play-Store-available optional Google packages + clean XML references
    google_dirs = [
        "product/app/SpeechServicesByGoogle",
        "product/app/talkback",
        "product/app/SwitchAccess",
        "product/priv-app/Wellbeing",
        "product/priv-app/FamilyLinkParentalControls",
    ]
    for gd in google_dirs:
        b = move_to_debloat_once(gd)
        if b:
            removed_bytes += b
            items.append(gd)

    banned_pkgs = {
        "com.google.android.tts",
        "com.google.android.marvin.talkback",
        "com.google.android.accessibility.switchaccess",
        "com.android.switchaccess",
        "com.google.android.apps.wellbeing",
        "com.google.android.gms.supervision",
    }
    backup_once(ROM / "product/etc/default-permissions/default-permissions-google.xml", "product/etc/default-permissions/default-permissions-google.xml")
    backup_once(ROM / "product/etc/permissions/privapp-permissions-gms-international-product.xml", "product/etc/permissions/privapp-permissions-gms-international-product.xml")
    backup_once(ROM / "product/etc/displayconfig/resolution_switch_process_list_backup.xml", "product/etc/displayconfig/resolution_switch_process_list_backup.xml")

    remove_xml_elements(ROM / "product/etc/default-permissions/default-permissions-google.xml", "exception", "package", banned_pkgs)
    remove_xml_elements(ROM / "product/etc/permissions/privapp-permissions-gms-international-product.xml", "privapp-permissions", "package", banned_pkgs)

    res_xml = ROM / "product/etc/displayconfig/resolution_switch_process_list_backup.xml"
    if res_xml.exists():
        lines = [l for l in res_xml.read_text(encoding="utf-8").splitlines() if "com.google.android.marvin.talkback" not in l]
        res_xml.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # 5. Non-munch QRD/MTP display calibration XMLs (keep munch l11r 38_08_0a)
    for f in sorted((ROM / "vendor/etc").glob("qdcm_calib_data_*")):
        if f.name != "qdcm_calib_data_xiaomi_38_08_0a_cmd_mode_dsc_dsi_panel.xml":
            rel = f.relative_to(ROM).as_posix()
            b = move_to_debloat_once(rel)
            if b:
                removed_bytes += b
                items.append(rel)

    return {"removed_mib": round(removed_bytes / (1024 * 1024), 2), "removed_count": len(items)}


def _lp(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b


def _chunk_digests(data: bytes) -> list[bytes]:
    chunk = 1024 * 1024
    return [
        hashlib.sha256(b"\xa5" + struct.pack("<I", min(chunk, len(data) - off)) + data[off : off + chunk]).digest()
        for off in range(0, len(data), chunk)
    ]


def _sign_apex_v2_v3(unsigned_zip: Path, signed_zip: Path, key_pem: Path, cert_der: Path, pub_der: Path) -> None:
    cert_bytes = cert_der.read_bytes()
    pub_bytes = pub_der.read_bytes()
    raw = unsigned_zip.read_bytes()
    eocd_off = raw.rfind(b"\x50\x4b\x05\x06")
    cd_size, cd_off = struct.unpack_from("<II", raw, eocd_off + 12)
    sec1, sec3, sec4 = raw[:cd_off], raw[cd_off:eocd_off], raw[eocd_off:]
    all_chunks = _chunk_digests(sec1) + _chunk_digests(sec3) + _chunk_digests(sec4)
    top_digest = hashlib.sha256(b"\x5a" + struct.pack("<I", len(all_chunks)) + b"".join(all_chunks)).digest()
    digests_seq = _lp(_lp(struct.pack("<I", 0x0103) + _lp(top_digest)))
    certs_seq = _lp(_lp(cert_bytes))

    with tempfile.TemporaryDirectory() as td:
        def make_sig(signed_data: bytes) -> bytes:
            sd_p = Path(td) / "sd.bin"
            sig_p = Path(td) / "sig.bin"
            sd_p.write_bytes(signed_data)
            subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key_pem), "-out", str(sig_p), str(sd_p)], check=True)
            return sig_p.read_bytes()

        sd_v2 = digests_seq + certs_seq + _lp(b"")
        sigs_v2 = _lp(_lp(struct.pack("<I", 0x0103) + _lp(make_sig(sd_v2))))
        v2_val = _lp(_lp(_lp(sd_v2) + sigs_v2 + _lp(pub_bytes)))

        sdk_bounds = struct.pack("<II", 24, 0x7FFFFFFF)
        sd_v3 = digests_seq + certs_seq + sdk_bounds + _lp(b"")
        sigs_v3 = _lp(_lp(struct.pack("<I", 0x0103) + _lp(make_sig(sd_v3))))
        v3_val = _lp(_lp(_lp(sd_v3) + sdk_bounds + sigs_v3 + _lp(pub_bytes)))

    pairs = (
        struct.pack("<QI", 4 + len(v2_val), 0x7109871A) + v2_val
        + struct.pack("<QI", 4 + len(v3_val), 0xF05368C0) + v3_val
    )
    # Pad signing block with Verity padding ID 0x42726577 so Central Directory stays 4KB-aligned
    unpadded = 8 + len(pairs) + 8 + 16
    rem = (cd_off + unpadded) % 4096
    pad_total = (4096 - rem) % 4096
    if 0 < pad_total < 12:
        pad_total += 4096
    if pad_total >= 12:
        pairs += struct.pack("<QI", pad_total - 8, 0x42726577) + b"\x00" * (pad_total - 12)
    body_len = len(pairs) + 8 + 16
    sig_block = struct.pack("<Q", body_len) + pairs + struct.pack("<Q", body_len) + b"APK Sig Block 42"
    new_eocd = bytearray(sec4)
    struct.pack_into("<I", new_eocd, 16, cd_off + len(sig_block))
    signed_zip.write_bytes(sec1 + sig_block + sec3 + new_eocd)


def convert_erofs_apexes_to_ext4() -> dict:
    """Convert any EROFS apex_payload.img inside preinstalled .apex archives to EXT4."""
    extract_erofs = ROM.parent.parent.parent / "RomTools/tool/bin/extract.erofs"
    keys_dir = ROOT / "keys/apex"
    keys_dir.mkdir(parents=True, exist_ok=True)
    converted = {}

    for apex_path in sorted(ROM.rglob("*.apex")):
        with zipfile.ZipFile(apex_path, "r") as zf:
            if "apex_payload.img" not in zf.namelist():
                continue
            with zf.open("apex_payload.img") as pf:
                hdr = pf.read(2048)
            is_erofs = hdr[1024:1028] == b"\xe2\xe1\xf5\xe0"
            is_ext4 = hdr[1080:1082] == b"\x53\xef"
            if is_ext4 or not is_erofs:
                continue

        rel = apex_path.relative_to(ROM).as_posix()
        backup_once(apex_path, rel)
        apex_key = apex_path.stem.removesuffix(".prodvic")
        # Prefer avb footer prop apex.key from apex_manifest name via avbtool info_image
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src_dir = td_p / "src"
            src_dir.mkdir()
            src_payload = src_dir / "apex_payload.img"
            with zipfile.ZipFile(apex_path, "r") as zf:
                src_payload.write_bytes(zf.read("apex_payload.img"))
            info_out = subprocess.check_output(["avbtool", "info_image", "--image", str(src_payload)], text=True)
            m = re.search(r"Prop:\s+apex\.key\s*->\s*'([^']+)'", info_out)
            if m:
                apex_key = m.group(1)

            subprocess.run([str(extract_erofs), "-s", "-i", str(src_payload), "-o", str(td_p / "ex"), "-x"], check=True, stdout=subprocess.DEVNULL)
            ex_root = td_p / "ex/apex_payload"
            fc = td_p / "ex/config/apex_payload_file_contexts"
            fs_cfg = td_p / "ex/config/apex_payload_fs_config"
            raw_bytes = sum(f.stat().st_size for f in ex_root.rglob("*") if f.is_file() and not f.is_symlink())
            init_bytes = ((max(raw_bytes + 24 * 1024 * 1024, int(raw_bytes * 1.45)) + 4095) // 4096) * 4096
            ext4_payload = td_p / "apex_payload.img"
            subprocess.run(["truncate", "-s", str(init_bytes), str(ext4_payload)], check=True)
            subprocess.run([
                "mke2fs", "-t", "ext4", "-b", "4096", "-L", "apex_payload",
                "-O", "^has_journal,^resize_inode,^metadata_csum_seed,^orphan_file,ext_attr,dir_index,sparse_super",
                "-m", "0", "-F", str(ext4_payload),
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run([
                "e2fsdroid", "-e", "-S", str(fc), "-C", str(fs_cfg), "-a", "/apex_payload",
                "-f", str(ex_root), str(ext4_payload),
            ], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(["resize2fs", "-M", str(ext4_payload)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["fsck.ext4", "-fn", str(ext4_payload)], check=True, stdout=subprocess.DEVNULL)

            key_pem = keys_dir / f"{apex_key}.pem"
            cert_der = keys_dir / f"{apex_key}.x509.der"
            pub_der = keys_dir / f"{apex_key}.pub.der"
            avb_pub = keys_dir / f"{apex_key}.avbpubkey"
            if not key_pem.exists():
                subprocess.run(["openssl", "genrsa", "-out", str(key_pem), "4096"], check=True, stderr=subprocess.DEVNULL)
                subprocess.run([
                    "openssl", "req", "-x509", "-key", str(key_pem), "-out", str(cert_der),
                    "-outform", "DER", "-days", "10000", "-subj", f"/CN={apex_key}",
                ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                subprocess.run(["openssl", "pkey", "-in", str(key_pem), "-pubout", "-outform", "DER", "-out", str(pub_der)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                subprocess.run(["avbtool", "extract_public_key", "--key", str(key_pem), "--output", str(avb_pub)], check=True)

            subprocess.run([
                "avbtool", "add_hashtree_footer", "--hash_algorithm", "sha256",
                "--do_not_generate_fec", "--prop", f"apex.key:{apex_key}",
                "--algorithm", "SHA256_RSA4096", "--key", str(key_pem),
                "--image", str(ext4_payload),
            ], check=True)

            unsigned_apex = td_p / "unsigned.apex"
            with zipfile.ZipFile(apex_path, "r") as zin, zipfile.ZipFile(unsigned_apex, "w") as zout:
                for info in zin.infolist():
                    n = info.filename
                    if n.startswith("META-INF/") or n == "stamp-cert-sha256":
                        continue
                    data = ext4_payload.read_bytes() if n == "apex_payload.img" else (avb_pub.read_bytes() if n == "apex_pubkey" else zin.read(n))
                    ni = zipfile.ZipInfo(n, date_time=info.date_time)
                    ni.compress_type = info.compress_type
                    ni.external_attr = info.external_attr
                    if info.compress_type == zipfile.ZIP_STORED:
                        data_start = zout.fp.tell() + 30 + len(n.encode("utf-8"))
                        rem = data_start % 4096
                        if rem:
                            pad = 4096 - rem
                            if pad < 4:
                                pad += 4096
                            ni.extra = struct.pack("<HH", 0xD935, pad - 4) + b"\x00" * (pad - 4)
                    zout.writestr(ni, data, compress_type=info.compress_type)

            signed_apex = td_p / "signed.apex"
            _sign_apex_v2_v3(unsigned_apex, signed_apex, key_pem, cert_der, pub_der)
            shutil.copy2(signed_apex, apex_path)
            converted[rel] = {
                "apex_key": apex_key,
                "old_payload_bytes": src_payload.stat().st_size,
                "new_payload_bytes": ext4_payload.stat().st_size,
                "new_apex_bytes": apex_path.stat().st_size,
            }
    return converted


def main() -> None:
    report = {
        "product_props": patch_product_props(),
        "qcom_scripts": patch_qcom_version_checks(),
        "hyper_bpfloader": patch_hyper_bpfloader(),
        "fstab_vendor_boot": patch_fstab_and_vendor_boot(),
        "boot_cmdline": clean_boot_cmdline(),
        "ext4_slimming": slim_for_ext4(),
        "apex_ext4": convert_erofs_apexes_to_ext4(),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
