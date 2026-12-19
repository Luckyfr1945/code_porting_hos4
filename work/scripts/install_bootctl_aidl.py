#!/usr/bin/env python3
"""Install native Android 17 AIDL QTI BootControl HAL into HyperOS 4 vendor/system_ext.

Replaces stock HIDL android.hardware.boot@1.1 (rejected by Android 17 vold / libboot_control_client)
with Infinity-X's QTI AIDL IBootControl/default service and isolated private-SONAME runtime
libs (libbasq.so / libc+q.so / android.hardware.boot-V1-ndk.so) so VNDK v30 HALs stay untouched.
"""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

WORK = Path(__file__).resolve().parents[1]
ROM = WORK / "port" / "ROM"
BACKUP = WORK / "backups" / "bootctl-aidl-20261121"
SRC_PATCHED = WORK / "tmp_inf" / "patched"
SRC_EXTRACTED = WORK / "tmp_inf" / "extracted"

BACKUP_TARGETS = [
    "vendor/bin/hw/android.hardware.boot@1.1-service",
    "vendor/etc/init/android.hardware.boot@1.1-service.rc",
    "vendor/etc/vintf/manifest/android.hardware.boot@1.1.xml",
    "vendor/etc/selinux/vendor_file_contexts",
    "config/vendor_file_contexts",
    "config/vendor_fs_config",
    "system_ext/etc/selinux/system_ext_sepolicy.cil",
]

SEPOLICY_BLOCK = """\
; BEGIN_KIPROJECT_BOOTCTL_AIDL
(allow hal_bootctl_default gsi_metadata_file_type (dir (search)))
(allow hal_bootctl_default metadata_file (dir (search)))
(allow hal_bootctl_default gsi_public_metadata_file (file (ioctl read getattr lock map open watch watch_reads)))
(allow hal_bootctl_default kmsg_device (chr_file (open write)))
(allow hal_bootctl_default vendor_uefi_block_device (blk_file (getattr)))
; END_KIPROJECT_BOOTCTL_AIDL"""

VENDOR_FC_LINE = "/(vendor|system/vendor)/bin/hw/android\\.hardware\\.boot-service\\.qti      u:object_r:hal_bootctl_default_exec:s0"

CONFIG_FC_ADDITIONS = [
    "/vendor_a/bin/hw/android\\.hardware\\.boot-service\\.qti u:object_r:hal_bootctl_default_exec:s0",
    "/vendor_a/etc/init/android\\.hardware\\.boot-service\\.qti\\.rc u:object_r:vendor_configs_file:s0",
    "/vendor_a/etc/vintf/manifest/boot-service\\.qti\\.xml u:object_r:vendor_configs_file:s0",
    "/vendor_a/lib64/android\\.hardware\\.boot-V1-ndk\\.so u:object_r:vendor_file:s0",
    "/vendor_a/lib64/libbasq\\.so u:object_r:vendor_file:s0",
    "/vendor_a/lib64/libc\\+q\\.so u:object_r:vendor_file:s0",
]

CONFIG_FS_ADDITIONS = [
    "vendor_a/bin/hw/android.hardware.boot-service.qti 0 2000 0755",
    "vendor_a/etc/init/android.hardware.boot-service.qti.rc 0 0 0644",
    "vendor_a/etc/vintf/manifest/boot-service.qti.xml 0 0 0644",
    "vendor_a/lib64/android.hardware.boot-V1-ndk.so 0 0 0644",
    "vendor_a/lib64/libbasq.so 0 0 0644",
    "vendor_a/lib64/libc+q.so 0 0 0644",
]


def backup_originals() -> None:
    """Back up files once before first modification."""
    BACKUP.mkdir(parents=True, exist_ok=True)
    for rel in BACKUP_TARGETS:
        src = ROM / rel
        dst = BACKUP / rel
        if src.exists() and not dst.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)


def append_unique_lines(path: Path, lines: list[str]) -> None:
    """Append lines to path only if not already present."""
    existing = path.read_text().splitlines()
    existing_set = set(existing)
    to_add = [line for line in lines if line not in existing_set]
    if to_add:
        path.write_text("\n".join(existing + to_add) + "\n")


def main() -> None:
    for req in [
        SRC_PATCHED / "android.hardware.boot-service.qti",
        SRC_PATCHED / "android.hardware.boot-V1-ndk.so",
        SRC_PATCHED / "libbasq.so",
        SRC_PATCHED / "libc+q.so",
        SRC_EXTRACTED / "android.hardware.boot-service.qti.rc",
        SRC_EXTRACTED / "boot-service.qti.xml",
    ]:
        if not req.is_file():
            raise FileNotFoundError(f"Missing staged input: {req}")

    backup_originals()

    # 1. Remove old HIDL @1.1 service, init rc, and vintf manifest.
    for old_rel in [
        "vendor/bin/hw/android.hardware.boot@1.1-service",
        "vendor/etc/init/android.hardware.boot@1.1-service.rc",
        "vendor/etc/vintf/manifest/android.hardware.boot@1.1.xml",
    ]:
        old_p = ROM / old_rel
        if old_p.exists():
            old_p.unlink()

    # 2. Install AIDL service, isolated runtime libs, rc, and vintf manifest.
    copies = [
        (SRC_PATCHED / "android.hardware.boot-service.qti", ROM / "vendor/bin/hw/android.hardware.boot-service.qti", 0o755),
        (SRC_PATCHED / "android.hardware.boot-V1-ndk.so", ROM / "vendor/lib64/android.hardware.boot-V1-ndk.so", 0o644),
        (SRC_PATCHED / "libbasq.so", ROM / "vendor/lib64/libbasq.so", 0o644),
        (SRC_PATCHED / "libc+q.so", ROM / "vendor/lib64/libc+q.so", 0o644),
        (SRC_EXTRACTED / "android.hardware.boot-service.qti.rc", ROM / "vendor/etc/init/android.hardware.boot-service.qti.rc", 0o644),
        (SRC_EXTRACTED / "boot-service.qti.xml", ROM / "vendor/etc/vintf/manifest/boot-service.qti.xml", 0o644),
    ]
    for src, dst, mode in copies:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        os.chmod(dst, mode)

    # 3. Update runtime vendor_file_contexts idempotently.
    vfc_path = ROM / "vendor/etc/selinux/vendor_file_contexts"
    vfc_text = vfc_path.read_text()
    if VENDOR_FC_LINE not in vfc_text:
        target = "/(vendor|system/vendor)/bin/hw/android\\.hardware\\.boot@1\\.[0-9]+-service      u:object_r:hal_bootctl_default_exec:s0"
        if target not in vfc_text:
            raise RuntimeError("Could not find anchor in vendor_file_contexts")
        vfc_path.write_text(vfc_text.replace(target, f"{VENDOR_FC_LINE}\n{target}", 1))

    # 4. Update EROFS build config metadata (drop stale @1.1 entries, ensure AIDL entries exist).
    cfg_fc = ROM / "config/vendor_file_contexts"
    fc_lines = [l for l in cfg_fc.read_text().splitlines() if "android\\.hardware\\.boot@1\\.1" not in l]
    cfg_fc.write_text("\n".join(fc_lines) + "\n")
    append_unique_lines(cfg_fc, CONFIG_FC_ADDITIONS)

    cfg_fs = ROM / "config/vendor_fs_config"
    fs_lines = [l for l in cfg_fs.read_text().splitlines() if "android.hardware.boot@1.1" not in l]
    cfg_fs.write_text("\n".join(fs_lines) + "\n")
    append_unique_lines(cfg_fs, CONFIG_FS_ADDITIONS)

    # 5. Update system_ext_sepolicy.cil with AIDL BootControl allowances idempotently.
    sepol = ROM / "system_ext/etc/selinux/system_ext_sepolicy.cil"
    sepol_text = sepol.read_text()
    sepol_text = re.sub(r"\n*; BEGIN_KIPROJECT_BOOTCTL_AIDL.*?; END_KIPROJECT_BOOTCTL_AIDL\s*", "", sepol_text, flags=re.S)
    sepol.write_text(sepol_text.rstrip() + "\n\n" + SEPOLICY_BLOCK + "\n")

    print("Installed AIDL IBootControl HAL cleanly into work/port/ROM.")


if __name__ == "__main__":
    main()
