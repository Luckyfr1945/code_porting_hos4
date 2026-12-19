#!/usr/bin/env python3
"""Fix Android 17 libmediadrm.so hanging forever on AIDL IDrmFactory/clearkey on HIDL-only vendors (munch).

On munch (Android 11 vendor, HIDL DRM 1.3 only), Android 17's libmediadrm.so calls
DrmUtils::makeDrmFactoriesAidl() / makeDrmFactoriesAidlForUuid() -> AServiceManager_waitForService()
for android.hardware.drm.IDrmFactory/clearkey, which deadlocks forever because no AIDL DRM HAL exists.
As a result, DrmHal never falls back to DrmHalHidl, hanging MediaDrm.isCryptoSchemeSupported()
(breaking Canva's Castle.io auth setup, DRM Info, Netflix, etc.).

Patch both AIDL factory builders to return an empty std::vector immediately so DrmHal/CryptoHal
fall back cleanly to DrmHalHidl/CryptoHalHidl (android.hardware.drm@1.3).
"""
import re
from pathlib import Path
import shutil
import struct
import subprocess
import sys


def resolve_sym_addrs(elf_path: Path, sym_substr: str) -> tuple[int, int]:
    """Resolve (file_offset, vaddr) via nm -DC + readelf -lW."""
    nm_out = subprocess.check_output(["nm", "-DC", str(elf_path)], text=True)
    matches = []
    for line in nm_out.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[1] in ("T", "t") and sym_substr in parts[2]:
            matches.append((int(parts[0], 16), parts[2]))
    if len(matches) != 1:
        raise RuntimeError(f"Expected 1 match for {sym_substr!r} in {elf_path}, got {matches}")
    vaddr = matches[0][0] & ~1  # clear Thumb LSB if present

    ph_out = subprocess.check_output(["readelf", "-lW", str(elf_path)], text=True)
    for line in ph_out.splitlines():
        if line.strip().startswith("LOAD"):
            # Type Offset VirtAddr PhysAddr FileSiz MemSiz Flg Align
            toks = line.split()
            p_offset = int(toks[1], 16)
            p_vaddr = int(toks[2], 16)
            p_filesz = int(toks[4], 16)
            if p_vaddr <= vaddr < p_vaddr + p_filesz:
                return vaddr - p_vaddr + p_offset, vaddr
    raise RuntimeError(f"Could not map vaddr 0x{vaddr:x} to LOAD segment in {elf_path}")

ROOT = Path("/home/kiki/port-rom/work")
ROM = ROOT / "port/ROM"
BACKUP = ROOT / "backups/mediadrm-hidl-fix-20261123"
BACKUP.mkdir(parents=True, exist_ok=True)

LIB64 = ROM / "system/system/lib64/libmediadrm.so"
LIB32 = ROM / "system/system/lib/libmediadrm.so"

# AArch64:
#   bti c                 -> d503245f
#   stp xzr, xzr, [x8]    -> a9007d1f
#   str xzr, [x8, #0x10]  -> f900091f
#   ret                   -> d65f03c0
PATCH64 = struct.pack("<4I", 0xD503245F, 0xA9007D1F, 0xF900091F, 0xD65F03C0)
EXPECTED64_PROLOGUE = struct.pack("<I", 0xD503233F)  # paciasp

# Thumb-2 (AAPCS32, r0 = sret pointer to std::vector{begin, end, cap}):
#   movs r1, #0           -> 2100
#   str  r1, [r0, #0]     -> 6001
#   str  r1, [r0, #4]     -> 6041
#   str  r1, [r0, #8]     -> 6081
#   bx   lr               -> 4770
PATCH32 = struct.pack("<5H", 0x2100, 0x6001, 0x6041, 0x6081, 0x4770)
EXPECTED32_A = bytes.fromhex("2de9f041")  # push.w {r4, r5, r6, r7, r8, lr}
EXPECTED32_B = bytes.fromhex("2de9f04f")  # push.w {r4..r11, lr}


def backup_once(src: Path, name: str):
    dst = BACKUP / name
    if not dst.exists():
        shutil.copy2(src, dst)
        print(f"Backed up {src} -> {dst}")


def patch_file(path: Path, patches: list[tuple[int, bytes, bytes, str]]):
    data = bytearray(path.read_bytes())
    for off, expected, repl, label in patches:
        cur = bytes(data[off : off + len(repl)])
        if cur == repl:
            print(f"[SKIP] {path.name} {label} @ 0x{off:x} already patched")
            continue
        if not cur.startswith(expected):
            raise RuntimeError(
                f"Unexpected bytes at {path.name} {label} @ 0x{off:x}: "
                f"got {cur[:len(expected)].hex()}, expected {expected.hex()}"
            )
        data[off : off + len(repl)] = repl
        print(f"[PATCH] {path.name} {label} @ 0x{off:x} ({len(repl)} bytes)")
    path.write_bytes(data)


def main():
    backup_once(LIB64, "lib64_libmediadrm.so")
    backup_once(LIB32, "lib32_libmediadrm.so")

    off64_a, va64_a = resolve_sym_addrs(LIB64, "DrmUtils::makeDrmFactoriesAidl()")
    off64_b, va64_b = resolve_sym_addrs(LIB64, "DrmUtils::makeDrmFactoriesAidlForUuid(")
    off32_a, va32_a = resolve_sym_addrs(LIB32, "DrmUtils::makeDrmFactoriesAidl()")
    off32_b, va32_b = resolve_sym_addrs(LIB32, "DrmUtils::makeDrmFactoriesAidlForUuid(")

    patch_file(
        LIB64,
        [
            (off64_a, EXPECTED64_PROLOGUE, PATCH64, "makeDrmFactoriesAidl"),
            (off64_b, EXPECTED64_PROLOGUE, PATCH64, "makeDrmFactoriesAidlForUuid"),
        ],
    )
    patch_file(
        LIB32,
        [
            (off32_a, EXPECTED32_A, PATCH32, "makeDrmFactoriesAidl"),
            (off32_b, EXPECTED32_B, PATCH32, "makeDrmFactoriesAidlForUuid"),
        ],
    )

    print("\n=== VERIFY 64-BIT DISASSEMBLY ===")
    subprocess.run(
        ["llvm-objdump", "-d", "--demangle", f"--start-address=0x{va64_a:x}", f"--stop-address=0x{va64_a + 16:x}", str(LIB64)],
        check=True,
    )
    subprocess.run(
        ["llvm-objdump", "-d", "--demangle", f"--start-address=0x{va64_b:x}", f"--stop-address=0x{va64_b + 16:x}", str(LIB64)],
        check=True,
    )

    print("\n=== VERIFY 32-BIT DISASSEMBLY (THUMB) ===")
    subprocess.run(
        [
            "llvm-objdump",
            "-d",
            "--demangle",
            "--triple=thumbv7a-linux-androideabi",
            f"--start-address=0x{va32_a:x}",
            f"--stop-address=0x{va32_a + 10:x}",
            str(LIB32),
        ],
        check=True,
    )
    subprocess.run(
        [
            "llvm-objdump",
            "-d",
            "--demangle",
            "--triple=thumbv7a-linux-androideabi",
            f"--start-address=0x{va32_b:x}",
            f"--stop-address=0x{va32_b + 10:x}",
            str(LIB32),
        ],
        check=True,
    )


if __name__ == "__main__":
    main()
