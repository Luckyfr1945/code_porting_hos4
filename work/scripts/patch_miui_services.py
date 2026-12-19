"""Patch miui-services.jar to fix side-fingerprint screen-off blank display bug."""
from pathlib import Path
import hashlib
import shutil
import struct
import zipfile
import zlib

JAR_PATH = Path("/home/kiki/port-rom/work/port/ROM/system_ext/framework/miui-services.jar")
OAT_DIR = Path("/home/kiki/port-rom/work/port/ROM/system_ext/framework/oat/arm64")

PATCHES = [
    # FingerprintServiceStubImpl.handleAcquiredInfo: suppress client.onAcquired(100, 0) & (101, 0)
    (0x372A26, bytes.fromhex("6e30175da90b"), bytes.fromhex("000000000000")),
    (0x372A64, bytes.fromhex("6e30175dc90b"), bytes.fromhex("000000000000")),
    # PowerFingerprintServiceStubImpl.isDefaultPressUnlock: default to 0 (touch unlock)
    (0x376214, bytes.fromhex("1a00b55e"), bytes.fromhex("12000f00")),
]


def patch_dex(data: bytes) -> bytes:
    buf = bytearray(data)
    for offset, expected, replacement in PATCHES:
        actual = bytes(buf[offset : offset + len(expected)])
        if actual != expected:
            raise ValueError(
                f"Unexpected bytes at 0x{offset:x}: got {actual.hex()}, expected {expected.hex()}"
            )
        buf[offset : offset + len(replacement)] = replacement

    # Recompute DEX SHA-1 signature (bytes 12..32) and Adler32 checksum (bytes 8..12)
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    buf[8:12] = struct.pack("<I", zlib.adler32(buf[12:]) & 0xFFFFFFFF)
    return bytes(buf)


def main() -> None:
    backup = JAR_PATH.with_suffix(".jar.orig")
    if not backup.exists():
        shutil.copy2(JAR_PATH, backup)

    tmp_jar = JAR_PATH.with_suffix(".jar.tmp")
    with zipfile.ZipFile(backup, "r") as zin, zipfile.ZipFile(tmp_jar, "w") as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            if info.filename == "classes.dex":
                raw = patch_dex(raw)
            new_info = zipfile.ZipInfo(info.filename, date_time=(2009, 1, 1, 0, 0, 0))
            new_info.compress_type = info.compress_type
            new_info.external_attr = info.external_attr
            zout.writestr(new_info, raw)

    tmp_jar.replace(JAR_PATH)
    backup.unlink()

    # Remove stale precompiled oat/vdex/art & fsv_meta for miui-services so ART loads patched classes.dex
    fsv_meta = JAR_PATH.with_name("miui-services.jar.fsv_meta")
    if fsv_meta.exists():
        fsv_meta.unlink()
    if OAT_DIR.exists():
        for p in OAT_DIR.glob("miui-services.*"):
            p.unlink()
            print("Removed stale", p.name)
    print("Patched", JAR_PATH)


if __name__ == "__main__":
    main()
