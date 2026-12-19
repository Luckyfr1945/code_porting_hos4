"""Patch services.jar (classes4.dex) to allow disable_secure_windowx without ro.debuggable."""
from pathlib import Path
import hashlib
import struct
import zipfile
import zlib

SERVICES_JAR = Path("/home/kiki/port-rom/work/port/ROM/system/system/framework/services.jar")
OAT_DIR = Path("/home/kiki/port-rom/work/port/ROM/system/system/framework/oat/arm64")


def fix_dex_checksum(dex: bytearray) -> bytes:
    dex[12:32] = hashlib.sha1(dex[32:]).digest()
    struct.pack_into("<I", dex, 8, zlib.adler32(dex[12:]) & 0xFFFFFFFF)
    return bytes(dex)


def main() -> None:
    tmp_jar = SERVICES_JAR.with_suffix(".jar.tmp")
    with zipfile.ZipFile(SERVICES_JAR, "r") as zin, zipfile.ZipFile(tmp_jar, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == "classes4.dex":
                dex = bytearray(data)
                # 1) NOP ro.debuggable check in WindowManagerService$SettingsObserver.updateDisableSecureWindows
                assert dex[0x23E7AE:0x23E7B4] == bytes.fromhex("390003000e00"), (
                    f"Unexpected bytes at 0x23E7AE: {dex[0x23E7AE:0x23E7B4].hex()}"
                )
                dex[0x23E7AE:0x23E7B4] = b"\x00" * 6

                # 2) Rename disable_secure_windows -> disable_secure_windowx (same length, same sort order)
                old_s = b"disable_secure_windows"
                new_s = b"disable_secure_windowx"
                cnt = dex.count(old_s)
                assert cnt == 1, f"Expected 1 occurrence of disable_secure_windows, got {cnt}"
                pos = dex.index(old_s)
                dex[pos:pos + len(old_s)] = new_s

                data = fix_dex_checksum(dex)
                print(f"Patched classes4.dex (NOP 0x23E7AE + renamed key at {hex(pos)})")

            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, data)

    tmp_jar.replace(SERVICES_JAR)
    # Remove any stale oat/vdex/art for services
    if OAT_DIR.exists():
        for f in OAT_DIR.glob("services.*"):
            f.unlink()
            print("Removed stale oat:", f.name)
    print("Patched:", SERVICES_JAR)


if __name__ == "__main__":
    main()
