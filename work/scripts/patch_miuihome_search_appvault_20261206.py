#!/usr/bin/env python3
"""Patch search and the App Vault widget picker in POCO F4 RustLauncherMod v1.4.

Preserve the libapp.so APK data
offset required by libkashidock.so.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import struct
import zipfile
import zlib

WORK = Path("/home/kiki/port-rom/work")
MIUIHOME_APK = WORK / "port/ROM/product/priv-app/MiuiHome/MiuiHome.apk"
ORIG_BACKUP = WORK / "backups/miuihome-rust14-orig-20261206/MiuiHome.apk"

EXPECTED_DATA_OFF = 0x1AEC000
TARGET_ENTRY = "lib/arm64-v8a/libapp.so"
PATCHES = [
    # Let each support callback complete with its existing Future and stack
    # frame. Apply the phone's supported styles only at the two consumers
    # after the original await. The first checks unboxed IDs; the menu loop
    # checks Dart Smis. Both blocks go back to existing return or loop paths
    # without any new Dart calls or stack changes.
    (0x19FCE34, 0x910082D0, 0x14092653, "b 0x1c46780"),
    (0x1B62574, 0x910082D0, 0x14039093, "b 0x1c467c0"),
    (0x1C46780, 0x00000000, 0x910082D0, "add x16, x22, #0x20"),
    (0x1C46784, 0x00000000, 0x6B10001F, "cmp w0, w16"),
    (0x1C46788, 0x00000000, 0x54000140, "b.eq 0x1c467b0"),
    (0x1C4678C, 0x00000000, 0xF85F03A3, "ldur x3, [x29, #-0x10]"),
    (0x1C46790, 0x00000000, 0xF100087F, "cmp x3, #2"),
    (0x1C46794, 0x00000000, 0x540000E0, "b.eq 0x1c467b0"),
    (0x1C46798, 0x00000000, 0xF100047F, "cmp x3, #1"),
    (0x1C4679C, 0x00000000, 0x540000A0, "b.eq 0x1c467b0"),
    (0x1C467A0, 0x00000000, 0xF100107F, "cmp x3, #4"),
    (0x1C467A4, 0x00000000, 0x54000060, "b.eq 0x1c467b0"),
    (0x1C467A8, 0x00000000, 0x17F6D9A8, "b 0x19fce48"),
    (0x1C467AC, 0x00000000, 0xD503201F, "nop"),
    (0x1C467B0, 0x00000000, 0x17F6D9A4, "b 0x19fce40"),
    # Hide legacy Standard (Smi 2) from the advertised style list.
    (0x1C467C0, 0x00000000, 0xF85E03A4, "ldur x4, [x29, #-0x20]"),
    (0x1C467C4, 0x00000000, 0xB840B084, "ldur w4, [x4, #0xb]"),
    (0x1C467C8, 0x00000000, 0x7100089F, "cmp w4, #2"),
    (0x1C467CC, 0x00000000, 0x54000100, "b.eq 0x1c467ec"),
    (0x1C467D0, 0x00000000, 0x910082D0, "add x16, x22, #0x20"),
    (0x1C467D4, 0x00000000, 0x6B10001F, "cmp w0, w16"),
    (0x1C467D8, 0x00000000, 0x540000C0, "b.eq 0x1c467f0"),
    (0x1C467DC, 0x00000000, 0x7100109F, "cmp w4, #4"),
    (0x1C467E0, 0x00000000, 0x54000080, "b.eq 0x1c467f0"),
    (0x1C467E4, 0x00000000, 0x7100209F, "cmp w4, #8"),
    (0x1C467E8, 0x00000000, 0x54000040, "b.eq 0x1c467f0"),
    (0x1C467EC, 0x00000000, 0x17FC6F82, "b 0x1b625f4"),
    (0x1C467F0, 0x00000000, 0x17FC6F64, "b 0x1b62580"),

    # Show saved Standard selections as Google (Smi 8) in the picker.
    (0x1B62068, 0xAA0003E5, 0x140396A6, "b 0x1c47b00"),
    (0x1C47B00, 0x00000000, 0x7100081F, "cmp w0, #2"),
    (0x1C47B04, 0x00000000, 0xD2800105, "mov x5, #8"),
    (0x1C47B08, 0x00000000, 0x9A8000A5, "csel x5, x5, x0, eq"),
    (0x1C47B0C, 0x00000000, 0x17FC6958, "b 0x1b6206c"),

    # Keep the user's chosen style during refresh and transient provider
    # loss. Compact is the default when there is no saved style. Standard
    # and Google use the existing Google widget renderer and binding path.
    (0x1BB0F98, 0x97FD2252, 0x14000004, "b 0x1bb0fa8"),
    (0x0AD7BBC, 0xD2800040, 0xD2800080, "mov x0, #4"),
    (0x19EDDEC, 0xD2800040, 0xD2800080, "mov x0, #4"),
    (0x19ED784, 0x36200681, 0xD503201F, "nop"),
    (0x19ED7A0, 0x540005A1, 0xD503201F, "nop"),
    (0x19ED7B4, 0x37200500, 0xD503201F, "nop"),
    (0x19ED7D4, 0x54000401, 0xD503201F, "nop"),
    (0x19ED7F0, 0x54000321, 0xD503201F, "nop"),
    (0x19ED850, 0x14096478, 0x14000002, "b 0x19ed858"),
    (0x1BAEF84, 0x36200060, 0x14000003, "b 0x1baef90"),
    (0x14B5720, 0xF100101F, 0xF100041F, "cmp x0, #1"),
    (0x14B5724, 0x910082D0, 0xFA441804, "ccmp x0, #4, #4, ne"),
    (0x14B5728, 0x9100C2D1, 0x910082D0, "add x16, x22, #0x20"),
    (0x14B572C, 0x9A910201, 0x9100C2D1, "add x17, x22, #0x30"),
    (0x14B5730, 0xAA0103E0, 0x9A910200, "csel x0, x16, x17, eq"),

    # AppVault V5 is installed as com.miui.personalassistant in product.
    # The picker has its own region checks, independent of sAssistantWidget.
    # Route both the menu and its deep links to App Vault's exported picker.
    # PickerDetailActivity in V5 is internal to App Vault.
    (0x0B81504, 0x144318F7, 0x14000003, "choose App Vault widget compatibility"),
    (0x1B770E0, 0x37200081, 0x14000004, "choose the App Vault package"),
    (0x1B770FC, 0x37200081, 0x14000004, "choose App Vault PickerHomeActivity"),
    (0x1B77118, 0x37200081, 0x14000004, "choose the App Vault deep-link route"),
    (0x1B7712C, 0xF9448C84, 0xF9448884, "send widget deep links to the exported App Vault picker"),
]


def main() -> None:
    assert ORIG_BACKUP.is_file(), f"Missing original backup {ORIG_BACKUP}"
    buf = bytearray(ORIG_BACKUP.read_bytes())

    with zipfile.ZipFile(ORIG_BACKUP, "r") as zf:
        zi = zf.getinfo(TARGET_ENTRY)
        assert zi.compress_type == zipfile.ZIP_STORED
        lfh_off = zi.header_offset
        nlen, elen = struct.unpack_from("<HH", buf, lfh_off + 26)
        data_off = lfh_off + 30 + nlen + elen
        assert data_off == EXPECTED_DATA_OFF, f"Unexpected data_off 0x{data_off:x}"
        data_end = data_off + zi.file_size

    for off, orig, new, desc in PATCHES:
        cur = struct.unpack_from("<I", buf, data_off + off)[0]
        assert cur == orig, f"Unexpected insn at 0x{off:x} ({desc}): 0x{cur:08x} != 0x{orig:08x}"
        struct.pack_into("<I", buf, data_off + off, new)
        print(f"Patched libapp+0x{off:x} ({desc}): 0x{orig:08x} -> 0x{new:08x}")

    new_crc = zlib.crc32(memoryview(buf)[data_off:data_end]) & 0xFFFFFFFF
    # Update Local File Header CRC-32
    struct.pack_into("<I", buf, lfh_off + 14, new_crc)

    # Locate EOCD and update matching Central Directory entry CRC-32
    eocd = buf.rfind(b"\x50\x4b\x05\x06")
    assert eocd >= 0
    cd_sz, cd_off = struct.unpack_from("<II", buf, eocd + 12)
    pos = cd_off
    found_cd = False
    target_b = TARGET_ENTRY.encode("utf-8")
    while pos < cd_off + cd_sz:
        assert buf[pos : pos + 4] == b"PK\x01\x02", f"Bad CD sig at 0x{pos:x}"
        cnlen, celen, cclen = struct.unpack_from("<HHH", buf, pos + 28)
        name = bytes(buf[pos + 46 : pos + 46 + cnlen])
        if name == target_b:
            struct.pack_into("<I", buf, pos + 16, new_crc)
            found_cd = True
            break
        pos += 46 + cnlen + celen + cclen
    assert found_cd, f"CD entry not found for {TARGET_ENTRY}"

    tmp = MIUIHOME_APK.with_suffix(".apk.tmp")
    tmp.write_bytes(buf)
    with zipfile.ZipFile(tmp, "r") as zcheck:
        bad = zcheck.testzip()
        assert bad is None, f"Zip CRC check failed at {bad}"
        zi2 = zcheck.getinfo(TARGET_ENTRY)
        assert zi2.header_offset == lfh_off
    shutil.move(str(tmp), str(MIUIHOME_APK))
    os.chmod(MIUIHOME_APK, 0o644)
    shutil.rmtree(MIUIHOME_APK.parent / "oat", ignore_errors=True)
    fsv = MIUIHOME_APK.with_name(MIUIHOME_APK.name + ".fsv_meta")
    if fsv.exists():
        fsv.unlink()
    os.utime(MIUIHOME_APK.parent, None)
    print(f"Wrote {MIUIHOME_APK} in-place (data_off=0x{data_off:x}, crc=0x{new_crc:08x}, testzip=OK)")


if __name__ == "__main__":
    main()
