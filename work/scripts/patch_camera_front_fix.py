#!/usr/bin/env python3
"""2026-12-19: Fix front camera 3:4 Portrait green glitch + non-3:4 blue tint on munch.

Root cause (device YUV dumps + logcat):
1. IMX596 front camera native 3:4 sizes (5184x3904, 2592x1952) have ratio 1.32787 (diff 0.00546
   from 4/3). MiuiCamera's PictureSizeMg (LF1/n3;->a) rejects them under the tight high-accuracy
   threshold LF1/n3;.c and drops down to 1600x1200 (2MP, ratio exact 1.33333).
   - In Front Portrait (171, ALGO_UP_SINGLE_BOKEH), HAL writes 1440x1080 (stride 1472, scanline
     1088) into the 1600x1200 buffer -> 50% neon green + vertical stripes.
   - In Front Photo 3:4, 1600x1200 comes out as NV21, whereas all native binned aspect ratios
     (16:9 2592x1458, 1:1 1952x1952, Full 2592x1168) come out as NV12.
2. Prior patch_mia_front_nv21.py swapped UV unconditionally in MiaNodeGPU::flipImage to fix
   1600x1200, which turned every other aspect ratio (already NV12) smurf blue.

Fix:
- LF1/n3;->a: use 0.02f high-accuracy tolerance so 3:4 picks 5184x3904 / 2592x1952 (never 1600x1200).
- libmialgoengine.so: revert MiaNodeGPU::flipImage UV swap back to plain copy (NV12 passthrough).
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import sys
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from patch_camera_capture_zoom import repack

WORK = Path(__file__).resolve().parents[1]
ROM_APK = WORK / "port/ROM/product/priv-app/MiuiCamera/MiuiCamera.apk"
ROM_LIB = WORK / "port/ROM/vendor/lib64/libmialgoengine.so"

# LF1/n3;->a code_off=0x4b35d8, units 0055..0058 (offset 0x4b3692):
#   sget v13, LF1/n3;.c; cmpl-float v12, v13, v12  ->  const v13, 0.02f; const/4 v12, 1
DEX_NAME = "classes.dex"
DEX_OFF = 0x4b35d8 + 16 + 0x55 * 2
DEX_OLD = bytes.fromhex("600da1162d0c0d0c")
DEX_NEW = bytes.fromhex("140d0ad7a33c121c")

# Revert patch_mia_front_nv21.py in MiaNodeGPU::flipImage
LIB_CUR = (b"src[(srcCoord.y * inStride) + (srcCoord.x * 2) + 1 + inUVOffset];\n"
           b"       dst[(dstCoord.y * outStride) + (dstCoord.x * 2) + 1 + outUVOffset] = \n"
           b"           src[(srcCoord.y * inStride) + (srcCoord.x * 2) + inUVOffset];")
LIB_ORIG = (b"src[(srcCoord.y * inStride) + (srcCoord.x * 2) + inUVOffset];\n"
            b"       dst[(dstCoord.y * outStride) + (dstCoord.x * 2) + 1 + outUVOffset] = \n"
            b"           src[(srcCoord.y * inStride) + (srcCoord.x * 2) + 1 + inUVOffset];")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def patch_dex(data: bytes) -> bytes:
    assert data[DEX_OFF:DEX_OFF + 8] == DEX_OLD, data[DEX_OFF:DEX_OFF + 8].hex()
    buf = bytearray(data)
    buf[DEX_OFF:DEX_OFF + 8] = DEX_NEW
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    struct.pack_into("<I", buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)
    out = bytes(buf)
    assert out[DEX_OFF:DEX_OFF + 8] == DEX_NEW
    return out


def patch_lib(data: bytes) -> bytes:
    assert data.count(LIB_CUR) == 1, f"expected 1 swapped flipImage block, got {data.count(LIB_CUR)}"
    out = data.replace(LIB_CUR, LIB_ORIG, 1)
    assert len(out) == len(data) and out.count(LIB_ORIG) == 1
    return out


def main() -> None:
    install = "--install" in sys.argv[1:]
    out_dir = WORK / "fixes/camera-front-20261219"
    out_dir.mkdir(parents=True, exist_ok=True)
    cand_apk = out_dir / "MiuiCamera.apk"
    cand_lib = out_dir / "libmialgoengine.so"

    with zipfile.ZipFile(ROM_APK) as z:
        patched_dex = patch_dex(z.read(DEX_NAME))
    repack(ROM_APK, cand_apk, DEX_NAME, patched_dex)

    patched_lib = patch_lib(ROM_LIB.read_bytes())
    cand_lib.write_bytes(patched_lib)

    print(f"APK: {sha256(ROM_APK)[:16]} -> {sha256(cand_apk)[:16]}")
    print(f"LIB: {sha256(ROM_LIB)[:16]} -> {sha256(cand_lib)[:16]}")
    if install:
        shutil.copy2(cand_apk, ROM_APK)
        shutil.copy2(cand_lib, ROM_LIB)
        oat = ROM_APK.parent / "oat"
        if oat.exists():
            shutil.rmtree(oat)
        print("INSTALLED into work/port/ROM")


if __name__ == "__main__":
    main()
