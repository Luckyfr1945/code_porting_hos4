#!/usr/bin/env python3
"""2026-11-19: front-camera photos came out blue with MiuiCamera 6.7.000070.0 on munch.

Root cause (device logs + MIA node dumps): munch's HAL fills the front YUV_420_888 snapshot
stream in NV21 (V,U) order. The vendor MIA engine passes it through unchanged and the JPEG is
encoded by the HAL virtual-camera reprocess (camera 6), which reads YUV_420_888 as NV12, so U
and V end up swapped (blue skin). Reprocess only accepts PRIVATE/YUV_420_888 inputs.

Fix: the last node of every front-camera capture graph is MiaNodeGPU, whose OpenCL kernel
`flipImage` always runs (direction 0 = plain copy when mirroring is off) and writes the buffer
that goes to reprocess. Its UV pass copies each (U,V) byte pair; swap the two source bytes so
the node emits NV12. Graphs using MiaNodeGPU (getGraphID): 5 (camera_mode 0x11 front / 0x203),
2 (bokeh 0x11 / 0x303), 10 (0x800a front) - munch's rear cameras use 0x1/0x3 (graphs 3/4).
Same-length in-place edit of the embedded kernel source; the engine builds kernels from source
(clCreateProgramWithSource + clBuildProgram), no binary cache.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path

WORK = Path(__file__).resolve().parents[1]
ROM_LIB = WORK / "port/ROM/vendor/lib64/libmialgoengine.so"
BACKUP = WORK / "backups/camera-zoom-20261119/libmialgoengine.so.orig"
CANDIDATE = WORK / "fixes/camera-zoom-20261119/libmialgoengine.so"
REPORT = WORK / "reports/mia-front-nv21.json"
STOCK_SHA = "d4b1cb94b24f6eb4a04ebdf03c1e1430002490ef4890d798e892b69ae51f8e97"

OLD = (b"src[(srcCoord.y * inStride) + (srcCoord.x * 2) + inUVOffset];\n"
       b"       dst[(dstCoord.y * outStride) + (dstCoord.x * 2) + 1 + outUVOffset] = \n"
       b"           src[(srcCoord.y * inStride) + (srcCoord.x * 2) + 1 + inUVOffset];")
NEW = (b"src[(srcCoord.y * inStride) + (srcCoord.x * 2) + 1 + inUVOffset];\n"
       b"       dst[(dstCoord.y * outStride) + (dstCoord.x * 2) + 1 + outUVOffset] = \n"
       b"           src[(srcCoord.y * inStride) + (srcCoord.x * 2) + inUVOffset];")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> None:
    install = "--install" in sys.argv[1:]
    assert len(OLD) == len(NEW)
    source = BACKUP if BACKUP.exists() else ROM_LIB
    data = source.read_bytes()
    assert sha256(data) == STOCK_SHA, f"unexpected {source}"
    assert data.count(OLD) == 1 and data.count(b"__kernel void flipImage") == 1
    off = data.find(OLD)
    patched = data[:off] + NEW + data[off + len(OLD):]
    assert len(patched) == len(data) and patched.count(NEW) == 1
    diff = [i for i in range(len(data)) if data[i] != patched[i]]
    assert diff and diff[0] >= off and diff[-1] < off + len(OLD)
    CANDIDATE.parent.mkdir(parents=True, exist_ok=True)
    CANDIDATE.write_bytes(patched)
    report = {"source": str(source.relative_to(WORK)), "source_sha256": STOCK_SHA,
              "candidate": str(CANDIDATE.relative_to(WORK)), "candidate_sha256": sha256(patched),
              "kernel": "flipImage (MiaNodeGPU)", "file_offset": hex(off), "bytes_changed": len(diff),
              "change": "UV pass: dst U <- src byte 1, dst V <- src byte 0 (NV21 -> NV12)",
              "installed_in_rom": False}
    if install:
        if not BACKUP.exists():
            BACKUP.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROM_LIB, BACKUP)
        shutil.copy2(CANDIDATE, ROM_LIB)
        report["installed_in_rom"] = True
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
