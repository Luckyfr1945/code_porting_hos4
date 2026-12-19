#!/usr/bin/env python3
"""Fix MiaNodeJiiGANCapBokeh::DeInit() use-after-free in vendor/lib64/libmialgoengine.so.

Reorders DeInit() so wa::Depth (~Depth() joins its async loader thread) and
wa::Refocus are destroyed BEFORE freeing the model/calibration buffers
([x19,#0xa00], [x19,#0x9f8], [x19,#0x9d0], [x19,#0x9e0]).
"""
from __future__ import annotations

import struct
import subprocess
from pathlib import Path

SO = Path("/home/kiki/port-rom/work/port/ROM/vendor/lib64/libmialgoengine.so")
OBJDUMP = "/usr/bin/llvm-objdump"

START_VA = 0x6D474
END_VA = 0x6D4EC  # exclusive; 30 instructions = 120 bytes

ORIG_BLOCK_A = [
    0xF9450260, 0xB4000060, 0x940076B1, 0xF905027F,  # free(0xa00)
    0xF944FE60, 0xB4000060, 0x940076AD, 0xF904FE7F,  # free(0x9f8)
    0xF944EA60, 0xB4000060, 0x940076A9, 0xF904EA7F,  # free(0x9d0)
    0xF944F260, 0xB4000060, 0x940076A5, 0xF904F27F,  # free(0x9e0)
]
ORIG_BLOCK_B = [
    0xF944DE74, 0xB40000D4, 0xAA1403E0, 0x94007B38, 0xAA1403E0, 0x94007552, 0xF904DE7F,  # delete mDepth
    0xF944E274, 0xB40000D4, 0xAA1403E0, 0x94007B35, 0xAA1403E0, 0x9400754B, 0xF904E27F,  # delete mRefocus
]
ORIG_INSNS = ORIG_BLOCK_A + ORIG_BLOCK_B

PLT_DEPTH_DTOR = 0x8C1A0
PLT_REFOCUS_DTOR = 0x8C1B0
PLT_ZDLPV = 0x8AA10
PLT_FREE = 0x8AF40


def enc_bl(pc: int, target: int) -> int:
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 27) <= diff < (1 << 27)
    return 0x94000000 | ((diff >> 2) & 0x3FFFFFF)


NEW_INSNS = [
    # Block B first at 0x6d474..0x6d4ab
    0xF944DE74, 0xB40000D4, 0xAA1403E0, enc_bl(0x6D480, PLT_DEPTH_DTOR),
    0xAA1403E0, enc_bl(0x6D488, PLT_ZDLPV), 0xF904DE7F,
    0xF944E274, 0xB40000D4, 0xAA1403E0, enc_bl(0x6D49C, PLT_REFOCUS_DTOR),
    0xAA1403E0, enc_bl(0x6D4A4, PLT_ZDLPV), 0xF904E27F,
    # Block A second at 0x6d4ac..0x6d4eb
    0xF9450260, 0xB4000060, enc_bl(0x6D4B4, PLT_FREE), 0xF905027F,
    0xF944FE60, 0xB4000060, enc_bl(0x6D4C4, PLT_FREE), 0xF904FE7F,
    0xF944EA60, 0xB4000060, enc_bl(0x6D4D4, PLT_FREE), 0xF904EA7F,
    0xF944F260, 0xB4000060, enc_bl(0x6D4E4, PLT_FREE), 0xF904F27F,
]


def text_va_to_file_off(raw: bytes, va: int) -> int:
    assert raw[:4] == b"\x7fELF" and raw[4] == 2 and raw[5] == 1, "Not ELF64 LE"
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    str_hdr_off = e_shoff + e_shstrndx * e_shentsize
    shstr_off, shstr_size = struct.unpack_from("<QQ", raw, str_hdr_off + 24)
    shstr = raw[shstr_off : shstr_off + shstr_size]
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _, _, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", raw, off)
        name = shstr[sh_name : shstr.find(b"\x00", sh_name)].decode("ascii", "replace")
        if name == ".text":
            assert sh_addr <= va and (va - sh_addr) + (END_VA - START_VA) <= sh_size
            return sh_offset + (va - sh_addr)
    raise AssertionError(".text section not found")


def main() -> None:
    raw = bytearray(SO.read_bytes())
    file_off = text_va_to_file_off(raw, START_VA)
    nbytes = len(ORIG_INSNS) * 4
    assert len(NEW_INSNS) == len(ORIG_INSNS) == 30
    cur = list(struct.unpack_from(f"<{len(ORIG_INSNS)}I", raw, file_off))
    if cur == NEW_INSNS:
        print(f"Already patched at file offset 0x{file_off:x} (VA 0x{START_VA:x})")
    else:
        assert cur == ORIG_INSNS, f"Unexpected instructions at 0x{START_VA:x}: {[hex(x) for x in cur]}"
        struct.pack_into(f"<{len(NEW_INSNS)}I", raw, file_off, *NEW_INSNS)
        SO.write_bytes(raw)
        print(f"Patched {nbytes} bytes at file offset 0x{file_off:x} (VA 0x{START_VA:x}..0x{END_VA:x})")

    dis = subprocess.check_output(
        [OBJDUMP, "-d", "--demangle", "--start-address=0x6d470", "--stop-address=0x6d4f4", str(SO)],
        text=True,
    )
    print(dis)
    assert "_ZN2wa5DepthD1Ev@plt" in dis and "_ZN2wa7RefocusD1Ev@plt" in dis
    assert dis.count("free@plt") == 4 and dis.count("_ZdlPv@plt") == 2
    assert dis.index("_ZN2wa5DepthD1Ev@plt") < dis.index("free@plt")


if __name__ == "__main__":
    main()
