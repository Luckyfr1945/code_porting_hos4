#!/usr/bin/env python3
"""Return ANC's model-load error when DNNError escapes model initialization.

The stock ARM64 ANC library already handles a false return from LoadModel.
Catch DNNError around that virtual call and use the same cleanup and return
path. Leave successful loads and the other exception handlers intact.
"""

import hashlib
import struct
from pathlib import Path


LIBRARY = Path(__file__).resolve().parents[1] / "port/ROM/vendor/lib64/libanc_dc_base.so"
ORIGINAL = "144a70e4a2c1ca4fcc72e43b9ec2c644bbf37bbd22f630ba4f800497afbb565c"
PATCHED = "798924ab3464bfdfd0f8c178770a088a2ade189e41a1ee9f46b8bafdc2866809"

# File offsets equal virtual addresses in the two affected PT_LOAD segments.
MODEL_LOAD = 0x5122B0
VIRTUAL_LOAD_CALL = 0x5124E4 - MODEL_LOAD
ORIGINAL_LSDA = 0xB4328
FDE_LSDA_POINTER = 0x49DFD9
LSDA_IN_PADDING = 0x50C000
DNN_ERROR_TYPEINFO = 0x1CB63A0
LANDING_PAD = 0x1C81C00
BEGIN_CATCH = 0x1C31A48
END_CATCH = 0x1C31ADC
MODEL_LOAD_FAILED = 0x5126B0


def read_uleb(data, offset):
    value = shift = 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7


def uleb(value):
    encoded = bytearray()
    while value >= 0x80:
        encoded.append((value & 0x7F) | 0x80)
        value >>= 7
    encoded.append(value)
    return encoded


def branch(pc, target, *, link=False):
    delta = target - pc
    assert delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27)
    return (0x94000000 if link else 0x14000000) | ((delta >> 2) & 0x3FFFFFF)


def make_lsda(data):
    # The original call-site entries have only cleanup actions.
    assert data[ORIGINAL_LSDA:ORIGINAL_LSDA + 3] == b"\xff\xff\x01"
    length, offset = read_uleb(data, ORIGINAL_LSDA + 3)
    end = offset + length
    call_sites = bytearray()

    def add_site(start, size, landing, action):
        for value in (start, size, landing, action):
            call_sites.extend(uleb(value))

    found = False
    while offset < end:
        start, offset = read_uleb(data, offset)
        size, offset = read_uleb(data, offset)
        landing, offset = read_uleb(data, offset)
        action, offset = read_uleb(data, offset)
        if start == VIRTUAL_LOAD_CALL:
            assert size == 12 and action == 0 and landing == 0x5128B8 - MODEL_LOAD
            add_site(start, 4, LANDING_PAD - MODEL_LOAD, 1)
            add_site(start + 4, size - 4, landing, action)
            found = True
        else:
            add_site(start, size, landing, action)
    assert found and offset == end

    # One action selects type table entry 1. The entry is signed, PC-relative.
    table = b"\x01" + uleb(len(call_sites)) + call_sites + b"\x01\x00"
    header = b"\xff\x1c" + uleb(len(table) + 8)
    type_entry = LSDA_IN_PADDING + len(header) + len(table)
    return header + table + struct.pack("<q", DNN_ERROR_TYPEINFO - type_entry)


def install(data, start, payload, program_header, segment_start):
    end = start + len(payload)
    assert not any(data[start:end])
    data[start:end] = payload
    size = end - segment_start
    # Extend p_filesz and p_memsz into padding before the next segment.
    struct.pack_into("<QQ", data, 0x40 + 56 * program_header + 32, size, size)


def patch(data):
    assert hashlib.sha256(data).hexdigest() == ORIGINAL
    result = bytearray(data)
    lsda = make_lsda(data)
    install(result, LSDA_IN_PADDING, lsda, 1, 0)
    struct.pack_into("<q", result, FDE_LSDA_POINTER, LSDA_IN_PADDING - FDE_LSDA_POINTER)

    # The unwinder restores the original LoadModel frame before entering here.
    # The stock error path releases both the model's scoped state and its lock.
    landing = struct.pack(
        "<III",
        branch(LANDING_PAD, BEGIN_CATCH, link=True),
        branch(LANDING_PAD + 4, END_CATCH, link=True),
        branch(LANDING_PAD + 8, MODEL_LOAD_FAILED),
    )
    install(result, LANDING_PAD, landing, 2, 0x510000)
    assert hashlib.sha256(result).hexdigest() == PATCHED
    return result


def main():
    data = LIBRARY.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest == PATCHED:
        print("Camera depth model error handling already applied")
        return
    if digest != ORIGINAL:
        raise SystemExit(f"Unexpected library revision: {digest}")
    patched = patch(data)
    staged = LIBRARY.with_suffix(".so.new")
    staged.write_bytes(patched)
    staged.chmod(LIBRARY.stat().st_mode & 0o777)
    staged.replace(LIBRARY)
    print(f"Patched {LIBRARY.name}: {PATCHED}")


if __name__ == "__main__":
    main()
