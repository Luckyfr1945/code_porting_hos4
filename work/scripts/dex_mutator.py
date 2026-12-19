#!/usr/bin/env python3
"""
Pure-Python Android DEX (v035 / v039) mutator, assembler, and verifier.

Designed for framework.jar / services.jar bytecode injection without host smali/d8:
- Mutates existing DEX files losslessly (adding strings, types, protos, methods,
  patching field/method access flags, replacing/prepending method instructions,
  automatically upgrading const-string -> const-string/jumbo when string_idx >= 65536,
  and preserving ART hiddenapi_class_data).
- Builds valid standalone DEX files (classes5.dex / classes7.dex) from an
  explicit Dalvik assembler model.
"""
from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# LEB128 + MUTF-8 helpers
# ---------------------------------------------------------------------------

def dec_uleb128(buf: bytes, off: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, off
        shift += 7


def dec_sleb128(buf: bytes, off: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            if b & 0x40:
                val -= (1 << shift)
            return val, off


def enc_uleb128(val: int) -> bytes:
    assert val >= 0, f"negative uleb128: {val}"
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def enc_sleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        done = (val == 0 and (b & 0x40) == 0) or (val == -1 and (b & 0x40) != 0)
        if not done:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def enc_uleb128p1(val: int) -> bytes:
    return enc_uleb128(val + 1)


def align4(n: int) -> int:
    return (n + 3) & ~3


def str_to_mutf8_item(s: str) -> bytes:
    """Encode Python str as DEX string_data_item (uleb128 utf16_len + MUTF-8 + NUL)."""
    u16_bytes = s.encode("utf-16-le")
    utf16_len = len(u16_bytes) // 2
    raw = bytearray()
    for i in range(0, len(u16_bytes), 2):
        c = u16_bytes[i] | (u16_bytes[i + 1] << 8)
        if c == 0:
            raw += b"\xc0\x80"
        elif c < 0x80:
            raw.append(c)
        elif c < 0x800:
            raw.append(0xC0 | (c >> 6))
            raw.append(0x80 | (c & 0x3F))
        else:
            raw.append(0xE0 | (c >> 12))
            raw.append(0x80 | ((c >> 6) & 0x3F))
            raw.append(0x80 | (c & 0x3F))
    raw.append(0)
    return enc_uleb128(utf16_len) + bytes(raw)


def mutf8_item_key(item: bytes) -> Tuple[int, ...]:
    """Extract UTF-16 code unit tuple from string_data_item for exact DEX sort order."""
    _, p = dec_uleb128(item, 0)
    end = item.index(0, p)
    units: List[int] = []
    i = p
    while i < end:
        a = item[i]
        if a < 0x80:
            units.append(a)
            i += 1
        elif (a & 0xE0) == 0xC0:
            b = item[i + 1]
            units.append(((a & 0x1F) << 6) | (b & 0x3F))
            i += 2
        elif (a & 0xF0) == 0xE0:
            b = item[i + 1]
            c = item[i + 2]
            units.append(((a & 0x0F) << 12) | ((b & 0x3F) << 6) | (c & 0x3F))
            i += 3
        else:
            # Should not happen in valid DEX MUTF-8, fallback UTF-8
            units.append(a)
            i += 1
    return tuple(units)


def decode_mutf8_item(item: bytes) -> str:
    """Decode string_data_item back to Python str cleanly."""
    u16 = mutf8_item_key(item)
    b = struct.pack(f"<{len(u16)}H", *u16)
    return b.decode("utf-16-le", "surrogatepass")


def proto_shorty(ret_desc: str, param_descs: Tuple[str, ...]) -> str:
    def ch(d: str) -> str:
        return "L" if d[0] in ("L", "[") else d[0]
    return ch(ret_desc) + "".join(ch(p) for p in param_descs)


# ---------------------------------------------------------------------------
# Dalvik opcode table (units count + index kind)
# ---------------------------------------------------------------------------

def _build_opcode_table() -> Dict[int, Tuple[int, str]]:
    """Return opcode -> (code_units, reloc_kind)."""
    t: Dict[int, Tuple[int, str]] = {
        0x00: (1, "none"), 0x01: (1, "none"), 0x02: (2, "none"), 0x03: (3, "none"),
        0x04: (1, "none"), 0x05: (2, "none"), 0x06: (3, "none"),
        0x07: (1, "none"), 0x08: (2, "none"), 0x09: (3, "none"),
        0x0A: (1, "none"), 0x0B: (1, "none"), 0x0C: (1, "none"), 0x0D: (1, "none"),
        0x0E: (1, "none"), 0x0F: (1, "none"), 0x10: (1, "none"), 0x11: (1, "none"),
        0x12: (1, "none"), 0x13: (2, "none"), 0x14: (3, "none"), 0x15: (2, "none"),
        0x16: (2, "none"), 0x17: (3, "none"), 0x18: (5, "none"), 0x19: (2, "none"),
        0x1A: (2, "s16"),
        0x1B: (3, "s32"),
        0x1C: (2, "t16"),
        0x1D: (1, "none"), 0x1E: (1, "none"),
        0x1F: (2, "t16"),
        0x20: (2, "t16"),
        0x21: (1, "none"),
        0x22: (2, "t16"),
        0x23: (2, "t16"),
        0x24: (3, "t16"),
        0x25: (3, "t16"),
        0x26: (3, "rel32"),
        0x27: (1, "none"),
        0x28: (1, "rel8"),
        0x29: (2, "rel16"),
        0x2A: (3, "rel32"),
        0x2B: (3, "rel32"),
        0x2C: (3, "rel32"),
        0xFA: (4, "m16_p16"),
        0xFB: (4, "m16_p16"),
        0xFC: (3, "cs16"),
        0xFD: (3, "cs16"),
        0xFE: (2, "mh16"),
        0xFF: (2, "p16"),
    }
    for op in range(0x2D, 0x32):
        t[op] = (2, "none")
    for op in range(0x32, 0x3E):
        t[op] = (2, "rel16")
    for op in range(0x44, 0x52):
        t[op] = (2, "none")
    for op in range(0x52, 0x6E):
        t[op] = (2, "f16")
    for op in range(0x6E, 0x73):
        t[op] = (3, "m16")
    for op in range(0x74, 0x79):
        t[op] = (3, "m16")
    for op in range(0x7B, 0x90):
        t[op] = (1, "none")
    for op in range(0x90, 0xB0):
        t[op] = (2, "none")
    for op in range(0xB0, 0xD0):
        t[op] = (1, "none")
    for op in range(0xD0, 0xE3):
        t[op] = (2, "none")
    return t


OP_TABLE = _build_opcode_table()


# ---------------------------------------------------------------------------
# CodeItem representation & relocator
# ---------------------------------------------------------------------------

@dataclass
class TryItem:
    start_addr: int
    insn_count: int
    handler_idx: int


@dataclass
class CatchHandler:
    pairs: List[Tuple[int, int]]  # (type_idx, addr)
    catch_all_addr: Optional[int]


@dataclass
class CodeItem:
    registers_size: int
    ins_size: int
    outs_size: int
    debug_info_off: int
    units: List[int]
    tries: List[TryItem] = field(default_factory=list)
    handlers: List[CatchHandler] = field(default_factory=list)

    def clone(self) -> "CodeItem":
        return CodeItem(
            self.registers_size,
            self.ins_size,
            self.outs_size,
            self.debug_info_off,
            list(self.units),
            [TryItem(t.start_addr, t.insn_count, t.handler_idx) for t in self.tries],
            [CatchHandler(list(h.pairs), h.catch_all_addr) for h in self.handlers],
        )


def _parse_code_item_clean(buf: bytes, off: int) -> CodeItem:
    regs, ins, outs, tries_sz, dbg_off, insns_sz = struct.unpack_from("<HHHHII", buf, off)
    p = off + 16
    units = list(struct.unpack_from(f"<{insns_sz}H", buf, p))
    p += insns_sz * 2
    tries: List[TryItem] = []
    handlers: List[CatchHandler] = []
    if tries_sz:
        if insns_sz & 1:
            p += 2
        raw_tries = []
        for _ in range(tries_sz):
            sa, ic, ho = struct.unpack_from("<IHH", buf, p)
            p += 8
            raw_tries.append((sa, ic, ho))
        handler_base = p
        list_sz, p = dec_uleb128(buf, p)
        off_to_hidx: Dict[int, int] = {}
        for hidx in range(list_sz):
            off_to_hidx[p - handler_base] = hidx
            sz, p = dec_sleb128(buf, p)
            pairs: List[Tuple[int, int]] = []
            for _ in range(abs(sz)):
                ti, p = dec_uleb128(buf, p)
                addr, p = dec_uleb128(buf, p)
                pairs.append((ti, addr))
            catch_all: Optional[int] = None
            if sz <= 0:
                catch_all, p = dec_uleb128(buf, p)
            handlers.append(CatchHandler(pairs, catch_all))
        for sa, ic, ho in raw_tries:
            tries.append(TryItem(sa, ic, off_to_hidx[ho]))
    return CodeItem(regs, ins, outs, dbg_off, units, tries, handlers)


def _decode_insns(units: List[int]) -> List[Tuple[int, str, List[int]]]:
    """Split insns code units into [(orig_u, kind, raw_units)]."""
    out: List[Tuple[int, str, List[int]]] = []
    i = 0
    n = len(units)
    while i < n:
        w0 = units[i]
        if w0 == 0x0100:
            sz = 4 + units[i + 1] * 2
            out.append((i, "packed_switch_data", units[i : i + sz]))
            i += sz
            continue
        if w0 == 0x0200:
            sz = 2 + units[i + 1] * 4
            out.append((i, "sparse_switch_data", units[i : i + sz]))
            i += sz
            continue
        if w0 == 0x0300:
            ew = units[i + 1]
            cnt = units[i + 2] | (units[i + 3] << 16)
            sz = 4 + (cnt * ew + 1) // 2
            out.append((i, "array_data", units[i : i + sz]))
            i += sz
            continue
        op = w0 & 0xFF
        ulen, kind = OP_TABLE[op]
        out.append((i, kind, units[i : i + ulen]))
        i += ulen
    assert i == n, f"Instruction decode overrun: {i} != {n}"
    return out


def _remap_insn(
    kind: str,
    raw: List[int],
    str_map: List[int],
    type_map: List[int],
    proto_map: List[int],
    fld_map: List[int],
    mth_map: List[int],
) -> Tuple[str, List[int], bool]:
    """Remap all pool indices inside one decoded instruction, promoting 0x1a->0x1b if needed."""
    r = list(raw)
    promoted = False
    if kind == "s16":
        ns = str_map[r[1]]
        if ns >= 65536:
            hi = (r[0] >> 8) & 0xFF
            r = [(hi << 8) | 0x1B, ns & 0xFFFF, ns >> 16]
            kind = "s32"
            promoted = True
        else:
            r[1] = ns
    elif kind == "s32":
        old_s = r[1] | (r[2] << 16)
        ns = str_map[old_s]
        r[1], r[2] = ns & 0xFFFF, ns >> 16
    elif kind == "t16":
        nt = type_map[r[1]]
        assert nt < 65536
        r[1] = nt
    elif kind == "f16":
        nf = fld_map[r[1]]
        assert nf < 65536
        r[1] = nf
    elif kind == "m16":
        nm = mth_map[r[1]]
        assert nm < 65536
        r[1] = nm
    elif kind == "m16_p16":
        nm = mth_map[r[1]]
        np = proto_map[r[3]]
        assert nm < 65536 and np < 65536
        r[1], r[3] = nm, np
    elif kind == "p16":
        np = proto_map[r[1]]
        assert np < 65536
        r[1] = np
    return kind, r, promoted


def remap_and_relocate_code(
    ci: CodeItem,
    str_map: List[int],
    type_map: List[int],
    proto_map: List[int],
    fld_map: List[int],
    mth_map: List[int],
    extra_prepend: Optional[List[int]] = None,
    replace_prefix_units: int = 0,
    at_u: int = 0,
    drop_debug_on_edit: bool = True,
) -> CodeItem:
    """
    Remap all indices inside a CodeItem, optionally insert/replace instructions
    at `at_u` (remapping pre-sort IDs inside `extra_prepend`), and promote any
    0x1a const-string >= 65536 to 0x1b const-string/jumbo with full branch &
    try/catch relocation.
    """
    orig_insns = _decode_insns(ci.units)
    n_orig = len(ci.units)

    remapped: List[Tuple[int, str, List[int]]] = []
    # Map payload orig_u -> orig_31t_u so switch targets can re-base properly
    payload_owner: Dict[int, int] = {}
    need_reloc = bool(extra_prepend) or replace_prefix_units > 0

    for orig_u, kind, raw in orig_insns:
        kind, r, promoted = _remap_insn(kind, raw, str_map, type_map, proto_map, fld_map, mth_map)
        if promoted:
            need_reloc = True
        if kind == "rel32" and (r[0] & 0xFF) in (0x2B, 0x2C, 0x26):
            rel = struct.unpack("<i", struct.pack("<HH", r[1], r[2]))[0]
            payload_owner[orig_u + rel] = orig_u
        remapped.append((orig_u, kind, r))

    new_tries = [TryItem(t.start_addr, t.insn_count, t.handler_idx) for t in ci.tries]
    new_handlers = [
        CatchHandler([(type_map[ti], addr) for ti, addr in h.pairs], h.catch_all_addr)
        for h in ci.handlers
    ]

    if not need_reloc:
        out_units: List[int] = []
        for _, _, r in remapped:
            out_units.extend(r)
        return CodeItem(
            ci.registers_size,
            ci.ins_size,
            ci.outs_size,
            ci.debug_info_off,
            out_units,
            new_tries,
            new_handlers,
        )

    # Remap inserted instructions as well (they hold pre-sort ensure_* IDs)
    pref_remapped: List[Tuple[int, str, List[int]]] = []
    n_pref = len(extra_prepend) if extra_prepend else 0
    if extra_prepend:
        for pu, pk, praw in _decode_insns(extra_prepend):
            pk, pr, _ = _remap_insn(pk, praw, str_map, type_map, proto_map, fld_map, mth_map)
            pref_remapped.append((pu, pk, pr))

    # Build combined stream: (orig_u_tag, origin ['orig'|'pref'], base_u, kind, r)
    kept: List[Tuple[Optional[int], str, int, str, List[int]]] = []
    inserted = False
    for orig_u, kind, r in remapped:
        if orig_u == at_u and pref_remapped and not inserted:
            inserted = True
            first = True
            for pu, pk, pr in pref_remapped:
                kept.append((at_u if first else None, "pref", pu, pk, pr))
                first = False
        if at_u <= orig_u < at_u + replace_prefix_units:
            continue
        # Only track orig_u on original instruction if nothing was inserted right at at_u,
        # otherwise at_u already maps to the inserted block start.
        kept.append((None if (orig_u == at_u and pref_remapped) else orig_u, "orig", orig_u, kind, r))
    if pref_remapped and not inserted and at_u == n_orig:
        first = True
        for pu, pk, pr in pref_remapped:
            kept.append((n_orig if first else None, "pref", pu, pk, pr))
            first = False

    # Fixpoint layout loop (handles switch payload 4-byte alignment, promoted s32 & goto sizing)
    u_map: Dict[int, int] = {}
    for orig_u, _, _ in remapped:
        if orig_u < at_u:
            u_map[orig_u] = orig_u
        elif orig_u <= at_u + replace_prefix_units:
            u_map[orig_u] = at_u + n_pref if (orig_u > at_u) else at_u
        else:
            u_map[orig_u] = orig_u + n_pref - replace_prefix_units
    u_map[n_orig] = n_orig + n_pref - replace_prefix_units

    p_map: Dict[int, int] = {pu: at_u + pu for pu, _, _ in pref_remapped}
    p_map[n_pref] = at_u + n_pref

    final_units: List[int] = []
    for _ in range(8):
        cur_u = 0
        next_u_map: Dict[int, int] = {}
        next_p_map: Dict[int, int] = {}
        new_units: List[int] = []
        in_pref = False
        for tag_u, origin, base_u, kind, r in kept:
            if in_pref and origin != "pref":
                next_p_map[n_pref] = cur_u
                in_pref = False
            if kind in ("packed_switch_data", "sparse_switch_data", "array_data") and (cur_u & 1):
                new_units.append(0x0000)
                cur_u += 1
            if tag_u is not None:
                next_u_map[tag_u] = cur_u
            if origin == "pref":
                in_pref = True
                next_p_map[base_u] = cur_u
            tgt_map = u_map if origin == "orig" else p_map
            op = r[0] & 0xFF
            if kind == "rel8":
                rel = struct.unpack("<b", bytes([(r[0] >> 8) & 0xFF]))[0]
                d = tgt_map[base_u + rel] - cur_u
                if -128 <= d <= 127:
                    nr = [op | ((d & 0xFF) << 8)]
                elif -32768 <= d <= 32767:
                    nr = [0x0029, d & 0xFFFF]
                else:
                    lo, hi = struct.unpack("<HH", struct.pack("<i", d))
                    nr = [0x002A, lo, hi]
            elif kind == "rel16":
                rel = struct.unpack("<h", struct.pack("<H", r[1]))[0]
                d = tgt_map[base_u + rel] - cur_u
                assert -32768 <= d <= 32767, f"rel16 overflow {d}"
                nr = [r[0], d & 0xFFFF]
            elif kind == "rel32":
                rel = struct.unpack("<i", struct.pack("<HH", r[1], r[2]))[0]
                d = tgt_map[base_u + rel] - cur_u
                lo, hi = struct.unpack("<HH", struct.pack("<i", d))
                nr = [r[0], lo, hi]
            elif origin == "orig" and kind == "packed_switch_data":
                cnt = r[1]
                base_orig = payload_owner[base_u]
                base_new = u_map[base_orig]
                nr = list(r[:4])
                for j in range(cnt):
                    old_rel = struct.unpack("<i", struct.pack("<HH", r[4 + 2*j], r[5 + 2*j]))[0]
                    new_rel = u_map[base_orig + old_rel] - base_new
                    lo, hi = struct.unpack("<HH", struct.pack("<i", new_rel))
                    nr.extend((lo, hi))
            elif origin == "orig" and kind == "sparse_switch_data":
                cnt = r[1]
                base_orig = payload_owner[base_u]
                base_new = u_map[base_orig]
                nr = list(r[:2 + 2*cnt])
                pos = 2 + 2*cnt
                for j in range(cnt):
                    old_rel = struct.unpack("<i", struct.pack("<HH", r[pos + 2*j], r[pos + 2*j + 1]))[0]
                    new_rel = u_map[base_orig + old_rel] - base_new
                    lo, hi = struct.unpack("<HH", struct.pack("<i", new_rel))
                    nr.extend((lo, hi))
            else:
                nr = r
            new_units.extend(nr)
            cur_u += len(nr)

        if in_pref:
            next_p_map[n_pref] = cur_u
        next_u_map[n_orig] = cur_u
        if 0 not in next_u_map:
            next_u_map[0] = 0
        if next_u_map == u_map and next_p_map == p_map and new_units == final_units:
            break
        u_map = next_u_map
        p_map = next_p_map
        final_units = new_units

    # Map tries & catch handlers
    reloc_tries: List[TryItem] = []
    for t in new_tries:
        ns = u_map[t.start_addr]
        ne = u_map[t.start_addr + t.insn_count]
        reloc_tries.append(TryItem(ns, ne - ns, t.handler_idx))
    reloc_handlers: List[CatchHandler] = []
    for h in new_handlers:
        np = [(ti, u_map[addr]) for ti, addr in h.pairs]
        nca = u_map[h.catch_all_addr] if h.catch_all_addr is not None else None
        reloc_handlers.append(CatchHandler(np, nca))

    return CodeItem(
        ci.registers_size,
        ci.ins_size,
        ci.outs_size,
        0 if drop_debug_on_edit else ci.debug_info_off,
        final_units,
        reloc_tries,
        reloc_handlers,
    )


# ---------------------------------------------------------------------------
# EncodedValue / Annotation / DebugInfo remapping
# ---------------------------------------------------------------------------

def remap_encoded_value(
    buf: bytes,
    off: int,
    str_map: List[int],
    type_map: List[int],
    proto_map: List[int],
    fld_map: List[int],
    mth_map: List[int],
) -> Tuple[bytes, int]:
    hdr = buf[off]
    off += 1
    vtype = hdr & 0x1F
    varg = (hdr >> 5) & 0x07

    if vtype in (0x1E, 0x1F):
        return bytes([hdr]), off
    if vtype in (0x00, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11):
        sz = varg + 1
        return bytes([hdr]) + buf[off : off + sz], off + sz
    if vtype in (0x15, 0x17, 0x18, 0x19, 0x1A, 0x1B):
        sz = varg + 1
        raw = buf[off : off + sz]
        off += sz
        idx = int.from_bytes(raw, "little")
        if vtype == 0x15:
            nidx = proto_map[idx]
        elif vtype == 0x17:
            nidx = str_map[idx]
        elif vtype == 0x18:
            nidx = type_map[idx]
        elif vtype in (0x19, 0x1B):
            nidx = fld_map[idx]
        else:
            nidx = mth_map[idx]
        nb = max(1, (nidx.bit_length() + 7) // 8)
        return bytes([((nb - 1) << 5) | vtype]) + nidx.to_bytes(nb, "little"), off
    if vtype == 0x1C:
        cnt, off = dec_uleb128(buf, off)
        out = bytearray([hdr])
        out += enc_uleb128(cnt)
        for _ in range(cnt):
            eb, off = remap_encoded_value(buf, off, str_map, type_map, proto_map, fld_map, mth_map)
            out += eb
        return bytes(out), off
    if vtype == 0x1D:
        out = bytearray([hdr])
        eb, off = remap_encoded_annotation(buf, off, str_map, type_map, proto_map, fld_map, mth_map)
        out += eb
        return bytes(out), off
    raise ValueError(f"Unsupported encoded_value type 0x{vtype:02x}")


def remap_encoded_annotation(
    buf: bytes,
    off: int,
    str_map: List[int],
    type_map: List[int],
    proto_map: List[int],
    fld_map: List[int],
    mth_map: List[int],
) -> Tuple[bytes, int]:
    tidx, off = dec_uleb128(buf, off)
    sz, off = dec_uleb128(buf, off)
    out = bytearray(enc_uleb128(type_map[tidx]) + enc_uleb128(sz))
    for _ in range(sz):
        nidx, off = dec_uleb128(buf, off)
        vb, off = remap_encoded_value(buf, off, str_map, type_map, proto_map, fld_map, mth_map)
        out += enc_uleb128(str_map[nidx]) + vb
    return bytes(out), off


def remap_debug_info(buf: bytes, off: int, str_map: List[int], type_map: List[int]) -> bytes:
    out = bytearray()
    line_start, p = dec_uleb128(buf, off)
    out += enc_uleb128(line_start)
    params_sz, p = dec_uleb128(buf, p)
    out += enc_uleb128(params_sz)
    for _ in range(params_sz):
        v, p = dec_uleb128(buf, p)
        sidx = v - 1
        out += enc_uleb128p1(-1 if sidx < 0 else str_map[sidx])
    while True:
        op = buf[p]
        p += 1
        out.append(op)
        if op == 0x00:
            return bytes(out)
        if op == 0x01:
            v, p = dec_uleb128(buf, p)
            out += enc_uleb128(v)
        elif op == 0x02:
            v, p = dec_sleb128(buf, p)
            out += enc_sleb128(v)
        elif op in (0x03, 0x04):
            reg, p = dec_uleb128(buf, p)
            nidx_p1, p = dec_uleb128(buf, p)
            tidx_p1, p = dec_uleb128(buf, p)
            out += enc_uleb128(reg)
            out += enc_uleb128p1(-1 if nidx_p1 == 0 else str_map[nidx_p1 - 1])
            out += enc_uleb128p1(-1 if tidx_p1 == 0 else type_map[tidx_p1 - 1])
            if op == 0x04:
                sidx_p1, p = dec_uleb128(buf, p)
                out += enc_uleb128p1(-1 if sidx_p1 == 0 else str_map[sidx_p1 - 1])
        elif op in (0x05, 0x06):
            v, p = dec_uleb128(buf, p)
            out += enc_uleb128(v)
        elif op in (0x07, 0x08):
            pass
        elif op == 0x09:
            nidx_p1, p = dec_uleb128(buf, p)
            out += enc_uleb128p1(-1 if nidx_p1 == 0 else str_map[nidx_p1 - 1])
        else:
            pass


# ---------------------------------------------------------------------------
# DexMutator
# ---------------------------------------------------------------------------

class DexMutator:
    def __init__(self, data: bytes):
        self.raw = data
        self.magic = data[:8]
        assert self.magic[:4] == b"dex\n", f"Bad DEX magic {self.magic!r}"
        (
            self.file_size,
            hdr_sz,
            endian,
            link_sz,
            link_off,
            self.map_off,
            n_str,
            off_str,
            n_typ,
            off_typ,
            n_pro,
            off_pro,
            n_fld,
            off_fld,
            n_mth,
            off_mth,
            n_cls,
            off_cls,
            data_sz,
            data_off,
        ) = struct.unpack_from("<20I", data, 32)
        assert hdr_sz == 0x70 and endian == 0x12345678 and link_sz == 0

        # Map list
        mcnt = struct.unpack_from("<I", data, self.map_off)[0]
        self.map_items = [
            struct.unpack_from("<HHII", data, self.map_off + 4 + i * 12)
            for i in range(mcnt)
        ]

        # 1. String data items (indexed 0..n_str-1; raw mutf8 bytes including prefix + NUL)
        str_offs = list(struct.unpack_from(f"<{n_str}I", data, off_str))
        self.strings: List[bytes] = []
        self.str_to_id: Dict[bytes, int] = {}
        self.decoded_str_to_id: Dict[str, int] = {}
        for i, soff in enumerate(str_offs):
            _, p = dec_uleb128(data, soff)
            end = data.index(0, p) + 1
            item = data[soff:end]
            self.strings.append(item)
            self.str_to_id[item] = i
            self.decoded_str_to_id[decode_mutf8_item(item)] = i

        # Verify exact sort assumption on input DEX
        for i in range(n_str - 1):
            assert mutf8_item_key(self.strings[i]) < mutf8_item_key(self.strings[i + 1]), (
                f"Input DEX strings not sorted at {i}"
            )

        # 2. Types (index -> string_id)
        self.types: List[int] = list(struct.unpack_from(f"<{n_typ}I", data, off_typ))
        self.type_to_id: Dict[int, int] = {si: ti for ti, si in enumerate(self.types)}

        # 3. TypeLists (parse all unique offsets seen in map_list)
        self.type_list_by_off: Dict[int, Tuple[int, ...]] = {}
        for t, _, sz, off in self.map_items:
            if t == 0x1001:
                p = off
                for _ in range(sz):
                    p = align4(p)
                    cnt = struct.unpack_from("<I", data, p)[0]
                    tids = struct.unpack_from(f"<{cnt}H", data, p + 4)
                    self.type_list_by_off[p] = tids
                    p += 4 + cnt * 2

        # 4. Protos (shorty_str_id, ret_type_id, param_type_ids tuple)
        self.protos: List[Tuple[int, int, Tuple[int, ...]]] = []
        self.proto_to_id: Dict[Tuple[int, Tuple[int, ...]], int] = {}
        for pi in range(n_pro):
            sh, rt, poff = struct.unpack_from("<III", data, off_pro + pi * 12)
            params = self.type_list_by_off[poff] if poff else ()
            self.protos.append((sh, rt, params))
            self.proto_to_id[(rt, params)] = pi

        # 5. Fields (class_type_id, field_type_id, name_str_id)
        self.fields: List[Tuple[int, int, int]] = [
            struct.unpack_from("<HHI", data, off_fld + i * 8) for i in range(n_fld)
        ]

        self.field_to_id: Dict[Tuple[int, int, int], int] = {
            f: fi for fi, f in enumerate(self.fields)
        }

        # 6. Methods (class_type_id, proto_id, name_str_id)
        self.methods: List[Tuple[int, int, int]] = [
            struct.unpack_from("<HHI", data, off_mth + i * 8) for i in range(n_mth)
        ]
        self.method_to_id: Dict[Tuple[int, int, int], int] = {
            m: mi for mi, m in enumerate(self.methods)
        }

        # 7. Parse CODE section by map_list count
        self.code_by_off: Dict[int, CodeItem] = {}
        for t, _, sz, off in self.map_items:
            if t == 0x2001:
                p = off
                for _ in range(sz):
                    p = align4(p)
                    ci = _parse_code_item_clean(data, p)
                    self.code_by_off[p] = ci
                    # Advance p to end of code_item
                    p += 16 + len(ci.units) * 2
                    if ci.tries:
                        if len(ci.units) & 1:
                            p += 2
                        p += len(ci.tries) * 8
                        _, p = dec_uleb128(data, p)
                        for h in ci.handlers:
                            _, p = dec_sleb128(data, p)
                            for _ in h.pairs:
                                _, p = dec_uleb128(data, p)
                                _, p = dec_uleb128(data, p)
                            if h.catch_all_addr is not None:
                                _, p = dec_uleb128(data, p)

        # Track unique debug_info offsets referenced by CodeItems
        self.debug_offs: List[int] = sorted(
            {ci.debug_info_off for ci in self.code_by_off.values() if ci.debug_info_off}
        )

        # 8. Parse CLASS_DEFs & CLASS_DATA_ITEMs
        self.class_defs: List[List[int]] = []
        self.class_data_by_off: Dict[int, dict] = {}
        for ci in range(n_cls):
            cd = list(struct.unpack_from("<8I", data, off_cls + ci * 32))
            self.class_defs.append(cd)
            cdo = cd[6]
            if cdo and cdo not in self.class_data_by_off:
                p = cdo
                sf, p = dec_uleb128(data, p)
                inf, p = dec_uleb128(data, p)
                dm, p = dec_uleb128(data, p)
                vm, p = dec_uleb128(data, p)
                sfields, ifields = [], []
                for lst, cnt in ((sfields, sf), (ifields, inf)):
                    cur = 0
                    for _ in range(cnt):
                        d, p = dec_uleb128(data, p)
                        cur += d
                        acc, p = dec_uleb128(data, p)
                        lst.append([cur, acc])
                dmethods, vmethods = [], []
                for lst, cnt in ((dmethods, dm), (vmethods, vm)):
                    cur = 0
                    for _ in range(cnt):
                        d, p = dec_uleb128(data, p)
                        cur += d
                        acc, p = dec_uleb128(data, p)
                        coff, p = dec_uleb128(data, p)
                        lst.append([cur, acc, coff])
                self.class_data_by_off[cdo] = {
                    "sfields": sfields,
                    "ifields": ifields,
                    "dmethods": dmethods,
                    "vmethods": vmethods,
                }

        # 9. Hiddenapi section blob (verbatim if class_defs/members intact)
        self.hiddenapi_blob: Optional[bytes] = None
        for t, _, sz, off in self.map_items:
            if t == 0xF000:
                h_size = struct.unpack_from("<I", data, off)[0]
                self.hiddenapi_blob = data[off : off + h_size]

        # Annotations / encoded_arrays sections kept in map_list order via offsets
        self.enc_arrays: List[int] = []
        self.annotations: List[int] = []
        self.ann_sets: List[int] = []
        self.ann_ref_lists: List[int] = []
        self.ann_dirs: List[int] = []
        self._scan_metadata_sections()

        # Edits tracking: method code edits mapped by (class_idx, method_id) -> edited CodeObj
        self.edited_codes: Dict[Tuple[int, int, str], dict] = {}
        self.new_str_cnt = 0

    def _scan_metadata_sections(self) -> None:
        data = self.raw
        for t, _, sz, off in self.map_items:
            p = off
            if t == 0x2005:  # ENCODED_ARRAY
                for _ in range(sz):
                    self.enc_arrays.append(p)
                    cnt, p = dec_uleb128(data, p)
                    for _ in range(cnt):
                        _, p = self._skip_encoded_value(data, p)
            elif t == 0x2004:  # ANNOTATION
                for _ in range(sz):
                    self.annotations.append(p)
                    p += 1  # visibility
                    p = self._skip_encoded_annotation(data, p)
            elif t == 0x1003:  # ANNOTATION_SET
                for _ in range(sz):
                    p = align4(p)
                    self.ann_sets.append(p)
                    cnt = struct.unpack_from("<I", data, p)[0]
                    p += 4 + cnt * 4
            elif t == 0x1002:  # ANNOTATION_SET_REF_LIST
                for _ in range(sz):
                    p = align4(p)
                    self.ann_ref_lists.append(p)
                    cnt = struct.unpack_from("<I", data, p)[0]
                    p += 4 + cnt * 4
            elif t == 0x2006:  # ANNOTATIONS_DIRECTORY
                for _ in range(sz):
                    p = align4(p)
                    self.ann_dirs.append(p)
                    _, fs, ms, ps = struct.unpack_from("<4I", data, p)
                    p += 16 + (fs + ms + ps) * 8

    @staticmethod
    def _skip_encoded_value(buf: bytes, off: int) -> Tuple[int, int]:
        hdr = buf[off]
        off += 1
        vt = hdr & 0x1F
        va = (hdr >> 5) & 0x07
        if vt in (0x1E, 0x1F):
            return hdr, off
        if vt == 0x1C:
            cnt, off = dec_uleb128(buf, off)
            for _ in range(cnt):
                _, off = DexMutator._skip_encoded_value(buf, off)
            return hdr, off
        if vt == 0x1D:
            return hdr, DexMutator._skip_encoded_annotation(buf, off)
        return hdr, off + va + 1

    @staticmethod
    def _skip_encoded_annotation(buf: bytes, off: int) -> int:
        _, off = dec_uleb128(buf, off)
        sz, off = dec_uleb128(buf, off)
        for _ in range(sz):
            _, off = dec_uleb128(buf, off)
            _, off = DexMutator._skip_encoded_value(buf, off)
        return off

    # ---- High-level lookup / ensure / patch APIs ----

    def ensure_string(self, s: str) -> int:
        if s in self.decoded_str_to_id:
            return self.decoded_str_to_id[s]
        item = str_to_mutf8_item(s)
        if item in self.str_to_id:
            return self.str_to_id[item]
        idx = len(self.strings)
        self.strings.append(item)
        self.str_to_id[item] = idx
        self.decoded_str_to_id[s] = idx
        return idx

    def ensure_type(self, desc: str) -> int:
        si = self.ensure_string(desc)
        if si in self.type_to_id:
            return self.type_to_id[si]
        idx = len(self.types)
        self.types.append(si)
        self.type_to_id[si] = idx
        return idx

    def ensure_proto(self, ret_desc: str, param_descs: Tuple[str, ...]) -> int:
        rt = self.ensure_type(ret_desc)
        pts = tuple(self.ensure_type(d) for d in param_descs)
        key = (rt, pts)
        if key in self.proto_to_id:
            return self.proto_to_id[key]
        sh = self.ensure_string(proto_shorty(ret_desc, param_descs))
        idx = len(self.protos)
        self.protos.append((sh, rt, pts))
        self.proto_to_id[key] = idx
        return idx

    def ensure_field(self, cls_desc: str, name: str, typ_desc: str) -> int:
        ci = self.ensure_type(cls_desc)
        ti = self.ensure_type(typ_desc)
        ni = self.ensure_string(name)
        key = (ci, ti, ni)
        if key in self.field_to_id:
            return self.field_to_id[key]
        idx = len(self.fields)
        self.fields.append(key)
        self.field_to_id[key] = idx
        return idx

    def ensure_method(self, cls_desc: str, name: str, ret_desc: str, param_descs: Tuple[str, ...]) -> int:
        ci = self.ensure_type(cls_desc)
        pi = self.ensure_proto(ret_desc, param_descs)
        ni = self.ensure_string(name)
        key = (ci, pi, ni)
        if key in self.method_to_id:
            return self.method_to_id[key]
        idx = len(self.methods)
        self.methods.append(key)
        self.method_to_id[key] = idx
        return idx

    def _find_class_def(self, cls_desc: str) -> List[int]:
        ti = self.type_to_id[self.decoded_str_to_id[cls_desc]]
        for cd in self.class_defs:
            if cd[0] == ti:
                return cd
        raise KeyError(f"Class not found: {cls_desc}")

    def clear_field_final(self, cls_desc: str, field_name: str) -> None:
        cd = self._find_class_def(cls_desc)
        cdata = self.class_data_by_off[cd[6]]
        for entry in cdata["sfields"] + cdata["ifields"]:
            _, _, ni = self.fields[entry[0]]
            if decode_mutf8_item(self.strings[ni]) == field_name:
                entry[1] &= ~0x10  # clear ACC_FINAL
                return
        raise KeyError(f"Field not found: {cls_desc}->{field_name}")

    def _find_method_entry(self, cls_desc: str, name: str, ret_desc: str, param_descs: Tuple[str, ...]) -> List[int]:
        cd = self._find_class_def(cls_desc)
        cdata = self.class_data_by_off[cd[6]]
        ci = self.type_to_id[self.decoded_str_to_id[cls_desc]]
        ni = self.decoded_str_to_id[name]
        rt = self.type_to_id[self.decoded_str_to_id[ret_desc]]
        pts = tuple(self.type_to_id[self.decoded_str_to_id[d]] for d in param_descs)
        pi = self.proto_to_id[(rt, pts)]
        target_mid = self.method_to_id[(ci, pi, ni)]
        for entry in cdata["dmethods"] + cdata["vmethods"]:
            if entry[0] == target_mid:
                return entry
        raise KeyError(f"Method not found: {cls_desc}->{name}{param_descs}->{ret_desc}")

    def set_method_access(
        self, cls_desc: str, name: str, ret_desc: str, param_descs: Tuple[str, ...], new_acc: int
    ) -> None:
        entry = self._find_method_entry(cls_desc, name, ret_desc, param_descs)
        entry[1] = new_acc

    def patch_method_at(
        self,
        cls_desc: str,
        name: str,
        ret_desc: str,
        param_descs: Tuple[str, ...],
        prefix_units: List[int],
        *,
        at_u: int = 0,
        replace_units: int = 0,
        new_regs: Optional[int] = None,
        new_outs: Optional[int] = None,
        drop_debug: bool = True,
    ) -> None:
        """
        Schedule a bytecode insertion/replacement at instruction boundary `at_u`.
        IDs inside prefix_units use pre-sort ensure_* IDs and are remapped by build().
        """
        entry = self._find_method_entry(cls_desc, name, ret_desc, param_descs)
        orig_coff = entry[2]
        assert orig_coff != 0, "Cannot patch abstract/native method"
        ci = self.code_by_off[orig_coff].clone()
        if new_regs is not None:
            ci.registers_size = max(ci.registers_size, new_regs)
        if new_outs is not None:
            ci.outs_size = max(ci.outs_size, new_outs)
        synth_key = -(len(self.edited_codes) + 1)
        self.edited_codes[synth_key] = {
            "code": ci,
            "prefix": list(prefix_units),
            "replace": replace_units,
            "at_u": at_u,
            "drop_debug": drop_debug,
        }
        entry[2] = synth_key

    # ---- Build full remapped DEX bytes ----

    def build(self) -> bytes:
        # 1. Sort strings & build str_map (old_id -> new_id)
        str_order = sorted(range(len(self.strings)), key=lambda i: mutf8_item_key(self.strings[i]))
        str_map = [0] * len(self.strings)
        new_strings = []
        for new_i, old_i in enumerate(str_order):
            str_map[old_i] = new_i
            new_strings.append(self.strings[old_i])

        # 2. Sort types by remapped string_id
        type_order = sorted(range(len(self.types)), key=lambda i: str_map[self.types[i]])
        type_map = [0] * len(self.types)
        new_types = []
        for new_i, old_i in enumerate(type_order):
            type_map[old_i] = new_i
            new_types.append(str_map[self.types[old_i]])

        # 3. Sort protos by (remapped ret_type, remapped param_types tuple)
        proto_order = sorted(
            range(len(self.protos)),
            key=lambda i: (type_map[self.protos[i][1]], tuple(type_map[p] for p in self.protos[i][2])),
        )
        proto_map = [0] * len(self.protos)
        new_protos = []
        for new_i, old_i in enumerate(proto_order):
            proto_map[old_i] = new_i
            sh, rt, pts = self.protos[old_i]
            new_protos.append((str_map[sh], type_map[rt], tuple(type_map[p] for p in pts)))

        # 4. Sort fields by (class_idx, name_idx, type_idx)
        fld_order = sorted(
            range(len(self.fields)),
            key=lambda i: (type_map[self.fields[i][0]], str_map[self.fields[i][2]], type_map[self.fields[i][1]]),
        )
        fld_map = [0] * len(self.fields)
        new_fields = []
        for new_i, old_i in enumerate(fld_order):
            fld_map[old_i] = new_i
            ci, ti, ni = self.fields[old_i]
            new_fields.append((type_map[ci], type_map[ti], str_map[ni]))

        # 5. Sort methods by (class_idx, name_idx, proto_idx)
        mth_order = sorted(
            range(len(self.methods)),
            key=lambda i: (type_map[self.methods[i][0]], str_map[self.methods[i][2]], proto_map[self.methods[i][1]]),
        )
        mth_map = [0] * len(self.methods)
        new_methods = []
        for new_i, old_i in enumerate(mth_order):
            mth_map[old_i] = new_i
            ci, pi, ni = self.methods[old_i]
            new_methods.append((type_map[ci], proto_map[pi], str_map[ni]))

        assert len(new_types) <= 65535 and len(new_protos) <= 65535
        assert len(new_fields) <= 65535 and len(new_methods) <= 65535

        # Pre-calculate header + IDs table sizes so we know exact data_off!
        off_str = 0x70
        off_typ = off_str + len(new_strings) * 4
        off_pro = off_typ + len(new_types) * 4
        off_fld = off_pro + len(new_protos) * 12
        off_mth = off_fld + len(new_fields) * 8
        off_cls = off_mth + len(new_methods) * 8
        data_off = align4(off_cls + len(self.class_defs) * 32)

        buf = bytearray(data_off)  # we'll fill header & tables after data section layout
        map_entries: List[Tuple[int, int, int]] = []  # (type, size, off)

        # ---- Emit data sections in dependency-clean order ----
        # (All referenced offsets are strictly already written!)

        # A. TYPE_LIST (4-byte aligned, deduplicated by remapped tuple)
        if self.type_list_by_off or any(p[2] for p in new_protos):
            tl_start = align4(len(buf))
            while len(buf) < tl_start:
                buf.append(0)
            old_tl_off_to_new: Dict[int, int] = {}
            new_tl_cache: Dict[Tuple[int, ...], int] = {}
            tl_cnt = 0
            # First emit all existing type_lists preserving uniqueness
            for old_off in sorted(self.type_list_by_off.keys()):
                remapped_tids = tuple(type_map[x] for x in self.type_list_by_off[old_off])
                while len(buf) & 3:
                    buf.append(0)
                noff = len(buf)
                buf += struct.pack(f"<I{len(remapped_tids)}H", len(remapped_tids), *remapped_tids)
                old_tl_off_to_new[old_off] = noff
                new_tl_cache.setdefault(remapped_tids, noff)
                tl_cnt += 1
            # Any newly created proto param lists not yet emitted
            for _, _, pts in new_protos:
                if pts and pts not in new_tl_cache:
                    while len(buf) & 3:
                        buf.append(0)
                    noff = len(buf)
                    buf += struct.pack(f"<I{len(pts)}H", len(pts), *pts)
                    new_tl_cache[pts] = noff
                    tl_cnt += 1
            if tl_cnt:
                map_entries.append((0x1001, tl_cnt, tl_start))
        else:
            old_tl_off_to_new = {}
            new_tl_cache = {}

        # B. STRING_DATA
        sd_start = len(buf)
        new_str_offs = []
        for s_item in new_strings:
            new_str_offs.append(len(buf))
            buf += s_item
        map_entries.append((0x2002, len(new_strings), sd_start))

        # C. DEBUG_INFO
        old_dbg_to_new: Dict[int, int] = {}
        if self.debug_offs:
            dbg_start = len(buf)
            for old_off in self.debug_offs:
                old_dbg_to_new[old_off] = len(buf)
                buf += remap_debug_info(self.raw, old_off, str_map, type_map)
            map_entries.append((0x2003, len(self.debug_offs), dbg_start))

        # D. ENCODED_ARRAY
        old_ea_to_new: Dict[int, int] = {}
        if self.enc_arrays:
            ea_start = len(buf)
            for old_off in self.enc_arrays:
                old_ea_to_new[old_off] = len(buf)
                cnt, p = dec_uleb128(self.raw, old_off)
                buf += enc_uleb128(cnt)
                for _ in range(cnt):
                    eb, p = remap_encoded_value(self.raw, p, str_map, type_map, proto_map, fld_map, mth_map)
                    buf += eb
            map_entries.append((0x2005, len(self.enc_arrays), ea_start))

        # E. ANNOTATION
        old_ann_to_new: Dict[int, int] = {}
        if self.annotations:
            ann_start = len(buf)
            for old_off in self.annotations:
                old_ann_to_new[old_off] = len(buf)
                vis = self.raw[old_off]
                eb, _ = remap_encoded_annotation(self.raw, old_off + 1, str_map, type_map, proto_map, fld_map, mth_map)
                buf.append(vis)
                buf += eb
            map_entries.append((0x2004, len(self.annotations), ann_start))

        # F. ANNOTATION_SET (4-byte aligned)
        old_aset_to_new: Dict[int, int] = {}
        if self.ann_sets:
            while len(buf) & 3:
                buf.append(0)
            aset_start = len(buf)
            for old_off in self.ann_sets:
                while len(buf) & 3:
                    buf.append(0)
                old_aset_to_new[old_off] = len(buf)
                cnt = struct.unpack_from("<I", self.raw, old_off)[0]
                entries = struct.unpack_from(f"<{cnt}I", self.raw, old_off + 4)
                buf += struct.pack(f"<I{cnt}I", cnt, *(old_ann_to_new[e] for e in entries))
            map_entries.append((0x1003, len(self.ann_sets), aset_start))

        # G. ANNOTATION_SET_REF_LIST (4-byte aligned)
        old_arel_to_new: Dict[int, int] = {}
        if self.ann_ref_lists:
            while len(buf) & 3:
                buf.append(0)
            arel_start = len(buf)
            for old_off in self.ann_ref_lists:
                while len(buf) & 3:
                    buf.append(0)
                old_arel_to_new[old_off] = len(buf)
                cnt = struct.unpack_from("<I", self.raw, old_off)[0]
                entries = struct.unpack_from(f"<{cnt}I", self.raw, old_off + 4)
                buf += struct.pack(f"<I{cnt}I", cnt, *(old_aset_to_new[e] if e else 0 for e in entries))
            map_entries.append((0x1002, len(self.ann_ref_lists), arel_start))

        # H. ANNOTATIONS_DIRECTORY (4-byte aligned)
        old_adir_to_new: Dict[int, int] = {}
        if self.ann_dirs:
            while len(buf) & 3:
                buf.append(0)
            adir_start = len(buf)
            for old_off in self.ann_dirs:
                while len(buf) & 3:
                    buf.append(0)
                old_adir_to_new[old_off] = len(buf)
                ca, fs, ms, ps = struct.unpack_from("<4I", self.raw, old_off)
                nca = old_aset_to_new[ca] if ca else 0
                buf += struct.pack("<4I", nca, fs, ms, ps)
                p = old_off + 16
                for _ in range(fs):
                    fid, aoff = struct.unpack_from("<II", self.raw, p)
                    p += 8
                    buf += struct.pack("<II", fld_map[fid], old_aset_to_new[aoff])
                for _ in range(ms):
                    mid, aoff = struct.unpack_from("<II", self.raw, p)
                    p += 8
                    buf += struct.pack("<II", mth_map[mid], old_aset_to_new[aoff])
                for _ in range(ps):
                    mid, roff = struct.unpack_from("<II", self.raw, p)
                    p += 8
                    buf += struct.pack("<II", mth_map[mid], old_arel_to_new[roff])
            map_entries.append((0x2006, len(self.ann_dirs), adir_start))

        # I. CODE section (4-byte aligned)
        while len(buf) & 3:
            buf.append(0)
        code_start = len(buf)
        old_code_to_new: Dict[int, int] = {}
        used_code_keys = set()
        for cdata in self.class_data_by_off.values():
            for entry in cdata["dmethods"] + cdata["vmethods"]:
                if entry[2]:
                    used_code_keys.add(entry[2])

        # Emit original untouched code items first in sorted offset order, then synthetic edited ones
        code_keys_ordered = sorted([k for k in used_code_keys if k > 0]) + sorted(
            [k for k in used_code_keys if k < 0], reverse=True
        )
        for ck in code_keys_ordered:
            while len(buf) & 3:
                buf.append(0)
            old_code_to_new[ck] = len(buf)
            if ck > 0:
                new_ci = remap_and_relocate_code(
                    self.code_by_off[ck], str_map, type_map, proto_map, fld_map, mth_map
                )
            else:
                ed = self.edited_codes[ck]
                new_ci = remap_and_relocate_code(
                    ed["code"],
                    str_map,
                    type_map,
                    proto_map,
                    fld_map,
                    mth_map,
                    extra_prepend=ed["prefix"],
                    replace_prefix_units=ed["replace"],
                    at_u=ed.get("at_u", 0),
                    drop_debug_on_edit=ed["drop_debug"],
                )
            ndbg = 0 if new_ci.debug_info_off == 0 else old_dbg_to_new[new_ci.debug_info_off]
            buf += struct.pack(
                "<HHHHII",
                new_ci.registers_size,
                new_ci.ins_size,
                new_ci.outs_size,
                len(new_ci.tries),
                ndbg,
                len(new_ci.units),
            )
            if new_ci.units:
                buf += struct.pack(f"<{len(new_ci.units)}H", *new_ci.units)
            if new_ci.tries:
                if len(new_ci.units) & 1:
                    buf += b"\x00\x00"
                # Encode handlers first into temporary buffer so we know exact handler_off!
                hbuf = bytearray(enc_uleb128(len(new_ci.handlers)))
                h_offs: List[int] = []
                for h in new_ci.handlers:
                    h_offs.append(len(hbuf))
                    sz = -len(h.pairs) if h.catch_all_addr is not None else len(h.pairs)
                    hbuf += enc_sleb128(sz)
                    for ti, addr in h.pairs:
                        hbuf += enc_uleb128(ti) + enc_uleb128(addr)
                    if h.catch_all_addr is not None:
                        hbuf += enc_uleb128(h.catch_all_addr)
                for t in new_ci.tries:
                    buf += struct.pack("<IHH", t.start_addr, t.insn_count, h_offs[t.handler_idx])
                buf += hbuf
        map_entries.append((0x2001, len(code_keys_ordered), code_start))

        # J. CLASS_DATA section
        old_cd_to_new: Dict[int, int] = {}
        if self.class_data_by_off:
            cdata_start = len(buf)
            for old_off in sorted(self.class_data_by_off.keys()):
                old_cd_to_new[old_off] = len(buf)
                cd = self.class_data_by_off[old_off]
                buf += (
                    enc_uleb128(len(cd["sfields"]))
                    + enc_uleb128(len(cd["ifields"]))
                    + enc_uleb128(len(cd["dmethods"]))
                    + enc_uleb128(len(cd["vmethods"]))
                )
                for lst in (cd["sfields"], cd["ifields"]):
                    prev = 0
                    for fidx, facc in lst:
                        nf = fld_map[fidx]
                        assert nf >= prev
                        buf += enc_uleb128(nf - prev) + enc_uleb128(facc)
                        prev = nf
                for lst in (cd["dmethods"], cd["vmethods"]):
                    prev = 0
                    for midx, macc, ck in lst:
                        nm = mth_map[midx]
                        assert nm >= prev
                        nc = old_code_to_new[ck] if ck else 0
                        buf += enc_uleb128(nm - prev) + enc_uleb128(macc) + enc_uleb128(nc)
                        prev = nm
            map_entries.append((0x2000, len(self.class_data_by_off), cdata_start))

        # K. HIDDENAPI_CLASS_DATA (4-byte aligned, verbatim)
        if self.hiddenapi_blob is not None:
            while len(buf) & 3:
                buf.append(0)
            hid_start = len(buf)
            buf += self.hiddenapi_blob
            map_entries.append((0xF000, 1, hid_start))

        # L. MAP_LIST (4-byte aligned)
        while len(buf) & 3:
            buf.append(0)
        new_map_off = len(buf)

        # Build complete header + IDs table bytes BEFORE finalizing map_list!
        hdr_tables = [(0x0000, 1, 0)]
        if new_strings:
            hdr_tables.append((0x0001, len(new_strings), off_str))
        if new_types:
            hdr_tables.append((0x0002, len(new_types), off_typ))
        if new_protos:
            hdr_tables.append((0x0003, len(new_protos), off_pro))
        if new_fields:
            hdr_tables.append((0x0004, len(new_fields), off_fld))
        if new_methods:
            hdr_tables.append((0x0005, len(new_methods), off_mth))
        if self.class_defs:
            hdr_tables.append((0x0006, len(self.class_defs), off_cls))
        all_maps = hdr_tables + sorted(map_entries, key=lambda x: x[2]) + [(0x1000, 1, new_map_off)]

        buf += struct.pack("<I", len(all_maps))
        for mt, msz, moff in all_maps:
            buf += struct.pack("<HHII", mt, 0, msz, moff)

        # Fill header + tables at offset 0..data_off
        for i, soff in enumerate(new_str_offs):
            struct.pack_into("<I", buf, off_str + i * 4, soff)
        for i, si in enumerate(new_types):
            struct.pack_into("<I", buf, off_typ + i * 4, si)
        for i, (sh, rt, pts) in enumerate(new_protos):
            poff = new_tl_cache[pts] if pts else 0
            struct.pack_into("<III", buf, off_pro + i * 12, sh, rt, poff)
        for i, (ci, ti, ni) in enumerate(new_fields):
            struct.pack_into("<HHI", buf, off_fld + i * 8, ci, ti, ni)
        for i, (ci, pi, ni) in enumerate(new_methods):
            struct.pack_into("<HHI", buf, off_mth + i * 8, ci, pi, ni)
        for i, cd in enumerate(self.class_defs):
            cidx, acc, sup, itf, sf, ann, cdo, sv = cd
            struct.pack_into(
                "<8I",
                buf,
                off_cls + i * 32,
                type_map[cidx],
                acc,
                0xFFFFFFFF if sup == 0xFFFFFFFF else type_map[sup],
                old_tl_off_to_new[itf] if itf else 0,
                0xFFFFFFFF if sf == 0xFFFFFFFF else str_map[sf],
                old_adir_to_new[ann] if ann else 0,
                old_cd_to_new[cdo] if cdo else 0,
                old_ea_to_new[sv] if sv else 0,
            )

        file_size = len(buf)
        data_size = file_size - data_off
        struct.pack_into("<8s", buf, 0, self.magic)
        struct.pack_into(
            "<20I",
            buf,
            32,
            file_size,
            0x70,
            0x12345678,
            0,
            0,
            new_map_off,
            len(new_strings),
            off_str if new_strings else 0,
            len(new_types),
            off_typ if new_types else 0,
            len(new_protos),
            off_pro if new_protos else 0,
            len(new_fields),
            off_fld if new_fields else 0,
            len(new_methods),
            off_mth if new_methods else 0,
            len(self.class_defs),
            off_cls if self.class_defs else 0,
            data_size,
            data_off,
        )
        # SHA-1 signature over bytes[32:]
        sig = hashlib.sha1(buf[32:]).digest()
        buf[12:32] = sig
        # Adler-32 checksum over bytes[12:]
        csum = zlib.adler32(buf[12:]) & 0xFFFFFFFF
        struct.pack_into("<I", buf, 8, csum)
        return bytes(buf)


# ---------------------------------------------------------------------------
# Strict structural & bytecode DEX verifier (mirrors ART DexFileVerifier checks)
# ---------------------------------------------------------------------------

def verify_dex_strict(data: bytes) -> None:
    file_size, hdr_sz, endian, _, _, map_off = struct.unpack_from("<6I", data, 32)
    assert file_size == len(data), f"file_size {file_size} != {len(data)}"
    assert hdr_sz == 0x70 and endian == 0x12345678
    assert hashlib.sha1(data[32:]).digest() == data[12:32], "Bad SHA-1"
    assert (zlib.adler32(data[12:]) & 0xFFFFFFFF) == struct.unpack_from("<I", data, 8)[0], "Bad Adler32"

    n_str, off_str, n_typ, off_typ, n_pro, off_pro, n_fld, off_fld, n_mth, off_mth, n_cls, off_cls = struct.unpack_from("<12I", data, 56)
    for _tname, _sz, _off in (
        ("string", n_str, off_str),
        ("type", n_typ, off_typ),
        ("proto", n_pro, off_pro),
        ("field", n_fld, off_fld),
        ("method", n_mth, off_mth),
        ("class_def", n_cls, off_cls),
    ):
        assert (_sz == 0) == (_off == 0), f"{_tname}-ids size={_sz} off={_off} mismatch"

    # Strings strictly sorted
    prev_k = None
    for i in range(n_str):
        soff = struct.unpack_from("<I", data, off_str + i * 4)[0]
        _, p = dec_uleb128(data, soff)
        end = data.index(0, p) + 1
        k = mutf8_item_key(data[soff:end])
        if prev_k is not None:
            assert prev_k < k, f"String order violation at {i}"
        prev_k = k

    # Types sorted
    tids = struct.unpack_from(f"<{n_typ}I", data, off_typ)
    assert all(tids[i] < tids[i + 1] for i in range(n_typ - 1)), "Type order violation"

    # Protos sorted
    protos = []
    for i in range(n_pro):
        _, rt, poff = struct.unpack_from("<III", data, off_pro + i * 12)
        if poff:
            cnt = struct.unpack_from("<I", data, poff)[0]
            pts = struct.unpack_from(f"<{cnt}H", data, poff + 4)
        else:
            pts = ()
        protos.append((rt, pts))
    assert all(protos[i] < protos[i + 1] for i in range(n_pro - 1)), "Proto order violation"

    # Fields sorted
    flds = [struct.unpack_from("<HHI", data, off_fld + i * 8) for i in range(n_fld)]
    assert all((flds[i][0], flds[i][2], flds[i][1]) < (flds[i+1][0], flds[i+1][2], flds[i+1][1]) for i in range(n_fld - 1)), "Field order violation"

    # Methods sorted
    mths = [struct.unpack_from("<HHI", data, off_mth + i * 8) for i in range(n_mth)]
    assert all((mths[i][0], mths[i][2], mths[i][1]) < (mths[i+1][0], mths[i+1][2], mths[i+1][1]) for i in range(n_mth - 1)), "Method order violation"

    # Verify map_list monotonically sorted
    mcnt = struct.unpack_from("<I", data, map_off)[0]
    prev_moff = -1
    for i in range(mcnt):
        mt, _, msz, moff = struct.unpack_from("<HHII", data, map_off + 4 + i * 12)
        assert moff > prev_moff, f"map_list offset out of order at {i}"
        prev_moff = moff

    # Verify every class_data code_item decodes cleanly + branches land on valid insn starts + payloads aligned
    for ci in range(n_cls):
        cdo = struct.unpack_from("<I", data, off_cls + ci * 32 + 24)[0]
        if not cdo:
            continue
        p = cdo
        sf, p = dec_uleb128(data, p)
        inf, p = dec_uleb128(data, p)
        dm, p = dec_uleb128(data, p)
        vm, p = dec_uleb128(data, p)
        for cnt in (sf, inf):
            cur = 0
            for _ in range(cnt):
                d, p = dec_uleb128(data, p)
                assert d >= 0 and (cur == 0 or d > 0)
                cur += d
                _, p = dec_uleb128(data, p)
        for cnt in (dm, vm):
            cur = 0
            for _ in range(cnt):
                d, p = dec_uleb128(data, p)
                assert d >= 0 and (cur == 0 or d > 0)
                cur += d
                _, p = dec_uleb128(data, p)
                coff, p = dec_uleb128(data, p)
                if coff:
                    assert (coff & 3) == 0
                    code = _parse_code_item_clean(data, coff)
                    insns = _decode_insns(code.units)
                    valid_u = {u for u, _, _ in insns}
                    payload_u = {u for u, k, _ in insns if k.endswith("_data")}
                    for pu in payload_u:
                        assert (pu & 1) == 0, f"Unaligned payload in code {hex(coff)} @{pu}"
                    for u, k, raw in insns:
                        if k == "s16":
                            assert raw[1] < n_str
                        elif k == "s32":
                            assert (raw[1] | (raw[2] << 16)) < n_str
                        elif k == "t16":
                            assert raw[1] < n_typ
                        elif k == "f16":
                            assert raw[1] < n_fld
                        elif k == "m16":
                            assert raw[1] < n_mth
                            op = raw[0] & 0xFF
                            if 0x6E <= op <= 0x72:
                                argc = (raw[0] >> 12) & 0xF
                                assert argc <= code.outs_size, f"outs_size {code.outs_size} < {argc} at {hex(coff)} @{u}"
                            elif 0x74 <= op <= 0x78:
                                argc = (raw[0] >> 8) & 0xFF
                                assert argc <= code.outs_size, f"outs_size {code.outs_size} < {argc} at {hex(coff)} @{u}"
                        elif k == "m16_p16":
                            assert raw[1] < n_mth
                            op = raw[0] & 0xFF
                            if op == 0xFA:
                                argc = (raw[0] >> 12) & 0xF
                                assert argc <= code.outs_size, f"outs_size {code.outs_size} < {argc} at {hex(coff)} @{u}"
                            elif op == 0xFB:
                                argc = (raw[0] >> 8) & 0xFF
                                assert argc <= code.outs_size, f"outs_size {code.outs_size} < {argc} at {hex(coff)} @{u}"
                        elif k == "rel8":
                            rel = struct.unpack("<b", bytes([(raw[0] >> 8) & 0xFF]))[0]
                            assert (u + rel) in valid_u, f"Bad rel8 in {hex(coff)} @{u}"
                        elif k == "rel16":
                            rel = struct.unpack("<h", struct.pack("<H", raw[1]))[0]
                            assert (u + rel) in valid_u, f"Bad rel16 in {hex(coff)} @{u}"
                        elif k == "rel32":
                            rel = struct.unpack("<i", struct.pack("<HH", raw[1], raw[2]))[0]
                            assert (u + rel) in valid_u, f"Bad rel32 in {hex(coff)} @{u}"
                    valid_or_end = valid_u | {len(code.units)}
                    for t in code.tries:
                        assert t.start_addr in valid_u and (t.start_addr + t.insn_count) in valid_or_end
                    for h in code.handlers:
                        for ti, addr in h.pairs:
                            assert ti < n_typ and addr in valid_u
                        if h.catch_all_addr is not None:
                            assert h.catch_all_addr in valid_u


# ---------------------------------------------------------------------------
# Standalone DEX Assembler (builds classes5.dex / classes7.dex from specs)
# ---------------------------------------------------------------------------

class DexBuilder:
    """Builds a valid standalone DEX v035 file from scratch."""

    def __init__(self) -> None:
        self.strings: set[str] = set()
        self.types: set[str] = set()
        self.protos: set[Tuple[str, Tuple[str, ...]]] = set()
        self.fields: set[Tuple[str, str, str]] = set()
        self.methods: set[Tuple[str, str, str, Tuple[str, ...]]] = set()
        self.classes: List[dict] = []

    def add_str(self, s: str) -> str:
        self.strings.add(s)
        return s

    def add_type(self, t: str) -> str:
        self.strings.add(t)
        self.types.add(t)
        return t

    def add_proto(self, ret: str, params: Tuple[str, ...]) -> Tuple[str, Tuple[str, ...]]:
        self.add_type(ret)
        for p in params:
            self.add_type(p)
        self.strings.add(proto_shorty(ret, params))
        k = (ret, params)
        self.protos.add(k)
        return k

    def add_field(self, cls: str, name: str, typ: str) -> Tuple[str, str, str]:
        self.add_type(cls)
        self.add_type(typ)
        self.strings.add(name)
        k = (cls, name, typ)
        self.fields.add(k)
        return k

    def add_method_ref(self, cls: str, name: str, ret: str, params: Tuple[str, ...]) -> Tuple[str, str, str, Tuple[str, ...]]:
        self.add_type(cls)
        self.strings.add(name)
        self.add_proto(ret, params)
        k = (cls, name, ret, params)
        self.methods.add(k)
        return k

    def add_class(
        self,
        desc: str,
        super_desc: str,
        acc: int,
        static_fields: Optional[List[Tuple[str, str, int]]] = None,
        direct_methods: Optional[List[dict]] = None,
        virtual_methods: Optional[List[dict]] = None,
        interfaces: Optional[List[str]] = None,
    ) -> None:
        self.add_type(desc)
        self.add_type(super_desc)
        for i in interfaces or []:
            self.add_type(i)
        for fn, ft, _ in static_fields or []:
            self.add_field(desc, fn, ft)
        for m in (direct_methods or []) + (virtual_methods or []):
            self.add_method_ref(desc, m["name"], m["ret"], tuple(m["params"]))
        self.classes.append(
            {
                "desc": desc,
                "super": super_desc,
                "acc": acc,
                "sfields": static_fields or [],
                "dmethods": direct_methods or [],
                "vmethods": virtual_methods or [],
                "ifaces": interfaces or [],
            }
        )

    def build(self) -> bytes:
        # 1. Finalize tables sorted identically to DEX spec
        str_items = [(s, str_to_mutf8_item(s)) for s in self.strings]
        str_items.sort(key=lambda x: mutf8_item_key(x[1]))
        s_idx = {s: i for i, (s, _) in enumerate(str_items)}

        type_list_strs = sorted(self.types, key=lambda t: s_idx[t])
        t_idx = {t: i for i, t in enumerate(type_list_strs)}

        proto_list = sorted(self.protos, key=lambda p: (t_idx[p[0]], tuple(t_idx[x] for x in p[1])))
        p_idx = {p: i for i, p in enumerate(proto_list)}

        fld_list = sorted(self.fields, key=lambda f: (t_idx[f[0]], s_idx[f[1]], t_idx[f[2]]))
        f_idx = {f: i for i, f in enumerate(fld_list)}

        mth_list = sorted(
            self.methods,
            key=lambda m: (t_idx[m[0]], s_idx[m[1]], p_idx[(m[2], m[3])]),
        )
        m_idx = {m: i for i, m in enumerate(mth_list)}

        # Compute table offsets
        off_str = 0x70
        off_typ = off_str + len(str_items) * 4
        off_pro = off_typ + len(type_list_strs) * 4
        off_fld = off_pro + len(proto_list) * 12
        off_mth = off_fld + len(fld_list) * 8
        off_cls = off_mth + len(mth_list) * 8
        data_off = align4(off_cls + len(self.classes) * 32)
        buf = bytearray(data_off)
        maps: List[Tuple[int, int, int]] = []

        # TYPE_LISTs (proto params + class interfaces)
        param_tuples = {tuple(t_idx[x] for x in p[1]) for p in proto_list if p[1]}
        iface_tuples = {tuple(t_idx[x] for x in c["ifaces"]) for c in self.classes if c.get("ifaces")}
        all_tuples = sorted(param_tuples | iface_tuples)
        tl_offs: Dict[Tuple[int, ...], int] = {}
        if all_tuples:
            while len(buf) & 3:
                buf.append(0)
            tl_start = len(buf)
            for pt in all_tuples:
                while len(buf) & 3:
                    buf.append(0)
                tl_offs[pt] = len(buf)
                buf += struct.pack(f"<I{len(pt)}H", len(pt), *pt)
            maps.append((0x1001, len(all_tuples), tl_start))

        # STRING_DATA
        sd_start = len(buf)
        s_offs = []
        for _, item in str_items:
            s_offs.append(len(buf))
            buf += item
        maps.append((0x2002, len(str_items), sd_start))

        # CODE items
        while len(buf) & 3:
            buf.append(0)
        code_start = len(buf)
        m_coffs: Dict[Tuple[str, str, str, Tuple[str, ...]], int] = {}
        code_cnt = 0
        ctx = {"s": s_idx, "t": t_idx, "p": p_idx, "f": f_idx, "m": m_idx}
        for c in self.classes:
            for m in c["dmethods"] + c["vmethods"]:
                if m.get("emit") is None:
                    continue
                while len(buf) & 3:
                    buf.append(0)
                key = (c["desc"], m["name"], m["ret"], tuple(m["params"]))
                m_coffs[key] = len(buf)
                code_cnt += 1
                units, tries, handlers = m["emit"](ctx)
                ins_sz = sum(2 if a in ("J", "D") else 1 for a in m["params"])
                if not m.get("static", True):
                    ins_sz += 1
                buf += struct.pack(
                    "<HHHHII",
                    m["regs"],
                    ins_sz,
                    m["outs"],
                    len(tries),
                    0,
                    len(units),
                )
                buf += struct.pack(f"<{len(units)}H", *units)
                if tries:
                    if len(units) & 1:
                        buf += b"\x00\x00"
                    hbuf = bytearray(enc_uleb128(len(handlers)))
                    h_offs = []
                    for pairs, catch_all in handlers:
                        h_offs.append(len(hbuf))
                        hbuf += enc_sleb128(-len(pairs) if catch_all is not None else len(pairs))
                        for tdesc, addr in pairs:
                            hbuf += enc_uleb128(t_idx[tdesc]) + enc_uleb128(addr)
                        if catch_all is not None:
                            hbuf += enc_uleb128(catch_all)
                    for sa, ic, hidx in tries:
                        buf += struct.pack("<IHH", sa, ic, h_offs[hidx])
                    buf += hbuf
        if code_cnt:
            maps.append((0x2001, code_cnt, code_start))

        # CLASS_DATA
        cd_start = len(buf)
        cd_offs = []
        for c in self.classes:
            cd_offs.append(len(buf))
            sf = sorted(c["sfields"], key=lambda x: f_idx[(c["desc"], x[0], x[1])])
            dm = sorted(c["dmethods"], key=lambda x: m_idx[(c["desc"], x["name"], x["ret"], tuple(x["params"]))])
            vm = sorted(c["vmethods"], key=lambda x: m_idx[(c["desc"], x["name"], x["ret"], tuple(x["params"]))])
            buf += enc_uleb128(len(sf)) + enc_uleb128(0) + enc_uleb128(len(dm)) + enc_uleb128(len(vm))
            prev = 0
            for fn, ft, facc in sf:
                fid = f_idx[(c["desc"], fn, ft)]
                buf += enc_uleb128(fid - prev) + enc_uleb128(facc)
                prev = fid
            for lst in (dm, vm):
                prev = 0
                for m in lst:
                    key = (c["desc"], m["name"], m["ret"], tuple(m["params"]))
                    mid = m_idx[key]
                    buf += enc_uleb128(mid - prev) + enc_uleb128(m["acc"]) + enc_uleb128(m_coffs.get(key, 0))
                    prev = mid
        maps.append((0x2000, len(self.classes), cd_start))

        # MAP_LIST
        while len(buf) & 3:
            buf.append(0)
        map_off = len(buf)
        all_maps = [(0x0000, 1, 0)]
        if str_items:
            all_maps.append((0x0001, len(str_items), off_str))
        if type_list_strs:
            all_maps.append((0x0002, len(type_list_strs), off_typ))
        if proto_list:
            all_maps.append((0x0003, len(proto_list), off_pro))
        if fld_list:
            all_maps.append((0x0004, len(fld_list), off_fld))
        if mth_list:
            all_maps.append((0x0005, len(mth_list), off_mth))
        if self.classes:
            all_maps.append((0x0006, len(self.classes), off_cls))
        all_maps.extend(sorted(maps, key=lambda x: x[2]))
        all_maps.append((0x1000, 1, map_off))
        buf += struct.pack("<I", len(all_maps))
        for mt, msz, moff in all_maps:
            buf += struct.pack("<HHII", mt, 0, msz, moff)

        # Tables
        for i, soff in enumerate(s_offs):
            struct.pack_into("<I", buf, off_str + i * 4, soff)
        for i, t in enumerate(type_list_strs):
            struct.pack_into("<I", buf, off_typ + i * 4, s_idx[t])
        for i, (ret, params) in enumerate(proto_list):
            pt = tuple(t_idx[x] for x in params)
            struct.pack_into("<III", buf, off_pro + i * 12, s_idx[proto_shorty(ret, params)], t_idx[ret], tl_offs.get(pt, 0))
        for i, (cn, fn, ft) in enumerate(fld_list):
            struct.pack_into("<HHI", buf, off_fld + i * 8, t_idx[cn], t_idx[ft], s_idx[fn])
        for i, (cn, mn, ret, params) in enumerate(mth_list):
            struct.pack_into("<HHI", buf, off_mth + i * 8, t_idx[cn], p_idx[(ret, params)], s_idx[mn])
        for i, c in enumerate(self.classes):
            iface_off = tl_offs.get(tuple(t_idx[x] for x in c["ifaces"]), 0) if c.get("ifaces") else 0
            struct.pack_into(
                "<8I",
                buf,
                off_cls + i * 32,
                t_idx[c["desc"]],
                c["acc"],
                t_idx[c["super"]],
                iface_off,
                0xFFFFFFFF,
                0,
                cd_offs[i],
                0,
            )

        file_size = len(buf)
        buf[0:8] = b"dex\n035\x00"
        struct.pack_into(
            "<20I",
            buf,
            32,
            file_size,
            0x70,
            0x12345678,
            0,
            0,
            map_off,
            len(str_items),
            off_str if str_items else 0,
            len(type_list_strs),
            off_typ if type_list_strs else 0,
            len(proto_list),
            off_pro if proto_list else 0,
            len(fld_list),
            off_fld if fld_list else 0,
            len(mth_list),
            off_mth if mth_list else 0,
            len(self.classes),
            off_cls if self.classes else 0,
            file_size - data_off,
            data_off,
        )
        buf[12:32] = hashlib.sha1(buf[32:]).digest()
        struct.pack_into("<I", buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)
        return bytes(buf)


# ---------------------------------------------------------------------------
# High-level symbolic Dalvik Assembler (works with both DexBuilder & DexMutator)
# ---------------------------------------------------------------------------

class Asm:
    """Symbolic Dalvik bytecode assembler with automatic pool registration and labels."""

    def __init__(self, target):
        # target can be DexBuilder or DexMutator
        self.target = target
        self._is_builder = isinstance(target, DexBuilder)
        self._ops: List[Tuple[str, tuple]] = []
        self._labels: Dict[str, int] = {}
        self._tries: List[Tuple[str, str, List[Tuple[str, str]], Optional[str]]] = []
        self._u = 0

    def _reg_str(self, s: str):
        return self.target.add_str(s) if self._is_builder else self.target.ensure_string(s)

    def _reg_type(self, t: str):
        return self.target.add_type(t) if self._is_builder else self.target.ensure_type(t)

    def _reg_fld(self, cls: str, name: str, typ: str):
        return self.target.add_field(cls, name, typ) if self._is_builder else self.target.ensure_field(cls, name, typ)

    def _reg_mth(self, cls: str, name: str, ret: str, params: Tuple[str, ...]):
        return (
            self.target.add_method_ref(cls, name, ret, params)
            if self._is_builder
            else self.target.ensure_method(cls, name, ret, params)
        )

    def _emit(self, ulen: int, kind: str, *args) -> "Asm":
        self._ops.append((kind, (self._u, *args)))
        self._u += ulen
        return self

    def label(self, name: str) -> "Asm":
        assert name not in self._labels, f"Duplicate label {name}"
        self._labels[name] = self._u
        return self

    def try_catch(self, start_lbl: str, end_lbl: str, pairs: Optional[List[Tuple[str, str]]] = None, catch_all: Optional[str] = None) -> "Asm":
        pairs = pairs or []
        for tdesc, _ in pairs:
            self._reg_type(tdesc)
        self._tries.append((start_lbl, end_lbl, pairs, catch_all))
        return self

    def nop(self) -> "Asm": return self._emit(1, "u1", 0x0000)
    def return_void(self) -> "Asm": return self._emit(1, "u1", 0x000E)
    def return_val(self, r: int) -> "Asm": return self._emit(1, "u1", 0x0F | (r << 8))
    def return_wide(self, r: int) -> "Asm": return self._emit(1, "u1", 0x10 | (r << 8))
    def return_obj(self, r: int) -> "Asm": return self._emit(1, "u1", 0x11 | (r << 8))
    def move_result(self, r: int) -> "Asm": return self._emit(1, "u1", 0x0A | (r << 8))
    def move_result_wide(self, r: int) -> "Asm": return self._emit(1, "u1", 0x0B | (r << 8))
    def move_result_obj(self, r: int) -> "Asm": return self._emit(1, "u1", 0x0C | (r << 8))
    def move_exception(self, r: int) -> "Asm": return self._emit(1, "u1", 0x0D | (r << 8))
    def move_obj(self, dst: int, src: int) -> "Asm":
        assert dst < 16 and src < 16
        return self._emit(1, "u1", 0x07 | (dst << 8) | (src << 12))

    def const_4(self, r: int, imm: int) -> "Asm":
        assert r < 16 and -8 <= imm <= 7
        return self._emit(1, "u1", 0x12 | (r << 8) | ((imm & 0xF) << 12))

    def const_16(self, r: int, imm: int) -> "Asm":
        return self._emit(2, "u2", 0x13 | (r << 8), imm & 0xFFFF)

    def const_wide_16(self, r: int, imm: int) -> "Asm":
        return self._emit(2, "u2", 0x16 | (r << 8), imm & 0xFFFF)

    def cmp_long(self, dst: int, a: int, b: int) -> "Asm":
        return self._emit(2, "u2", 0x31 | (dst << 8), (b << 8) | a)

    def const_str(self, r: int, s: str) -> "Asm":
        return self._emit(2, "str", r, self._reg_str(s))

    def goto(self, lbl: str) -> "Asm":
        return self._emit(2, "br16", 0x0029, lbl)

    def new_instance(self, r: int, typ: str) -> "Asm":
        return self._emit(2, "type", 0x22 | (r << 8), self._reg_type(typ))

    def check_cast(self, r: int, typ: str) -> "Asm":
        return self._emit(2, "type", 0x1F | (r << 8), self._reg_type(typ))

    def _ifz(self, op: int, r: int, lbl: str) -> "Asm":
        return self._emit(2, "br16", op | (r << 8), lbl)

    def if_eqz(self, r: int, lbl: str) -> "Asm": return self._ifz(0x38, r, lbl)
    def if_nez(self, r: int, lbl: str) -> "Asm": return self._ifz(0x39, r, lbl)
    def if_ltz(self, r: int, lbl: str) -> "Asm": return self._ifz(0x3A, r, lbl)
    def if_lez(self, r: int, lbl: str) -> "Asm": return self._ifz(0x3D, r, lbl)

    def _f22(self, op: int, a: int, b: int, cls: str, fn: str, ft: str) -> "Asm":
        assert a < 16 and b < 16
        return self._emit(2, "fld", op | (a << 8) | (b << 12), self._reg_fld(cls, fn, ft))

    def iget_wide(self, dst: int, obj: int, cls: str, fn: str, ft: str) -> "Asm": return self._f22(0x53, dst, obj, cls, fn, ft)
    def iget_obj(self, dst: int, obj: int, cls: str, fn: str, ft: str) -> "Asm": return self._f22(0x54, dst, obj, cls, fn, ft)
    def iput_wide(self, src: int, obj: int, cls: str, fn: str, ft: str) -> "Asm": return self._f22(0x5A, src, obj, cls, fn, ft)

    def sget_obj(self, dst: int, cls: str, fn: str, ft: str) -> "Asm":
        return self._emit(2, "fld", 0x62 | (dst << 8), self._reg_fld(cls, fn, ft))

    def sput_obj(self, src: int, cls: str, fn: str, ft: str) -> "Asm":
        return self._emit(2, "fld", 0x69 | (src << 8), self._reg_fld(cls, fn, ft))

    def _inv(self, op: int, regs: List[int], cls: str, name: str, ret: str, params: Tuple[str, ...]) -> "Asm":
        assert len(regs) <= 5 and all(0 <= r < 16 for r in regs)
        return self._emit(3, "mth", op, regs, self._reg_mth(cls, name, ret, params))

    def invoke_virtual(self, regs: List[int], cls: str, name: str, ret: str, params: Tuple[str, ...]) -> "Asm":
        return self._inv(0x6E, regs, cls, name, ret, params)

    def invoke_super(self, regs: List[int], cls: str, name: str, ret: str, params: Tuple[str, ...]) -> "Asm":
        return self._inv(0x6F, regs, cls, name, ret, params)

    def invoke_direct(self, regs: List[int], cls: str, name: str, ret: str, params: Tuple[str, ...]) -> "Asm":
        return self._inv(0x70, regs, cls, name, ret, params)

    def invoke_static(self, regs: List[int], cls: str, name: str, ret: str, params: Tuple[str, ...]) -> "Asm":
        return self._inv(0x71, regs, cls, name, ret, params)

    def assemble(self, ctx: Optional[dict] = None) -> Tuple[List[int], List[Tuple[int, int, int]], List[Tuple[List[Tuple[str, int]], Optional[int]]]]:
        units: List[int] = []
        for kind, data in self._ops:
            u = data[0]
            if kind == "u1":
                units.append(data[1])
            elif kind == "u2":
                units.extend((data[1], data[2]))
            elif kind == "str":
                skey = data[2]
                sid = ctx["s"][skey] if ctx is not None else skey
                units.extend((0x1A | (data[1] << 8), sid))
            elif kind == "type":
                tkey = data[2]
                tid = ctx["t"][tkey] if ctx is not None else tkey
                units.extend((data[1], tid))
            elif kind == "fld":
                fkey = data[2]
                fid = ctx["f"][fkey] if ctx is not None else fkey
                units.extend((data[1], fid))
            elif kind == "mth":
                op, regs, mkey = data[1], data[2], data[3]
                mid = ctx["m"][mkey] if ctx is not None else mkey
                n = len(regs)
                p = (list(regs) + [0] * 5)[:5]
                units.extend((op | (((n << 4) | p[4]) << 8), mid, p[0] | (p[1] << 4) | (p[2] << 8) | (p[3] << 12)))
            elif kind == "br16":
                rel = self._labels[data[2]] - u
                assert -32768 <= rel <= 32767
                units.extend((data[1], rel & 0xFFFF))
            else:
                raise ValueError(kind)

        tries: List[Tuple[int, int, int]] = []
        handlers: List[Tuple[List[Tuple[str, int]], Optional[int]]] = []
        for s_lbl, e_lbl, pairs, ca_lbl in self._tries:
            sa = self._labels[s_lbl]
            ea = self._labels[e_lbl]
            hp = [(td, self._labels[hl]) for td, hl in pairs]
            ca = self._labels[ca_lbl] if ca_lbl is not None else None
            handlers.append((hp, ca))
            tries.append((sa, ea - sa, len(handlers) - 1))
        return units, tries, handlers

    def units(self) -> List[int]:
        assert not self._tries
        return self.assemble(None)[0]
