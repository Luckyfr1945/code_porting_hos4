#!/usr/bin/env python3
"""Round 3 ROM cleanup:
1. Move product/app/MSA-Global (com.miui.msa.global ads/telemetry) to work/debloat-backup.
2. Clamp Rust logger::init max_level to LevelFilter::Warn (2) in system & product liblogger.dylib.so
   so hyos_spawner / hyper_launcher_app stop flooding logcat with D/I trace lines.
3. Silence unconditional Slog.i/Slog.d calls in SchedBoost (miui-services.jar classes2.dex),
   keeping mOperationLog & Slog.w/Slog.e intact.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import struct
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dex_mutator import DexMutator, _decode_insns, decode_mutf8_item, verify_dex_strict

ROOT = Path("/home/kiki/port-rom/work")
ROM = ROOT / "port/ROM"
BACKUP = ROOT / "backups/rom-r3-cleanup-20261129"
DEBLOAT_BACKUP = ROOT / "debloat-backup"
REPORTS_DEBLOAT = ROOT / "reports/debloat-light.json"
PKG_DEBLOAT = ROOT / "recovery-package/DEBLOAT-LIGHT.json"


def backup_once(rel: str) -> Path:
    src = ROM / rel
    dst = BACKUP / rel
    if not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return src


def debloat_msa_global() -> dict:
    rel = "product/app/MSA-Global"
    src = ROM / rel
    dst = DEBLOAT_BACKUP / rel
    if src.exists():
        if dst.exists():
            raise FileExistsError(f"Both ROM and debloat-backup contain {rel}")
        size = sum(p.stat().st_size for p in src.rglob("*") if p.is_file())
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
    elif dst.exists():
        size = sum(p.stat().st_size for p in dst.rglob("*") if p.is_file())
    else:
        raise FileNotFoundError(f"Missing {rel} in both ROM and debloat-backup")

    for jpath in (REPORTS_DEBLOAT, PKG_DEBLOAT):
        if jpath.exists():
            data = json.loads(jpath.read_text(encoding="utf-8"))
            removed = data.setdefault("removed", [])
            if not any(item.get("directory") == rel for item in removed):
                removed.append({
                    "directory": rel,
                    "app": "MIUI System Ads (com.miui.msa.global)",
                    "bytes": size,
                })
                data["uncompressed_bytes_removed"] = sum(int(item["bytes"]) for item in removed)
                jpath.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {"msa_bytes_removed": size}


def patch_rust_logger_warn() -> dict:
    # Inside _RNvCsebhzXdLoaS_6logger4init: 0x1f58 changes `csel x9, xzr, x9, eq` (0x9a8903e9)
    # to `movz x9, #2` (0xd2800049 = LevelFilter::Warn) before storing Config.max_level.
    PATCH_OFF = 0x1F58
    ORIG_WORD = 0x9A8903E9
    NEW_WORD = 0xD2800049

    patched = 0
    for rel in ("system/system/lib64/liblogger.dylib.so", "product/lib64/liblogger.dylib.so"):
        so = backup_once(rel)
        data = bytearray(so.read_bytes())
        assert struct.unpack_from("<II", data, 0x1F50) == (0xF100193F, 0xF90033FF), f"Context mismatch in {rel}"
        assert struct.unpack_from("<I", data, 0x1F5C)[0] == 0xA90123E9, f"Post-ctx mismatch in {rel}"
        cur = struct.unpack_from("<I", data, PATCH_OFF)[0]
        if cur != NEW_WORD:
            assert cur == ORIG_WORD, f"Unexpected insn at {hex(PATCH_OFF)} in {rel}: {hex(cur)}"
            struct.pack_into("<I", data, PATCH_OFF, NEW_WORD)
            so.write_bytes(data)
            patched += 1
    return {"liblogger_patched": patched}


def _rewrite_zip_payloads(path: Path, replacements: dict[str, bytes]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with zipfile.ZipFile(path, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for item in zin.infolist():
            data = replacements.get(item.filename)
            if data is None:
                data = zin.read(item.filename)
            zi = zipfile.ZipInfo(item.filename)
            zi.date_time = item.date_time
            zi.compress_type = item.compress_type
            zi.external_attr = item.external_attr
            if zi.compress_type == zipfile.ZIP_STORED and item.filename.endswith((".dex", ".arsc", ".so")):
                hdr_end = zout.fp.tell() + 30 + len(zi.filename.encode("utf-8"))
                pad = (4 - (hdr_end & 3)) & 3
                if pad:
                    zi.extra = b"\x00" * pad
            zout.writestr(zi, data)
    tmp.replace(path)


def patch_schedboost_slog() -> dict:
    rel = "system_ext/framework/miui-services.jar"
    jar = backup_once(rel)
    with zipfile.ZipFile(jar, "r") as zf:
        raw = zf.read("classes2.dex")
    d = DexMutator(raw)

    def _s(idx: int) -> str:
        return decode_mutf8_item(d.strings[idx])

    def _t(idx: int) -> str:
        return _s(d.types[idx])

    slog_ids = {
        idx for idx, (c, _, n) in enumerate(d.methods)
        if _t(c) == "Landroid/util/Slog;" and _s(n) in ("i", "d")
    }
    target_classes = {
        "Lcom/miui/server/mirim/policy/sched_policy/QcomSchedBoost;",
        "Lcom/miui/server/mirim/policy/sched_policy/ThreadAffinity;",
        "Lcom/miui/server/mirim/policy/sched_policy/ThreadSched;",
        "Lcom/miui/server/mirim/policy/sched_policy/SchedBoostService;",
    }

    patched_calls = 0
    patched_methods = 0
    for cdef in d.class_defs:
        cname = _t(cdef[0])
        if cname not in target_classes or not cdef[6]:
            continue
        cd = d.class_data_by_off[cdef[6]]
        for entry in cd["dmethods"] + cd["vmethods"]:
            coff = entry[2]
            if coff == 0:
                continue
            ci = d.code_by_off[coff].clone()
            insns = _decode_insns(ci.units)
            nop_offsets = []
            for idx, (at_u, _, words) in enumerate(insns):
                if (words[0] & 0xFF) == 0x71 and words[1] in slog_ids:
                    nxt_op = (insns[idx + 1][2][0] & 0xFF) if idx + 1 < len(insns) else None
                    assert nxt_op != 0x0A, f"Unexpected move-result after Slog in {cname} @{at_u}"
                    nop_offsets.append(at_u)
            if nop_offsets:
                ci.debug_info_off = 0
                for at_u in nop_offsets:
                    ci.units[at_u:at_u + 3] = [0x0000, 0x0000, 0x0000]
                synth_key = -(len(d.edited_codes) + 1)
                d.edited_codes[synth_key] = {
                    "code": ci,
                    "prefix": [],
                    "replace": 0,
                    "at_u": 0,
                    "drop_debug": True,
                }
                entry[2] = synth_key
                patched_methods += 1
                patched_calls += len(nop_offsets)

    if patched_calls:
        new_dex = d.build()
        verify_dex_strict(new_dex)
        _rewrite_zip_payloads(jar, {"classes2.dex": new_dex})

    return {"schedboost_methods_patched": patched_methods, "schedboost_slog_nops": patched_calls}


def main() -> None:
    BACKUP.mkdir(parents=True, exist_ok=True)
    res = {
        "debloat": debloat_msa_global(),
        "liblogger": patch_rust_logger_warn(),
        "schedboost": patch_schedboost_slog(),
    }
    for k, v in res.items():
        print(f"[OK] {k}: {v}")


if __name__ == "__main__":
    main()
