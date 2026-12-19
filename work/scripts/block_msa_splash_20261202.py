#!/usr/bin/env python3
"""Harden miui-services.jar (SplashScreenServiceDelegate) so system_server never
binds com.miui.msa.global / SplashScreenService or intercepts app launches with splash ads.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dex_mutator import DexMutator, verify_dex_strict

ROOT = Path("/home/kiki/port-rom/work")
REL = "system_ext/framework/miui-services.jar"
JAR = ROOT / "port/ROM" / REL
BACKUP = ROOT / "backups/msa-splash-block-20261202/miui-services.jar"
REPORT = ROOT / "reports/msa-splash-block-20261202.json"

CLS = "Lcom/miui/server/SplashScreenServiceDelegate;"
RET_VOID = 0x000E
RET_OBJ_V1 = 0x0111  # regs == ins == 3 -> p1 (intent) is v1
METHODS = [
    ("registerReceiver", "V", (), RET_VOID, 1, 14, 0x001A),
    ("bindService", "V", (), RET_VOID, 1, 6, 0x5054),
    ("delayToBindServiceAfterBootCompleted", "V", (), RET_VOID, 1, 4, 0x0063),
    ("delayToRebindService", "V", (), RET_VOID, 1, 4, 0x1070),
    ("delayToRebindService", "V", ("J", "Z"), RET_VOID, 4, 7, 0x3054),
    (
        "requestSplashScreen",
        "Landroid/content/Intent;",
        ("Landroid/content/Intent;", "Landroid/content/pm/ActivityInfo;"),
        RET_OBJ_V1,
        3,
        13,
        0x001B,
    ),
]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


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


def main() -> None:
    assert JAR.is_file(), f"Missing {JAR}"
    if not BACKUP.exists():
        BACKUP.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(JAR, BACKUP)

    before_sha = _sha256(JAR)
    with zipfile.ZipFile(JAR, "r") as zf:
        raw = zf.read("classes2.dex")
    d = DexMutator(raw)

    patched: list[str] = []
    already: list[str] = []
    for name, ret, params, insn, exp_ins, exp_regs, exp_head in METHODS:
        entry = d._find_method_entry(CLS, name, ret, params)
        ci = d.code_by_off[entry[2]]
        assert ci.ins_size == exp_ins, f"ins_size mismatch on {name}{params}: {ci.ins_size}"
        sig = f"{name}({''.join(params)}){ret}"
        if ci.units == [insn] and not ci.tries and ci.registers_size == exp_ins:
            already.append(sig)
            continue
        assert ci.registers_size == exp_regs and ci.units[0] == exp_head, (
            f"Unexpected state on {sig}: regs={ci.registers_size} head={hex(ci.units[0])}"
        )
        new_ci = ci.clone()
        new_ci.registers_size = exp_ins
        new_ci.outs_size = 0
        new_ci.debug_info_off = 0
        new_ci.units = [insn]
        new_ci.tries = []
        new_ci.handlers = []
        synth_key = -(len(d.edited_codes) + 1)
        d.edited_codes[synth_key] = {
            "code": new_ci,
            "prefix": [],
            "replace": 0,
            "at_u": 0,
            "drop_debug": True,
        }
        entry[2] = synth_key
        patched.append(sig)

    if patched:
        new_dex = d.build()
        verify_dex_strict(new_dex)
        _rewrite_zip_payloads(JAR, {"classes2.dex": new_dex})

    # Post-check every target method in jar on disk
    with zipfile.ZipFile(JAR, "r") as zf:
        check_raw = zf.read("classes2.dex")
    verify_dex_strict(check_raw)
    cdex = DexMutator(check_raw)
    for name, ret, params, insn, exp_ins, *_ in METHODS:
        entry = cdex._find_method_entry(CLS, name, ret, params)
        ci = cdex.code_by_off[entry[2]]
        assert ci.units == [insn] and not ci.tries and ci.registers_size == exp_ins

    after_sha = _sha256(JAR)
    report = {
        "target": REL,
        "backup": str(BACKUP),
        "before_sha256": before_sha,
        "after_sha256": after_sha,
        "patched": patched,
        "already_patched": already,
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
