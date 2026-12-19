#!/usr/bin/env python3
"""Reversibly remove MIUISystemAppUpdater (com.xiaomi.discover) and hide
'Pembaruan aplikasi sistem' (R.id.system_apps_updater) from Settings & Settings Search.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import zipfile

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import dex_mutator as dm  # noqa: E402
from apply_freestyle_cc_20261123 import verify_apk  # noqa: E402
from apply_island_glow_toggle_20261201 import rewrite_apk_preserving_sigblock  # noqa: E402

WORK = Path("/home/kiki/port-rom/work")
ROM = WORK / "port/ROM"
DEBLOAT_REL = "product/app/MIUISystemAppUpdater"
DEBLOAT_BACKUP = WORK / "debloat-backup"
SETTINGS_APK = ROM / "system_ext/priv-app/Settings/Settings.apk"
BACKUP_APK = WORK / "backups/remove-sysapp-updater-20261202/Settings.apk"
REPORT = WORK / "reports/remove-sysapp-updater-20261202.json"
REPORTS_DEBLOAT = WORK / "reports/debloat-light.json"
PKG_DEBLOAT = WORK / "recovery-package/DEBLOAT-LIGHT.json"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _s(d: dm.DexMutator, idx: int) -> str:
    return dm.decode_mutf8_item(d.strings[idx])


def _f(d: dm.DexMutator, idx: int) -> tuple[str, str]:
    ci, _, ni = d.fields[idx]
    return _s(d, d.types[ci]), _s(d, ni)


def _m(d: dm.DexMutator, idx: int) -> tuple[str, str]:
    ci, _, ni = d.methods[idx]
    return _s(d, d.types[ci]), _s(d, ni)


def _assert_not_in_tries(ci: dm.CodeItem, start_u: int, end_u: int) -> None:
    for t in ci.tries:
        t_end = t.start_addr + t.insn_count
        assert t_end <= start_u or t.start_addr >= end_u, (
            f"Try block [{t.start_addr}..{t_end}) overlaps [{start_u}..{end_u})"
        )


def _schedule_ci(d: dm.DexMutator, entry: list, ci: dm.CodeItem) -> None:
    ci.debug_info_off = 0
    k = -(len(d.edited_codes) + 1)
    d.edited_codes[k] = {"code": ci, "prefix": [], "replace": 0, "at_u": 0, "drop_debug": True}
    entry[2] = k


def debloat_system_app_updater() -> dict:
    src = ROM / DEBLOAT_REL
    dst = DEBLOAT_BACKUP / DEBLOAT_REL
    if src.exists():
        if dst.exists():
            raise FileExistsError(f"Both ROM and debloat-backup contain {DEBLOAT_REL}")
        size = sum(p.stat().st_size for p in src.rglob("*") if p.is_file())
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        moved = True
    elif dst.exists():
        size = sum(p.stat().st_size for p in dst.rglob("*") if p.is_file())
        moved = False
    else:
        raise FileNotFoundError(f"Missing {DEBLOAT_REL} in both ROM and debloat-backup")

    for jpath in (REPORTS_DEBLOAT, PKG_DEBLOAT):
        if jpath.exists():
            data = json.loads(jpath.read_text(encoding="utf-8"))
            removed = data.setdefault("removed", [])
            if not any(item.get("directory") == DEBLOAT_REL for item in removed):
                removed.append({
                    "directory": DEBLOAT_REL,
                    "app": "System apps updater (com.xiaomi.discover)",
                    "bytes": size,
                })
                data["uncompressed_bytes_removed"] = sum(int(item["bytes"]) for item in removed)
                jpath.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {"directory": DEBLOAT_REL, "bytes": size, "moved": moved}


def patch_settings_apk() -> dict:
    assert SETTINGS_APK.is_file(), f"Missing {SETTINGS_APK}"
    if not BACKUP_APK.exists():
        BACKUP_APK.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SETTINGS_APK, BACKUP_APK)

    before_sha = _sha256(SETTINGS_APK)
    with zipfile.ZipFile(SETTINGS_APK, "r") as zf:
        c2_raw = zf.read("classes2.dex")
        c3_raw = zf.read("classes3.dex")

    # 1. classes2.dex: MiuiSettings.updateHeaderList(List) -> unconditionally remove R.id.system_apps_updater
    d2 = dm.DexMutator(c2_raw)
    e_hdr = d2._find_method_entry("Lcom/android/settings/MiuiSettings;", "updateHeaderList", "V", ("Ljava/util/List;",))
    ci_hdr = d2.code_by_off[e_hdr[2]].clone()
    u2 = ci_hdr.units
    assert _f(d2, u2[279]) == ("Lcom/android/settings/R$id;", "system_apps_updater")
    assert _f(d2, u2[283]) == ("Lmiui/os/Build;", "IS_GLOBAL_BUILD")
    assert _m(d2, u2[287]) == ("Ljava/util/List;", "remove")
    _assert_not_in_tries(ci_hdr, 284, 286)
    if u2[284:286] == [0x0000, 0x0000]:
        hdr_patched = False
    else:
        assert u2[284:286] == [0x0A39, 0x0340], f"Unexpected if-nez at 284: {[hex(x) for x in u2[284:286]]}"
        u2[284:286] = [0x0000, 0x0000]
        _schedule_ci(d2, e_hdr, ci_hdr)
        hdr_patched = True

    # 2. classes3.dex: OtherSettingsUpdateHelper.update + SystemAppsUpdaterTree.initialize
    d3 = dm.DexMutator(c3_raw)
    e_oth = d3._find_method_entry(
        "Lcom/android/settings/search/OtherSettingsUpdateHelper;",
        "update",
        "V",
        ("Landroid/content/Context;", "Ljava/util/ArrayList;"),
    )
    ci_oth = d3.code_by_off[e_oth[2]].clone()
    u3 = ci_oth.units
    assert _f(d3, u3[218]) == ("Lmiui/os/Build;", "IS_GLOBAL_BUILD")
    assert _s(d3, u3[222]) == "system_apps_updater"
    assert _m(d3, u3[224]) == ("Lcom/android/settings/search/BaseSearchUpdateHelper;", "hideByResource")
    _assert_not_in_tries(ci_oth, 219, 221)
    if u3[219:221] == [0x0000, 0x0000]:
        oth_patched = False
    else:
        assert u3[219:221] == [0x0139, 0x0007], f"Unexpected if-nez at 219: {[hex(x) for x in u3[219:221]]}"
        u3[219:221] = [0x0000, 0x0000]
        _schedule_ci(d3, e_oth, ci_oth)
        oth_patched = True

    e_tree = d3._find_method_entry(
        "Lcom/android/settings/search/tree/SystemAppsUpdaterTree;", "initialize", "Z", ()
    )
    ci_tree = d3.code_by_off[e_tree[2]].clone()
    assert ci_tree.ins_size == 1 and not ci_tree.tries
    if ci_tree.units == [0x1012, 0x000F] and ci_tree.registers_size == 1:
        tree_patched = False
    else:
        assert len(ci_tree.units) == 15 and _f(d3, ci_tree.units[1]) == ("Lmiui/os/Build;", "IS_INTERNATIONAL_BUILD")
        ci_tree.registers_size = 1
        ci_tree.outs_size = 0
        ci_tree.units = [0x1012, 0x000F]  # const/4 v0, 1; return v0
        _schedule_ci(d3, e_tree, ci_tree)
        tree_patched = True

    overrides: dict[str, bytes] = {}
    if hdr_patched:
        new_c2 = d2.build()
        dm.verify_dex_strict(new_c2)
        overrides["classes2.dex"] = new_c2
    if oth_patched or tree_patched:
        new_c3 = d3.build()
        dm.verify_dex_strict(new_c3)
        overrides["classes3.dex"] = new_c3

    if overrides:
        with tempfile.TemporaryDirectory(prefix="ki-settings-patch-") as td:
            tmp_apk = Path(td) / "Settings.apk"
            rewrite_apk_preserving_sigblock(SETTINGS_APK, tmp_apk, overrides)
            shutil.copyfile(tmp_apk, SETTINGS_APK)
            os.chmod(SETTINGS_APK, 0o644)
        shutil.rmtree(SETTINGS_APK.parent / "oat", ignore_errors=True)
        fsv = SETTINGS_APK.with_name(SETTINGS_APK.name + ".fsv_meta")
        if fsv.exists():
            fsv.unlink()
        os.utime(SETTINGS_APK.parent, None)

    vinfo = verify_apk(SETTINGS_APK)
    assert vinfo["has_v2_sig_block"] and vinfo["misaligned_stored"] == 0, f"Settings.apk verify failed: {vinfo}"
    with zipfile.ZipFile(SETTINGS_APK, "r") as zchk:
        for dn in ("classes2.dex", "classes3.dex"):
            dm.verify_dex_strict(zchk.read(dn))

    return {
        "apk": str(SETTINGS_APK),
        "before_sha256": before_sha,
        "after_sha256": _sha256(SETTINGS_APK),
        "patched": {
            "MiuiSettings.updateHeaderList": hdr_patched,
            "OtherSettingsUpdateHelper.update": oth_patched,
            "SystemAppsUpdaterTree.initialize": tree_patched,
        },
        "verify": vinfo,
    }


def main() -> None:
    report = {
        "debloat": debloat_system_app_updater(),
        "settings": patch_settings_apk(),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
