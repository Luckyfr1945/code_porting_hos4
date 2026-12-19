#!/usr/bin/env python3
"""2026-12-01: Fix [LLions] HyperOS File Manager missing privacy screen / permission prompt loop."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path("/home/kiki/port-rom")
SCRIPTS_DIR = REPO_ROOT / "work" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import dex_mutator as dm
from apply_f4_charge_smooth_clean import rewrite_apk_preserving_sigblock
from apply_freestyle_cc_20261123 import verify_apk
from integrate_llions_gallery_filemanager_20261201 import FILEMANAGER_DIR, FILEMANAGER_DST, FILEMANAGER_SRC, aapt2_badging, ensure_dir_mtime_ge_apk
from integrate_thememanager_appvault_20261201 import sha256_bytes, strip_stale_metadata, sync_file

JADX = REPO_ROOT / "work" / "tools" / "jadx-1.5.6" / "bin" / "jadx"
REPORT_PATH = REPO_ROOT / "work" / "reports" / "llions-filemanager-fix-20261201.json"


def jadx_single(apk_path: Path, class_names: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="ki-jadx-fm-") as td:
        out_dir = Path(td) / "out"
        for cls in class_names:
            subprocess.run(
                [str(JADX), "-d", str(out_dir), "--no-res", "--single-class", cls, str(apk_path)],
                check=True,
                capture_output=True,
            )
            java_file = out_dir / "sources" / (cls.replace(".", "/") + ".java")
            assert java_file.is_file(), f"Missing jadx output for {cls}"
            out[cls] = java_file.read_text(encoding="utf-8")
    return out


def patch_classes_dex(c0_orig: bytes) -> bytes:
    m = dm.DexMutator(c0_orig)

    # 1-2. Default PrivacySwitch & DataConsumptionSwitch to true because [LLions] removes fe.intent.action.PRIVACY.
    for method_name in ("getPrivacySwitch", "getDataConsumptionSwitch"):
        _, _, coff = m._find_method_entry("Lcom/android/fileexplorer/model/SettingManager;", method_name, "Z", ())
        ci = m.code_by_off[coff]
        assert len(ci.units) == 12 and ci.units[6] == 0x0212, f"Unexpected {method_name} units: {ci.units}"
        m.patch_method_at(
            "Lcom/android/fileexplorer/model/SettingManager;",
            method_name,
            "Z",
            (),
            [0x1212],
            at_u=6,
            replace_units=1,
        )

    # 3. Bypass missing fe.intent.action.PRIVACY activity in HomeBaseActivity.checkNextCase unconditionally.
    _, _, coff = m._find_method_entry(
        "Lcom/android/fileexplorer/activity/navigator/HomeBaseActivity;",
        "checkNextCase",
        "V",
        ("Landroid/os/Bundle;", "Z"),
    )
    ci = m.code_by_off[coff]
    assert len(ci.units) == 42 and ci.units[0] == 0x0338 and ci.units[1] == 0x0017, (
        f"Unexpected checkNextCase units: len={len(ci.units)} head={ci.units[:6]}"
    )
    assert len(ci.tries) == 0
    m.patch_method_at(
        "Lcom/android/fileexplorer/activity/navigator/HomeBaseActivity;",
        "checkNextCase",
        "V",
        ("Landroid/os/Bundle;", "Z"),
        [],
        at_u=0,
        replace_units=23,
    )

    # 4. Launch SettingActivity directly instead of missing global.pad.intent.action.setting in [LLions] CN manifest.
    _, _, coff = m._find_method_entry(
        "Lcom/android/fileexplorer/model/Util;",
        "startSettings",
        "V",
        ("Landroid/app/Activity;",),
    )
    ci = m.code_by_off[coff]
    assert len(ci.units) == 62 and ci.units[3] == 0x0063 and ci.units[5] == 0x0038 and ci.units[6] == 0x0015, (
        f"Unexpected startSettings units: len={len(ci.units)} head={ci.units[:10]}"
    )
    assert len(ci.tries) == 0
    m.patch_method_at(
        "Lcom/android/fileexplorer/model/Util;",
        "startSettings",
        "V",
        ("Landroid/app/Activity;",),
        [],
        at_u=5,
        replace_units=21,
    )

    patched = m.build()
    dm.verify_dex_strict(patched)
    return patched


def main() -> None:
    assert FILEMANAGER_SRC.is_file(), f"Missing source: {FILEMANAGER_SRC}"

    with zipfile.ZipFile(FILEMANAGER_SRC, "r") as zf:
        c0_orig = zf.read("classes.dex")

    c0_patched = patch_classes_dex(c0_orig)

    with tempfile.TemporaryDirectory(prefix="ki-fm-fix-") as td:
        tmp_apk = Path(td) / "MIUIFileExplorerGlobal.apk"
        rewrite_apk_preserving_sigblock(FILEMANAGER_SRC, tmp_apk, {"classes.dex": c0_patched})
        tmp_verify = verify_apk(tmp_apk)

        jadx_out = jadx_single(
            tmp_apk,
            [
                "com.android.fileexplorer.model.SettingManager",
                "com.android.fileexplorer.activity.navigator.HomeBaseActivity",
                "com.android.fileexplorer.model.Util",
            ],
        )
        sm_java = jadx_out["com.android.fileexplorer.model.SettingManager"]
        hb_java = jadx_out["com.android.fileexplorer.activity.navigator.HomeBaseActivity"]
        ut_java = jadx_out["com.android.fileexplorer.model.Util"]
        assert "getBoolean(PRIVACY_SWITCH, true)" in sm_java, "PrivacySwitch default not true in jadx output"
        assert "getBoolean(DATA_CONSUMPTION_SWITCH, true)" in sm_java, "DataConsumptionSwitch default not true in jadx output"
        assert "startGlobalPrivacy" not in hb_java, "startGlobalPrivacy still referenced in HomeBaseActivity"
        assert "checkReadExternalStoragePermission" in hb_java and "onCreateImpl" in hb_java, (
            "checkNextCase body unexpected in jadx output"
        )
        assert "global.pad.intent.action.setting" not in ut_java and "SettingActivity.class" in ut_java, (
            "startSettings still targets global.pad.intent.action.setting"
        )

        out_bytes = tmp_apk.read_bytes()

    changed = sync_file(FILEMANAGER_DST, out_bytes, 0o644)

    stale_lib = FILEMANAGER_DIR / "lib"
    removed_stale_lib = False
    if stale_lib.exists():
        shutil.rmtree(stale_lib)
        removed_stale_lib = True

    strip_stale_metadata(FILEMANAGER_DIR, FILEMANAGER_DST)
    bumped_mtime = ensure_dir_mtime_ge_apk(FILEMANAGER_DIR, FILEMANAGER_DST)

    verify = verify_apk(FILEMANAGER_DST)
    badge = aapt2_badging(FILEMANAGER_DST)
    assert badge["package"] == "com.android.fileexplorer", badge
    assert badge["versionCode"] == "9232", badge
    assert badge["versionName"] == "LION-9.2.3.2", badge
    assert not (FILEMANAGER_DIR / "oat").exists()
    assert not (FILEMANAGER_DIR / "lib").exists()
    assert FILEMANAGER_DIR.stat().st_mtime >= FILEMANAGER_DST.stat().st_mtime

    report = {
        "src": str(FILEMANAGER_SRC),
        "dst": str(FILEMANAGER_DST),
        "changed": changed,
        "size": len(out_bytes),
        "sha256": sha256_bytes(out_bytes),
        "classes_dex_sha256": sha256_bytes(c0_patched),
        "removed_stale_lib": removed_stale_lib,
        "bumped_dir_mtime": bumped_mtime,
        "badging": badge,
        "tmp_verify": tmp_verify,
        "verify": verify,
        "jadx_verified": True,
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
