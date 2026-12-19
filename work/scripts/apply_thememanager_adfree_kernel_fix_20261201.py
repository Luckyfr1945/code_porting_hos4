#!/usr/bin/env python3
"""2026-12-01: Remove remaining ThemeManagerV7 ad triggers & fix Settings kernel version parser."""

from __future__ import annotations

import json
import os
import re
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
from integrate_thememanager_appvault_20261201 import sha256_bytes, strip_stale_metadata, sync_file

JADX = REPO_ROOT / "work" / "tools" / "jadx-1.5.6" / "bin" / "jadx"

SETTINGS_DIR = REPO_ROOT / "work" / "port" / "ROM" / "system_ext" / "priv-app" / "Settings"
SETTINGS_APK = SETTINGS_DIR / "Settings.apk"

TM_DIR = REPO_ROOT / "work" / "port" / "ROM" / "product" / "app" / "MIUIThemeManagerGlobal"
TM_APK = TM_DIR / "MIUIThemeManagerGlobal.apk"

BACKUP_DIR = REPO_ROOT / "work" / "backups" / "thememanager-adfree-kernel-20261201"
REPORT_PATH = REPO_ROOT / "work" / "reports" / "thememanager-adfree-kernel-20261201.json"

OLD_ID = r"Linux version (\S+) \((\S+?)\) \(.+\) (#\d+) (?:.*?)?((Sun|Mon|Tue|Wed|Thu|Fri|Sat).+)"
NEW_ID = r"Linux version (\S+) \(([^)]+?)\) \(.+\) (#\d+) (?:.*?)?((Sun|Mon|Tue|Wed|Thu|Fri|Sat).+)"
OLD_GLB = r"\w+\s+\w+\s+([^\s]+)\s+\(([^\s@]+(?:@[^\s.]+)?)[^)]*\)\s+\((?:[^(]*\([^)]*\))?[^)]*\)\s+([^\s]+)\s+(?:PREEMPT\s+)?(.+)"
NEW_GLB = r"\w+\s+\w+\s+([^\s]+)\s+\(([^\s@]+(?:@[^\s.]+)?)[^)]*\)\s+\((?:[^(]*\([^)]*\))*[^)]*\)\s+([^\s]+)\s+(?:PREEMPT\s+)?(.+)"

EXPECTED_CLEAN_TM_SHA256 = "808c0750fd6d540b15be9fe4b77b1069c8ab8bda7d7cba4f9df38e21575d501c"


def jadx_single(apk_path: Path, class_names: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="ki-jadx-verify-") as td:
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


def backup_once(apk_path: Path, name: str) -> Path:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    bkp = BACKUP_DIR / name
    if not bkp.exists():
        sync_file(bkp, apk_path.read_bytes(), 0o644)
    return bkp


def patch_settings_kernel_version() -> dict[str, object]:
    assert SETTINGS_APK.is_file(), f"Missing {SETTINGS_APK}"
    backup_path = backup_once(SETTINGS_APK, "Settings.apk")

    with zipfile.ZipFile(SETTINGS_APK, "r") as zin:
        c3_orig = zin.read("classes3.dex")

    m = dm.DexMutator(c3_orig)
    already = NEW_ID in m.decoded_str_to_id and NEW_GLB in m.decoded_str_to_id and OLD_ID not in m.decoded_str_to_id and OLD_GLB not in m.decoded_str_to_id
    changed = False
    if not already:
        assert OLD_ID in m.decoded_str_to_id, "OLD_ID missing in Settings classes3.dex"
        assert OLD_GLB in m.decoded_str_to_id, "OLD_GLB missing in Settings classes3.dex"
        sid_id = m.decoded_str_to_id[OLD_ID]
        sid_glb = m.decoded_str_to_id[OLD_GLB]

        # Ensure these two regex literals belong exclusively to MiuiAboutPhoneUtils.getFormattedKernelVersion.
        refs: set[tuple[str, str]] = set()
        for cd in m.class_defs:
            cdo = cd[6]
            if not cdo:
                continue
            cls = dm.decode_mutf8_item(m.strings[m.types[cd[0]]])
            cdata = m.class_data_by_off[cdo]
            for mid, _, coff in cdata["dmethods"] + cdata["vmethods"]:
                if not coff:
                    continue
                units = m.code_by_off[coff].units
                pos = 0
                while pos < len(units):
                    w = units[pos]
                    if w == 0x0100:
                        pos += 4 + units[pos + 1] * 2
                        continue
                    if w == 0x0200:
                        pos += 2 + units[pos + 1] * 4
                        continue
                    if w == 0x0300:
                        pos += 4 + (units[pos + 1] * units[pos + 2] + 1) // 2
                        continue
                    nu, kind = dm.OP_TABLE[w & 0xFF]
                    if kind == "s16" and units[pos + 1] in (sid_id, sid_glb):
                        refs.add((cls, dm.decode_mutf8_item(m.strings[m.methods[mid][2]])))
                    elif kind == "s32":
                        s32 = units[pos + 1] | (units[pos + 2] << 16)
                        if s32 in (sid_id, sid_glb):
                            refs.add((cls, dm.decode_mutf8_item(m.strings[m.methods[mid][2]])))
                    pos += nu
        assert refs == {("Lcom/android/settings/device/MiuiAboutPhoneUtils;", "getFormattedKernelVersion")}, refs

        m.strings[sid_id] = dm.str_to_mutf8_item(NEW_ID)
        m.strings[sid_glb] = dm.str_to_mutf8_item(NEW_GLB)
        new_c3 = m.build()
        dm.verify_dex_strict(new_c3)

        with tempfile.TemporaryDirectory() as td:
            tmp_apk = Path(td) / "Settings.apk"
            rewrite_apk_preserving_sigblock(SETTINGS_APK, tmp_apk, {"classes3.dex": new_c3})
            new_bytes = tmp_apk.read_bytes()
        changed = sync_file(SETTINGS_APK, new_bytes, 0o644)

    strip_stale_metadata(SETTINGS_DIR, SETTINGS_APK)
    if SETTINGS_DIR.stat().st_mtime < SETTINGS_APK.stat().st_mtime:
        os.utime(SETTINGS_DIR, None)

    v = verify_apk(SETTINGS_APK)
    assert v["misaligned_stored"] == 0 and v["has_v2_sig_block"], v
    java_map = jadx_single(SETTINGS_APK, ["com.android.settings.device.MiuiAboutPhoneUtils"])
    about_java = java_map["com.android.settings.device.MiuiAboutPhoneUtils"]
    assert "([^)]+?)" in about_java, "Missing fixed ID regex in MiuiAboutPhoneUtils"
    assert r"(?:[^(]*\\([^)]*\\))*[^)]*" in about_java, "Missing fixed Global regex in MiuiAboutPhoneUtils"

    sample_proc = (
        "Linux version 4.19.325-Ki-kernel-v1.7 (build-user@build-host 4.19.404R) "
        "(Neutron clang version 24.0.0git (https://github.com/llvm/llvm-project.git f42c87), "
        "Neutron LLD 24.0.0 (https://github.com/llvm/llvm-project.git f42c87)) "
        "#1 SMP PREEMPT Fri Nov 27 20:12:15 WIB 2026"
    )
    assert re.fullmatch(NEW_ID, sample_proc) is not None
    assert re.fullmatch(NEW_GLB, sample_proc) is not None

    return {
        "backup": str(backup_path),
        "apk": str(SETTINGS_APK),
        "changed": changed,
        "verify": v,
        "jadx_verified": True,
    }


def _assert_method_shape(m: dm.DexMutator, cls: str, name: str, ret: str, params: tuple[str, ...], exp_len: int, exp_tries: int = 0) -> None:
    ci = m.code_by_off[m._find_method_entry(cls, name, ret, params)[2]]
    assert len(ci.units) == exp_len and len(ci.tries) == exp_tries, (
        f"Unexpected {cls}->{name}: len={len(ci.units)} tries={len(ci.tries)}"
    )


def _patch_ret_false(m: dm.DexMutator, cls: str, name: str, ret: str, params: tuple[str, ...], exp_len: int) -> None:
    _assert_method_shape(m, cls, name, ret, params, exp_len, 0)
    m.patch_method_at(cls, name, ret, params, [0x0012, 0x000F], at_u=0, replace_units=exp_len)


def _patch_ret_null(m: dm.DexMutator, cls: str, name: str, ret: str, params: tuple[str, ...], exp_len: int) -> None:
    _assert_method_shape(m, cls, name, ret, params, exp_len, 0)
    m.patch_method_at(cls, name, ret, params, [0x0012, 0x0011], at_u=0, replace_units=exp_len)


def _patch_ret_void(m: dm.DexMutator, cls: str, name: str, params: tuple[str, ...], exp_len: int) -> None:
    _assert_method_shape(m, cls, name, "V", params, exp_len, 0)
    m.patch_method_at(cls, name, "V", params, [0x000E], at_u=0, replace_units=exp_len)


def patch_thememanager_adfree() -> dict[str, object]:
    assert TM_APK.is_file(), f"Missing {TM_APK}"
    bkp = BACKUP_DIR / "MIUIThemeManagerGlobal.apk"
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    if not bkp.exists():
        cur_bytes = TM_APK.read_bytes()
        assert sha256_bytes(cur_bytes) == EXPECTED_CLEAN_TM_SHA256, (
            f"Current {TM_APK} does not match clean V7 sha256 {EXPECTED_CLEAN_TM_SHA256}"
        )
        sync_file(bkp, cur_bytes, 0o644)

    with zipfile.ZipFile(bkp, "r") as z:
        c1 = z.read("classes.dex")
        c2 = z.read("classes2.dex")
        c4 = z.read("classes4.dex")

    # 1. classes.dex: disable SplashManager & hard-stub AdUtils ad render/click/tracking methods
    m1 = dm.DexMutator(c1)
    cls_splash = "Lcom/android/thememanager/ad/adopenscreen/SplashManager;"
    _patch_ret_false(m1, cls_splash, "g", "Z", ("Landroid/app/Activity;",), 83)
    _patch_ret_false(m1, cls_splash, "ld6", "Z", ("Landroid/content/Context;",), 41)
    _patch_ret_void(m1, cls_splash, "n7h", (), 42)
    _patch_ret_void(m1, cls_splash, "zurt", ("Landroid/app/Activity;", "Ljava/lang/String;"), 71)

    cls_adutils = "Lcom/android/thememanager/ad/AdUtils;"
    cls_adinfo = "Lcom/android/thememanager/basemodule/ad/model/AdInfo;"
    _patch_ret_false(m1, cls_adutils, "wvg", "Z", (cls_adinfo,), 13)
    _patch_ret_false(
        m1,
        cls_adutils,
        "h",
        "Z",
        (
            "Landroid/app/Activity;",
            cls_adinfo,
            "Landroid/widget/ImageView;",
            "Landroid/widget/ImageView;",
            "I",
            "I",
            "Landroid/widget/TextView;",
            "[Ljava/util/Map;",
        ),
        162,
    )
    _patch_ret_false(
        m1,
        cls_adutils,
        "kja0",
        "Z",
        (
            "Landroid/app/Activity;",
            cls_adinfo,
            "Landroid/view/View;",
            "Landroid/widget/ImageView;",
            "Landroid/widget/TextView;",
            "Landroid/widget/TextView;",
            "Landroid/widget/TextView;",
            "I",
            "Landroid/widget/TextView;",
            "Landroid/widget/TextView;",
            "Landroid/widget/TextView;",
            "[Ljava/util/Map;",
        ),
        271,
    )
    _patch_ret_false(
        m1,
        cls_adutils,
        "qrj",
        "Z",
        (
            "Landroid/app/Activity;",
            cls_adinfo,
            "Landroid/view/View;",
            "Landroid/widget/ImageView;",
            "I",
            "Landroid/widget/TextView;",
            "Landroid/widget/TextView;",
            "Landroid/widget/TextView;",
            "[Ljava/util/Map;",
        ),
        233,
    )
    _patch_ret_void(
        m1,
        cls_adutils,
        "f7l8",
        ("Landroid/content/Context;", cls_adinfo, "Z", "Z", "Ljava/util/Map;", "[Ljava/util/Map;"),
        90,
    )
    _patch_ret_void(
        m1,
        cls_adutils,
        "n",
        ("Landroid/content/Context;", cls_adinfo, "Z", "Ljava/util/Map;", "[Ljava/util/Map;"),
        40,
    )
    _patch_ret_void(
        m1,
        cls_adutils,
        "p",
        ("Landroid/content/Context;", cls_adinfo, "Ljava/util/Map;", "Z", "Ljava/util/Map;"),
        105,
    )
    new_c1 = m1.build()
    dm.verify_dex_strict(new_c1)

    # 2. classes2.dex: fix outer .adInfo != null leaks in factories, block BulletHandler / FloatingWindowManager / MsaUtils / UserAgreement.cdj
    m2 = dm.DexMutator(c2)
    cls_uicard = "Lcom/android/thememanager/router/recommend/entity/UICard;"
    cls_uipage = "Lcom/android/thememanager/router/recommend/entity/UIPage;"
    _assert_method_shape(
        m2,
        "Lcom/android/thememanager/recommend/model/adapter/factory/AdBannerFactory;",
        "k",
        "Ljava/util/List;",
        (cls_uicard,),
        23,
        0,
    )
    m2.patch_method_at(
        "Lcom/android/thememanager/recommend/model/adapter/factory/AdBannerFactory;",
        "k",
        "Ljava/util/List;",
        (cls_uicard,),
        [],
        at_u=5,
        replace_units=17,
    )

    cls_font = "Lcom/android/thememanager/recommend/model/adapter/factory/FontNormalListFactory;"
    _assert_method_shape(m2, cls_font, "k", "Ljava/util/List;", (cls_uicard,), 105, 0)
    m2.patch_method_at(cls_font, "k", "Ljava/util/List;", (cls_uicard,), [], at_u=32, replace_units=38)

    cls_ring_norm = "Lcom/android/thememanager/recommend/model/adapter/factory/RingtoneNormalListFactory;"
    _assert_method_shape(m2, cls_ring_norm, "k", "Ljava/util/List;", (cls_uicard,), 71, 0)
    m2.patch_method_at(cls_ring_norm, "k", "Ljava/util/List;", (cls_uicard,), [], at_u=30, replace_units=12)

    cls_ring_end = "Lcom/android/thememanager/recommend/model/adapter/factory/RingtoneEndlessListFactory;"
    _assert_method_shape(m2, cls_ring_end, "k", "Ljava/util/List;", (cls_uicard,), 73, 0)
    m2.patch_method_at(cls_ring_end, "k", "Ljava/util/List;", (cls_uicard,), [], at_u=31, replace_units=12)

    _patch_ret_void(m2, "Lcom/android/thememanager/view/BulletHandler;", "qrj", (cls_uipage,), 54)
    _patch_ret_void(m2, "Lcom/android/thememanager/view/FloatingWindowManager;", "t8r", ("Ljava/lang/String;", "Ljava/lang/String;"), 224)
    _patch_ret_null(m2, "Lcom/android/thememanager/view/FloatingWindowManager;", "n", cls_uicard, ("Ljava/lang/String;",), 71)
    _patch_ret_void(m2, "Lcom/android/thememanager/basemodule/utils/MsaUtils;", "f7l8", ("Z",), 9)

    cls_ua = "Lcom/android/thememanager/basemodule/privacy/UserAgreement;"
    _assert_method_shape(m2, cls_ua, "cdj", "Ljava/lang/String;", (), 49, 1)
    a_ua = dm.Asm(m2)
    a_ua.const_str(0, "false")
    a_ua.return_obj(0)
    m2.patch_method_at(cls_ua, "cdj", "Ljava/lang/String;", (), a_ua.units(), at_u=0, replace_units=0)

    new_c2 = m2.build()
    dm.verify_dex_strict(new_c2)

    # 3. classes4.dex: block SystemSplashAd.fn3e directly
    m4 = dm.DexMutator(c4)
    _patch_ret_void(
        m4,
        "Lcom/msa/sdk/core/splash/SystemSplashAd;",
        "fn3e",
        (
            "Landroid/content/Context;",
            "Lcom/miui/systemAdSolution/splashAd/IAdListener;",
            "Lcom/msa/sdk/core/splash/SplashSdkConfig;",
        ),
        25,
    )
    new_c4 = m4.build()
    dm.verify_dex_strict(new_c4)

    with tempfile.TemporaryDirectory() as td:
        tmp_apk = Path(td) / "MIUIThemeManagerGlobal.apk"
        rewrite_apk_preserving_sigblock(
            bkp,
            tmp_apk,
            {
                "classes.dex": new_c1,
                "classes2.dex": new_c2,
                "classes4.dex": new_c4,
            },
        )
        new_bytes = tmp_apk.read_bytes()

    changed = sync_file(TM_APK, new_bytes, 0o644)
    strip_stale_metadata(TM_DIR, TM_APK)
    if TM_DIR.stat().st_mtime < TM_APK.stat().st_mtime:
        os.utime(TM_DIR, None)

    v = verify_apk(TM_APK)
    assert v["misaligned_stored"] == 0 and v["has_v2_sig_block"], v

    java_map = jadx_single(
        TM_APK,
        [
            "com.android.thememanager.ad.adopenscreen.SplashManager",
            "com.android.thememanager.recommend.model.adapter.factory.AdBannerFactory",
            "com.android.thememanager.recommend.model.adapter.factory.FontNormalListFactory",
            "com.android.thememanager.recommend.model.adapter.factory.RingtoneNormalListFactory",
            "com.android.thememanager.recommend.model.adapter.factory.RingtoneEndlessListFactory",
            "com.android.thememanager.view.BulletHandler",
            "com.android.thememanager.view.FloatingWindowManager",
            "com.android.thememanager.basemodule.privacy.UserAgreement",
            "com.msa.sdk.core.splash.SystemSplashAd",
        ],
    )
    assert "new AdBannerElement(" not in java_map["com.android.thememanager.recommend.model.adapter.factory.AdBannerFactory"]
    assert "new NormalFontAdElement(" not in java_map["com.android.thememanager.recommend.model.adapter.factory.FontNormalListFactory"]
    assert "new NormalRingtoneAdElement(" not in java_map["com.android.thememanager.recommend.model.adapter.factory.RingtoneNormalListFactory"]
    assert "new NormalRingtoneAdElement(" not in java_map["com.android.thememanager.recommend.model.adapter.factory.RingtoneEndlessListFactory"]
    assert 'return "false";' in java_map["com.android.thememanager.basemodule.privacy.UserAgreement"]

    return {
        "backup": str(bkp),
        "apk": str(TM_APK),
        "changed": changed,
        "verify": v,
        "jadx_verified": True,
    }


def main() -> None:
    report = {
        "settings_kernel_fix": patch_settings_kernel_version(),
        "thememanager_adfree": patch_thememanager_adfree(),
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
