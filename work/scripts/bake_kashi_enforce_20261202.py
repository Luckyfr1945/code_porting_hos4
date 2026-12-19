#!/usr/bin/env python3
"""
Permanently bake KashiEnforceHyperOs4 hooks into KiProject HyperOS 4 ROM:
1. services.jar (classes6.dex + classes.dex / classes4.dex):
   - Rewrites com.mi.globalminusscreen / com.miui.launcher.WINDOW_OVERLAY -> com.miui.personalassistant
   - Redirects any legacy com.android.thememanager.*WallpaperSettingsActivity -> PersonalizeActivity
   Notice: leaves com.android.launcher3.WINDOW_OVERLAY (Google Discover) untouched.
2. Settings.apk (classes15.dex + classes2.dex / classes3.dex):
   - Redirects Global ThemeManager WallpaperSettingsActivity callers -> PersonalizeActivity
   - Adds localized AOD shortcut ("Always-on display") -> com.miui.aod/.settings.AodStyleCategoriesActivity
     inside AodAndLockScreenSettings while preserving all prior mods (classes3 kernel fix, classes13, classes14).
3. Reversibly debloats mi_ext/product/priv-app/MIUIGlobalMinusScreenWidget so only AppVault V5 handles -1/widgets.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import zipfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import dex_mutator as dm  # noqa: E402
from apply_freestyle_cc_20261123 import verify_apk  # noqa: E402
from apply_island_glow_toggle_20261201 import (  # noqa: E402
    compile_single_dex,
    rewrite_apk_preserving_sigblock,
)
from patch_malicious_backend import rewrite_jar  # noqa: E402

WORK = Path("/home/kiki/port-rom/work")
ROM = WORK / "port" / "ROM"
BACKUP_DIR = WORK / "backups" / "kashi-enforce-20261202"
DEBLOAT_DIR = WORK / "debloat-backup" / "kashi-enforce-20261202"
REPORT_PATH = WORK / "reports" / "kashi-enforce-20261202.json"

SERVICES_JAR = ROM / "system" / "system" / "framework" / "services.jar"
SETTINGS_APK = ROM / "system_ext" / "priv-app" / "Settings" / "Settings.apk"
MINUS_WIDGET_DIR = ROM / "mi_ext" / "product" / "priv-app" / "MIUIGlobalMinusScreenWidget"

HOOK_CLS = "Lcom/projectki/KashiEnforceHooks;"
AOD_PREF_CLS = "Lcom/android/settings/KiAodPref;"

KASHI_HOOKS_SRC = r"""package com.projectki;

import android.content.ComponentName;
import android.content.Intent;
import java.lang.reflect.Field;

public final class KashiEnforceHooks {
    private static final String PKG_OLD = "com.mi.globalminusscreen";
    private static final String PKG_NEW = "com.miui.personalassistant";
    private static final String OVERLAY_ACTION = "com.miui.launcher.WINDOW_OVERLAY";
    private static final String PA_SETTING_ACTION =
            "com.mi.globalminusscreen.action.LAUNCHER_PERSONAL_ASSISTANT_SETTING";
    private static final String OVERLAY_SERVICE =
            "com.miui.personalassistant.core.overlay.AssistantOverlayService";
    private static final String PICKER_HOME =
            "com.miui.personalassistant.picker.business.home.pages.PickerHomeActivity";
    private static final String PICKER_REPLACE =
            "com.miui.personalassistant.picker.business.filter.PickerReplaceWidgetActivity";
    private static final String PA_SETTING =
            "com.miui.personalassistant.settings.PASettingActivity";
    private static final String PKG_TM = "com.android.thememanager";
    private static final String CLS_PERSONALIZE =
            "com.android.thememanager.settings.personalize.activity.PersonalizeActivity";

    private static volatile Field sReqIntentField;
    private static volatile Field sStarterReqField;

    public static void fixServiceIntent(Intent intent) {
        if (intent == null) {
            return;
        }
        try {
            rewriteMinusScreen(intent, false);
        } catch (Throwable ignored) {
        }
    }

    public static void fixActivityIntent(Intent intent) {
        if (intent == null) {
            return;
        }
        try {
            rewriteMinusScreen(intent, true);
            redirectThemePersonalize(intent);
        } catch (Throwable ignored) {
        }
    }

    public static void fixActivityRequest(Object req) {
        if (req == null) {
            return;
        }
        try {
            Field f = sReqIntentField;
            if (f == null) {
                f = req.getClass().getDeclaredField("intent");
                f.setAccessible(true);
                sReqIntentField = f;
            }
            Object intentObj = f.get(req);
            if (intentObj instanceof Intent) {
                fixActivityIntent((Intent) intentObj);
            }
        } catch (Throwable ignored) {
        }
    }

    public static void fixActivityStarter(Object starter) {
        if (starter == null) {
            return;
        }
        try {
            Field f = sStarterReqField;
            if (f == null) {
                f = starter.getClass().getDeclaredField("mRequest");
                f.setAccessible(true);
                sStarterReqField = f;
            }
            Object req = f.get(starter);
            if (req != null) {
                fixActivityRequest(req);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void rewriteMinusScreen(Intent intent, boolean isActivity) {
        ComponentName cmp = intent.getComponent();
        String pkgExtra = intent.getPackage();
        String pkg = cmp != null ? cmp.getPackageName() : pkgExtra;
        String action = intent.getAction();

        boolean matchPkg = PKG_OLD.equals(pkg) || PKG_OLD.equals(pkgExtra);
        boolean matchOverlay = OVERLAY_ACTION.equals(action) && (pkg == null || PKG_OLD.equals(pkg));
        boolean matchSettingAction = isActivity && PA_SETTING_ACTION.equals(action);
        if (!matchPkg && !matchOverlay && !matchSettingAction) {
            return;
        }

        String cls = cmp != null ? cmp.getClassName() : "";
        if (matchSettingAction) {
            intent.setComponent(new ComponentName(PKG_NEW, PA_SETTING));
        } else if (cls.endsWith("PickerHomeActivity")) {
            intent.setComponent(new ComponentName(PKG_NEW, PICKER_HOME));
        } else if (cls.endsWith("PickerReplaceWidgetActivity")) {
            intent.setComponent(new ComponentName(PKG_NEW, PICKER_REPLACE));
        } else if (OVERLAY_ACTION.equals(action) || cls.contains("Overlay") || cls.contains("Minus")) {
            intent.setComponent(new ComponentName(PKG_NEW, OVERLAY_SERVICE));
        } else if (cmp != null && PKG_OLD.equals(cmp.getPackageName())) {
            if (cls.startsWith(PKG_OLD)) {
                cls = PKG_NEW + cls.substring(PKG_OLD.length());
            }
            intent.setComponent(new ComponentName(PKG_NEW, cls));
        }
        if (PKG_OLD.equals(intent.getPackage())) {
            intent.setPackage(PKG_NEW);
        }
    }

    private static void redirectThemePersonalize(Intent intent) {
        ComponentName cmp = intent.getComponent();
        if (cmp != null && PKG_TM.equals(cmp.getPackageName())) {
            String cls = cmp.getClassName();
            if (cls != null && cls.contains("WallpaperSettingsActivity")) {
                intent.setComponent(new ComponentName(PKG_TM, CLS_PERSONALIZE));
            }
        }
    }
}
"""

SETTINGS_AOD_STUBS = {
    "androidx/fragment/app/Fragment.java": """package androidx.fragment.app;
import android.content.Context;
public class Fragment {
    public Context getContext() { return null; }
}
""",
    "androidx/preference/Preference.java": """package androidx.preference;
import android.content.Intent;
public class Preference {
    public void setKey(String key) {}
    public void setTitle(int titleRes) {}
    public void setOrder(int order) {}
    public void setIntent(Intent intent) {}
}
""",
    "androidx/preference/PreferenceGroup.java": """package androidx.preference;
public class PreferenceGroup extends Preference {
    public Preference findPreference(CharSequence key) { return null; }
    public boolean addPreference(Preference preference) { return false; }
}
""",
    "androidx/preference/PreferenceScreen.java": """package androidx.preference;
public class PreferenceScreen extends PreferenceGroup {}
""",
    "androidx/preference/PreferenceFragmentCompat.java": """package androidx.preference;
import androidx.fragment.app.Fragment;
public class PreferenceFragmentCompat extends Fragment {
    public Preference findPreference(CharSequence key) { return null; }
    public PreferenceScreen getPreferenceScreen() { return null; }
}
""",
    "com/android/settingslib/miuisettings/preference/ValuePreference.java": """package com.android.settingslib.miuisettings.preference;
import android.content.Context;
import androidx.preference.Preference;
public class ValuePreference extends Preference {
    public ValuePreference(Context context, boolean showRightArrow) {}
    public void setShowRightArrow(boolean show) {}
}
""",
}

KI_AOD_PREF_SRC = r"""package com.android.settings;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import androidx.preference.Preference;
import androidx.preference.PreferenceFragmentCompat;
import androidx.preference.PreferenceGroup;
import com.android.settingslib.miuisettings.preference.ValuePreference;

public final class KiAodPref {
    private static final int TITLE_AOD = 0x7f1503e5; // string/aod_settings_category_name

    public static void setup(PreferenceFragmentCompat frag) {
        if (frag == null) {
            return;
        }
        try {
            Context ctx = frag.getContext();
            if (ctx == null) {
                return;
            }
            Preference cat = frag.findPreference("lock_screen_display_category");
            PreferenceGroup parent = cat instanceof PreferenceGroup
                    ? (PreferenceGroup) cat
                    : frag.getPreferenceScreen();
            if (parent == null || parent.findPreference("custom_kashi_aod") != null) {
                return;
            }
            Intent intent = new Intent();
            intent.setComponent(new ComponentName(
                    "com.miui.aod", "com.miui.aod.settings.AodStyleCategoriesActivity"));
            if (ctx.getPackageManager().resolveActivity(intent, 0) == null) {
                return;
            }
            ValuePreference pref = new ValuePreference(ctx, true);
            pref.setKey("custom_kashi_aod");
            pref.setTitle(TITLE_AOD);
            pref.setOrder(-999);
            pref.setShowRightArrow(true);
            pref.setIntent(intent);
            parent.addPreference(pref);
        } catch (Throwable ignored) {
        }
    }
}
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def backup_once(src: Path, name: str) -> Path:
    dst = BACKUP_DIR / name
    if not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return dst


def dec_str(m: dm.DexMutator, sid: int) -> str:
    return dm.decode_mutf8_item(m.strings[sid])


def dec_type(m: dm.DexMutator, tid: int) -> str:
    return dec_str(m, m.types[tid])


def hook_matching_methods(
    mut: dm.DexMutator,
    cls_desc: str,
    target_names: set[str],
    param_type: str | None,
    hook_method: str,
    hook_param_desc: str,
) -> list[str]:
    """Prepend invoke-static/range {vReg..vReg} -> hook_method at at_u=0 on all matching overloads."""
    cd = mut._find_class_def(cls_desc)
    cdata = mut.class_data_by_off[cd[6]]
    mid_hook = mut.ensure_method(HOOK_CLS, hook_method, "V", (hook_param_desc,))
    hooked: list[str] = []
    wide = {"J", "D"}

    for sec in ("dmethods", "vmethods"):
        for midx, acc, coff in cdata[sec]:
            if coff == 0:
                continue
            _, proto_i, name_s = mut.methods[midx]
            mname = dec_str(mut, name_s)
            if mname not in target_names:
                continue
            _, ret_t, param_tids = mut.protos[proto_i]
            ret_desc = dec_type(mut, ret_t)
            params = tuple(dec_type(mut, t) for t in param_tids)
            ci = mut.code_by_off[coff]
            p0 = ci.registers_size - ci.ins_size
            is_static = bool(acc & 0x8)
            if param_type is None:
                assert not is_static, f"Expected instance method for {cls_desc}->{mname}"
                reg = p0
            else:
                off = 0 if is_static else 1
                matches = []
                for p in params:
                    if p == param_type:
                        matches.append(p0 + off)
                    off += 2 if p in wide else 1
                assert len(matches) == 1, f"{cls_desc}->{mname}({params}) matches={matches}"
                reg = matches[0]
            mut.patch_method_at(
                cls_desc,
                mname,
                ret_desc,
                params,
                [0x0177, mid_hook, reg],
                at_u=0,
                replace_units=0,
                new_outs=1,
            )
            hooked.append(f"{cls_desc}->{mname}({len(params)})@v{reg}->{hook_method}")
    return hooked


def patch_services_jar() -> dict:
    bkp = backup_once(SERVICES_JAR, "services.jar")
    c6_bytes = compile_single_dex(
        {"com/projectki/_CompileStub.java": "package com.projectki; final class _CompileStub {}\n"},
        "com/projectki/KashiEnforceHooks.java",
        KASHI_HOOKS_SRC,
    )
    dm.verify_dex_strict(c6_bytes)

    with zipfile.ZipFile(bkp, "r") as zin:
        assert "classes5.dex" in zin.namelist(), "Expected ServerHooks classes5.dex in services.jar"
        assert "classes6.dex" not in zin.namelist(), "Unexpected classes6.dex already in backup services.jar"
        c1 = zin.read("classes.dex")
        c4 = zin.read("classes4.dex")

    m1 = dm.DexMutator(c1)
    hooks_c1 = []
    hooks_c1.extend(hook_matching_methods(
        m1,
        "Lcom/android/server/am/ActiveServices;",
        {"retrieveServiceLocked", "bindServiceLocked", "startServiceLocked"},
        "Landroid/content/Intent;",
        "fixServiceIntent",
        "Landroid/content/Intent;",
    ))
    hooks_c1.extend(hook_matching_methods(
        m1,
        "Lcom/android/server/am/ActivityManagerService;",
        {"startActivity", "startActivityAsUser", "startActivityWithFeature", "startActivityAsUserWithFeature"},
        "Landroid/content/Intent;",
        "fixActivityIntent",
        "Landroid/content/Intent;",
    ))
    assert len(hooks_c1) == 11, f"Expected 11 c1 hooks, got {len(hooks_c1)}: {hooks_c1}"
    c1_new = m1.build()
    dm.verify_dex_strict(c1_new)

    m4 = dm.DexMutator(c4)
    hooks_c4 = []
    hooks_c4.extend(hook_matching_methods(
        m4,
        "Lcom/android/server/wm/ActivityTaskManagerService;",
        {"startActivity", "startActivityAsUser", "startActivityAsCaller"},
        "Landroid/content/Intent;",
        "fixActivityIntent",
        "Landroid/content/Intent;",
    ))
    hooks_c4.extend(hook_matching_methods(
        m4,
        "Lcom/android/server/wm/ActivityStarter;",
        {"execute"},
        None,
        "fixActivityStarter",
        "Ljava/lang/Object;",
    ))
    hooks_c4.extend(hook_matching_methods(
        m4,
        "Lcom/android/server/wm/ActivityStarter;",
        {"executeRequest"},
        "Lcom/android/server/wm/ActivityStarter$Request;",
        "fixActivityRequest",
        "Ljava/lang/Object;",
    ))
    assert len(hooks_c4) == 6, f"Expected 6 c4 hooks, got {len(hooks_c4)}: {hooks_c4}"
    c4_new = m4.build()
    dm.verify_dex_strict(c4_new)

    rewrite_jar(bkp, SERVICES_JAR, {
        "classes.dex": c1_new,
        "classes4.dex": c4_new,
        "classes6.dex": c6_bytes,
    })

    for stale in [
        SERVICES_JAR.with_name("services.jar.fsv_meta"),
        SERVICES_JAR.with_name("services.jar.prof"),
        SERVICES_JAR.with_name("services.jar.prof.fsv_meta"),
        *list((SERVICES_JAR.parent / "oat" / "arm64").glob("services.*")),
    ]:
        if stale.exists() or stale.is_symlink():
            stale.unlink()

    with zipfile.ZipFile(SERVICES_JAR, "r") as zchk:
        dex_names = sorted(n for n in zchk.namelist() if n.endswith(".dex"))
        for dn in dex_names:
            dm.verify_dex_strict(zchk.read(dn))

    return {
        "jar": str(SERVICES_JAR),
        "sha256": sha256_file(SERVICES_JAR),
        "classes6_bytes": len(c6_bytes),
        "hooks_c1": hooks_c1,
        "hooks_c4": hooks_c4,
    }


def replace_exact_strings(mut: dm.DexMutator, mapping: dict[str, str]) -> list[tuple[str, str]]:
    idx_by_val = {dec_str(mut, i): i for i in range(len(mut.strings))}
    replaced = []
    for old_s, new_s in mapping.items():
        assert old_s in idx_by_val, f"Missing target string: {old_s!r}"
        assert new_s not in idx_by_val, f"Replacement collides with existing string: {new_s!r}"
        mut.strings[idx_by_val[old_s]] = dm.str_to_mutf8_item(new_s)
        replaced.append((old_s, new_s))
    return replaced


def patch_settings_apk() -> dict:
    bkp = backup_once(SETTINGS_APK, "Settings.apk")
    c15_bytes = compile_single_dex(SETTINGS_AOD_STUBS, "com/android/settings/KiAodPref.java", KI_AOD_PREF_SRC)
    dm.verify_dex_strict(c15_bytes)

    with zipfile.ZipFile(bkp, "r") as zin:
        names = set(zin.namelist())
        assert "classes13.dex" in names and "classes14.dex" in names, "Missing prior Settings DEX mods"
        assert "classes15.dex" not in names, "Unexpected classes15.dex already in backup Settings.apk"
        s2_orig = zin.read("classes2.dex")
        s3_orig = zin.read("classes3.dex")

    m2 = dm.DexMutator(s2_orig)
    rep2 = replace_exact_strings(m2, {
        "#Intent;component=com.android.thememanager/com.android.thememanager.settings.WallpaperSettingsActivity;end":
            "#Intent;component=com.android.thememanager/com.android.thememanager.settings.personalize.activity.PersonalizeActivity;end",
        "com.android.thememanager.settings.WallpaperSettingsActivity":
            "com.android.thememanager.settings.personalize.activity.PersonalizeActivity",
        "intent:#Intent;component=com.android.thememanager/.settings.WallpaperSettingsActivity;end":
            "intent:#Intent;component=com.android.thememanager/.settings.personalize.activity.PersonalizeActivity;end",
    })
    cls_aod = "Lcom/android/settings/AodAndLockScreenSettings;"
    entry_oncreate = m2._find_method_entry(cls_aod, "onCreate", "V", ("Landroid/os/Bundle;",))
    ci_oncreate = m2.code_by_off[entry_oncreate[2]]
    assert len(ci_oncreate.units) == 19 and ci_oncreate.units[18] == 0x000E, (
        f"Unexpected AodAndLockScreenSettings.onCreate shape: len={len(ci_oncreate.units)}"
    )
    mid_setup = m2.ensure_method(AOD_PREF_CLS, "setup", "V", ("Landroidx/preference/PreferenceFragmentCompat;",))
    m2.patch_method_at(
        cls_aod,
        "onCreate",
        "V",
        ("Landroid/os/Bundle;",),
        [0x0177, mid_setup, 0],
        at_u=18,
        replace_units=0,
        new_outs=1,
    )
    s2_new = m2.build()
    dm.verify_dex_strict(s2_new)

    m3 = dm.DexMutator(s3_orig)
    rep3 = replace_exact_strings(m3, {
        "#Intent;component=com.android.thememanager/com.android.thememanager.settings.WallpaperSettingsActivity;end":
            "#Intent;component=com.android.thememanager/com.android.thememanager.settings.personalize.activity.PersonalizeActivity;end",
        "com.android.thememanager.settings.WallpaperSettingsActivity":
            "com.android.thememanager.settings.personalize.activity.PersonalizeActivity",
    })
    s3_new = m3.build()
    dm.verify_dex_strict(s3_new)

    rewrite_apk_preserving_sigblock(bkp, SETTINGS_APK, {
        "classes2.dex": s2_new,
        "classes3.dex": s3_new,
        "classes15.dex": c15_bytes,
    })

    shutil.rmtree(SETTINGS_APK.parent / "oat", ignore_errors=True)
    fsv = SETTINGS_APK.with_name(SETTINGS_APK.name + ".fsv_meta")
    if fsv.exists():
        fsv.unlink()
    os.utime(SETTINGS_APK.parent, None)

    vinfo = verify_apk(SETTINGS_APK)
    assert vinfo["has_v2_sig_block"] and vinfo["misaligned_stored"] == 0, (
        f"Settings.apk verification failed: {vinfo}"
    )
    with zipfile.ZipFile(SETTINGS_APK, "r") as zchk:
        for dn in sorted(n for n in zchk.namelist() if n.endswith(".dex")):
            dm.verify_dex_strict(zchk.read(dn))

    return {
        "apk": str(SETTINGS_APK),
        "sha256": sha256_file(SETTINGS_APK),
        "verify": vinfo,
        "classes15_bytes": len(c15_bytes),
        "replaced_c2": [f"{a} -> {b}" for a, b in rep2],
        "replaced_c3": [f"{a} -> {b}" for a, b in rep3],
    }


def debloat_global_minus_screen() -> dict:
    dst = DEBLOAT_DIR / "mi_ext" / "product" / "priv-app" / "MIUIGlobalMinusScreenWidget"
    if MINUS_WIDGET_DIR.exists():
        if dst.exists():
            shutil.rmtree(MINUS_WIDGET_DIR)
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(MINUS_WIDGET_DIR), str(dst))
    assert not MINUS_WIDGET_DIR.exists() and dst.exists()
    return {"removed": str(MINUS_WIDGET_DIR), "backup": str(dst)}


def main() -> None:
    report = {
        "services_jar": patch_services_jar(),
        "settings_apk": patch_settings_apk(),
        "debloat_minus_widget": debloat_global_minus_screen(),
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
