#!/usr/bin/env python3
"""Add an ON/OFF toggle for Dynamic Island glow in Settings -> Notifications & status bar.

1. MIUISystemUIPlugin.apk (built from clean backup + rainbow AGSL shader):
   - Compiles & injects classes4.dex (miui.systemui.dynamicisland.KiIslandGlowHook).
   - Reads Settings.Global "ki_island_glow" (default 1 = ON) and observes live changes.
   - Hooks DynamicIslandUtils.islandGlowViewVariant$miui_dynamicisland_release so OFF returns null
     (no glow) and ON keeps rotating rainbow HIGHLIGHT/PULSE ring glow.
   - Hooks DynamicIslandContentView.onAttachedToWindow / onDetachedFromWindow so active islands
     refresh glow immediately when toggled.
   - Preserves res/JC-.agsl rainbow shader and Xiaomi V2/V3 APK Signature Block cleanly.

2. Settings.apk (built from pre-toggle backup, keeping Nov 26-27 classes3/classes13 mods):
   - Compiles & injects classes14.dex (com.android.settings.KiIslandGlowPref).
   - Hooks NotificationStatusBarSettings.onCreate / onResume in classes2.dex to add and sync a
     "Dynamic Island glow" SwitchPreference under "Xiaomi HyperIsland" (fallback Status bar).
   - Preserves Xiaomi V2/V3 APK Signature Block cleanly.
"""
from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

WORK = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))

import dex_mutator as dm  # noqa: E402
from apply_dynamic_island_mods_20261124 import (  # noqa: E402
    AGSL_PATH,
    BACKUP_PLUGIN,
    ROM_PLUGIN,
    patch_agsl_shader,
)
from apply_f4_charge_smooth_clean import strip_fsv_and_oat  # noqa: E402
from apply_freestyle_cc_20261123 import verify_apk  # noqa: E402

ROM_SETTINGS = WORK / "port/ROM/system_ext/priv-app/Settings/Settings.apk"
BACKUP_DIR = WORK / "backups/island-glow-toggle-20261201"
BACKUP_SETTINGS = BACKUP_DIR / "Settings.apk"
REPORT = WORK / "reports/island-glow-toggle-20261201.json"

JDK = WORK / "tools/android-build/jdk21"
D8 = WORK / "tools/android-build/sdk/build-tools/36.0.0/d8"
ANDROID_JAR = WORK / "tools/android-build/sdk/platforms/android-37.2/android.jar"

GLOW_KEY = "ki_island_glow"

PLUGIN_STUBS = {
    "android/app/ActivityThread.java": """package android.app;
public final class ActivityThread {
    public static Application currentApplication() { return null; }
}
""",
    "miui/systemui/dynamicisland/view/DynamicIslandGlowForeground.java": """package miui.systemui.dynamicisland.view;
public final class DynamicIslandGlowForeground {
    public final void updateGlow(float alpha, boolean animate) {}
}
""",
    "miui/systemui/dynamicisland/window/content/DynamicIslandContentView.java": """package miui.systemui.dynamicisland.window.content;
import android.content.Context;
import android.widget.FrameLayout;
import miui.systemui.dynamicisland.view.DynamicIslandGlowForeground;
public class DynamicIslandContentView extends FrameLayout {
    public DynamicIslandContentView(Context context) { super(context); }
    public final void updateGlowState$miui_dynamicisland_release() {}
    public final DynamicIslandGlowForeground getGlowForeground$miui_dynamicisland_release() { return null; }
    public final float getLastGlowAlpha() { return 0.0f; }
}
""",
    "com/mi/widget/shader/IslandGlowShader.java": """package com.mi.widget.shader;
public final class IslandGlowShader {
    public enum Variant { PULSE, HIGHLIGHT }
}
""",
}

PLUGIN_HOOK_JAVA = """package miui.systemui.dynamicisland;

import android.app.ActivityThread;
import android.app.Application;
import android.content.ContentResolver;
import android.content.Context;
import android.database.ContentObserver;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import com.mi.widget.shader.IslandGlowShader;
import java.util.ArrayList;
import java.util.WeakHashMap;
import miui.systemui.dynamicisland.view.DynamicIslandGlowForeground;
import miui.systemui.dynamicisland.window.content.DynamicIslandContentView;

public final class KiIslandGlowHook {
    private static final String KEY = "ki_island_glow";
    private static final WeakHashMap<DynamicIslandContentView, Boolean> VIEWS = new WeakHashMap<>();
    private static volatile Context sContext;
    private static volatile boolean sObserved;
    private static volatile boolean sEnabled = true;

    private KiIslandGlowHook() {}

    private static Context resolveContext() {
        Context ctx = sContext;
        if (ctx == null) {
            Application app = ActivityThread.currentApplication();
            if (app != null) {
                ctx = app.getApplicationContext();
                if (ctx == null) {
                    ctx = app;
                }
                sContext = ctx;
            }
        }
        return ctx;
    }

    private static boolean readEnabled(Context ctx) {
        if (ctx == null) {
            return sEnabled;
        }
        try {
            return Settings.Global.getInt(ctx.getContentResolver(), KEY, 1) != 0;
        } catch (Throwable ignored) {
            return true;
        }
    }

    private static void ensureObserver(Context ctx) {
        if (sObserved || ctx == null) {
            return;
        }
        synchronized (KiIslandGlowHook.class) {
            if (sObserved) {
                return;
            }
            try {
                ContentResolver cr = ctx.getContentResolver();
                Uri uri = Settings.Global.getUriFor(KEY);
                if (cr != null && uri != null) {
                    sEnabled = readEnabled(ctx);
                    cr.registerContentObserver(uri, false, new ContentObserver(new Handler(Looper.getMainLooper())) {
                        @Override
                        public void onChange(boolean selfChange) {
                            refreshAll();
                        }
                    });
                    sObserved = true;
                }
            } catch (Throwable ignored) {
            }
        }
    }

    public static IslandGlowShader.Variant resolveVariant(
            String src, IslandGlowShader.Variant pulse, IslandGlowShader.Variant highlight) {
        Context ctx = resolveContext();
        if (ctx != null && !sObserved) {
            ensureObserver(ctx);
        }
        boolean enabled = sObserved ? sEnabled : readEnabled(ctx);
        if (!enabled) {
            return null;
        }
        return "island_glow_view".equals(src) ? pulse : highlight;
    }

    public static void onAttached(DynamicIslandContentView view) {
        if (view == null) {
            return;
        }
        Context ctx = view.getContext();
        if (ctx != null) {
            Context app = ctx.getApplicationContext();
            sContext = app != null ? app : ctx;
            ensureObserver(sContext);
        }
        synchronized (VIEWS) {
            VIEWS.put(view, Boolean.TRUE);
        }
    }

    public static void onDetached(DynamicIslandContentView view) {
        if (view == null) {
            return;
        }
        synchronized (VIEWS) {
            VIEWS.remove(view);
        }
    }

    private static void refreshAll() {
        Context ctx = resolveContext();
        boolean enabled = readEnabled(ctx);
        sEnabled = enabled;
        ArrayList<DynamicIslandContentView> snapshot;
        synchronized (VIEWS) {
            if (VIEWS.isEmpty()) {
                return;
            }
            snapshot = new ArrayList<>(VIEWS.keySet());
        }
        for (int i = 0; i < snapshot.size(); i++) {
            DynamicIslandContentView view = snapshot.get(i);
            if (view == null) {
                continue;
            }
            try {
                view.updateGlowState$miui_dynamicisland_release();
                if (enabled && view.isShown()) {
                    DynamicIslandGlowForeground fg = view.getGlowForeground$miui_dynamicisland_release();
                    if (fg != null) {
                        float alpha = view.getLastGlowAlpha();
                        if (alpha <= 0.0f) {
                            alpha = 1.0f;
                        }
                        fg.updateGlow(alpha, true);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }
}
"""

SETTINGS_STUBS = {
    "androidx/preference/Preference.java": """package androidx.preference;
import android.content.Context;
public class Preference {
    public interface OnPreferenceChangeListener {
        boolean onPreferenceChange(Preference preference, Object newValue);
    }
    public Context getContext() { return null; }
    public int getOrder() { return 0; }
    public void setKey(String key) {}
    public void setTitle(CharSequence title) {}
    public void setSummary(CharSequence summary) {}
    public void setPersistent(boolean persistent) {}
    public void setOrder(int order) {}
    public void setOnPreferenceChangeListener(OnPreferenceChangeListener listener) {}
}
""",
    "androidx/preference/TwoStatePreference.java": """package androidx.preference;
public class TwoStatePreference extends Preference {
    public void setChecked(boolean checked) {}
}
""",
    "androidx/preference/PreferenceGroup.java": """package androidx.preference;
public abstract class PreferenceGroup extends Preference {
    public Preference findPreference(CharSequence key) { return null; }
    public boolean addPreference(Preference preference) { return true; }
    public int getPreferenceCount() { return 0; }
    public Preference getPreference(int index) { return null; }
}
""",
    "androidx/preference/PreferenceScreen.java": """package androidx.preference;
public final class PreferenceScreen extends PreferenceGroup {}
""",
    "androidx/preference/PreferenceFragmentCompat.java": """package androidx.preference;
public abstract class PreferenceFragmentCompat {
    public PreferenceScreen getPreferenceScreen() { return null; }
}
""",
    "com/android/settingslib/miuisettings/preference/SwitchPreference.java": """package com.android.settingslib.miuisettings.preference;
import android.content.Context;
import androidx.preference.TwoStatePreference;
public class SwitchPreference extends TwoStatePreference {
    public SwitchPreference(Context context) {}
}
""",
}

SETTINGS_PREF_JAVA = """package com.android.settings;

import android.content.Context;
import android.provider.Settings;
import androidx.preference.Preference;
import androidx.preference.PreferenceFragmentCompat;
import androidx.preference.PreferenceGroup;
import androidx.preference.PreferenceScreen;
import androidx.preference.TwoStatePreference;
import com.android.settingslib.miuisettings.preference.SwitchPreference;

public final class KiIslandGlowPref implements Preference.OnPreferenceChangeListener {
    private static final String KEY = "ki_island_glow";
    private static final KiIslandGlowPref LISTENER = new KiIslandGlowPref();

    private KiIslandGlowPref() {}

    public static void setup(PreferenceFragmentCompat fragment) {
        if (fragment == null) {
            return;
        }
        PreferenceScreen screen = fragment.getPreferenceScreen();
        if (screen == null) {
            return;
        }
        Context ctx = screen.getContext();
        if (ctx == null) {
            return;
        }
        if (screen.findPreference(KEY) == null) {
            SwitchPreference toggle = new SwitchPreference(ctx);
            toggle.setKey(KEY);
            toggle.setTitle("Dynamic Island glow");
            toggle.setSummary("Rainbow ring glow around Dynamic Island");
            toggle.setPersistent(false);
            toggle.setOnPreferenceChangeListener(LISTENER);

            Preference di = screen.findPreference("dynamic_island");
            if (di != null) {
                int diOrder = di.getOrder();
                int n = screen.getPreferenceCount();
                // Decrement-index shift preserves strictly increasing existing orders before binarySearch insert.
                for (int i = n - 1; i >= 0; i--) {
                    Preference child = screen.getPreference(i);
                    if (child != null && child != di) {
                        int o = child.getOrder();
                        if (o > diOrder && o < Integer.MAX_VALUE - 1) {
                            child.setOrder(o + 1);
                        }
                    }
                }
                if (diOrder < Integer.MAX_VALUE - 1) {
                    toggle.setOrder(diOrder + 1);
                }
                screen.addPreference(toggle);
            } else {
                Preference sb = screen.findPreference("settings_status_bar");
                if (sb instanceof PreferenceGroup) {
                    ((PreferenceGroup) sb).addPreference(toggle);
                } else {
                    screen.addPreference(toggle);
                }
            }
        }
        sync(fragment);
    }

    public static void sync(PreferenceFragmentCompat fragment) {
        if (fragment == null) {
            return;
        }
        PreferenceScreen screen = fragment.getPreferenceScreen();
        if (screen == null) {
            return;
        }
        Preference p = screen.findPreference(KEY);
        if (p instanceof TwoStatePreference) {
            Context ctx = screen.getContext();
            if (ctx != null) {
                boolean enabled = Settings.Global.getInt(ctx.getContentResolver(), KEY, 1) != 0;
                ((TwoStatePreference) p).setChecked(enabled);
            }
        }
    }

    @Override
    public boolean onPreferenceChange(Preference preference, Object newValue) {
        if (!(newValue instanceof Boolean)) {
            return false;
        }
        boolean enabled = (Boolean) newValue;
        Context ctx = preference.getContext();
        if (ctx != null) {
            Settings.Global.putInt(ctx.getContentResolver(), KEY, enabled ? 1 : 0);
        }
        return true;
    }
}
"""


def compile_single_dex(stubs: dict[str, str], target_rel: str, target_src: str) -> bytes:
    """Compile target_src against stubs + android.jar and return verified DEX bytes (excluding stubs)."""
    env = dict(os.environ, JAVA_HOME=str(JDK))
    with tempfile.TemporaryDirectory(prefix="ki_glow_dex_") as td:
        root = Path(td)
        stub_src_dir = root / "stub_src"
        stub_cls_dir = root / "stub_cls"
        app_src_dir = root / "app_src"
        app_cls_dir = root / "app_cls"
        dex_out_dir = root / "dex_out"
        for d in (stub_src_dir, stub_cls_dir, app_src_dir, app_cls_dir, dex_out_dir):
            d.mkdir(parents=True)

        stub_files = []
        for rel, src in stubs.items():
            p = stub_src_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(src, encoding="utf-8")
            stub_files.append(str(p))

        subprocess.run(
            [str(JDK / "bin/javac"), "--release", "17", "-cp", str(ANDROID_JAR), "-d", str(stub_cls_dir), *stub_files],
            check=True,
            env=env,
        )

        tgt = app_src_dir / target_rel
        tgt.parent.mkdir(parents=True, exist_ok=True)
        tgt.write_text(target_src, encoding="utf-8")
        subprocess.run(
            [
                str(JDK / "bin/javac"),
                "--release", "17",
                "-cp", f"{ANDROID_JAR}:{stub_cls_dir}",
                "-d", str(app_cls_dir),
                str(tgt),
            ],
            check=True,
            env=env,
        )

        class_files = sorted(str(p) for p in app_cls_dir.rglob("*.class"))
        subprocess.run(
            [
                str(D8),
                "--min-api", "34",
                "--lib", str(ANDROID_JAR),
                "--output", str(dex_out_dir),
                *class_files,
            ],
            check=True,
            env=env,
        )

        dex_bytes = (dex_out_dir / "classes.dex").read_bytes()
        dm.verify_dex_strict(dex_bytes)
        return dex_bytes


def rewrite_apk_preserving_sigblock(src_apk: Path, dst_apk: Path, overrides: dict[str, bytes]) -> None:
    """Rebuild APK replacing/adding entries with 4KB-aligned ZIP_STORED .dex/.arsc/.so and splice V2/V3 sigblock."""
    orig = src_apk.read_bytes()
    eocd = orig.rfind(b"\x50\x4b\x05\x06")
    assert eocd >= 0, f"Missing EOCD in {src_apk}"
    cd_sz, cd_off = struct.unpack_from("<II", orig, eocd + 12)
    idx = orig.rfind(b"APK Sig Block 42", 0, cd_off)
    assert idx >= 8 and idx + 16 == cd_off, f"Expected APK Sig Block directly before CD in {src_apk}"
    blk_sz = struct.unpack_from("<Q", orig, idx - 8)[0]
    blk_start = idx + 16 - blk_sz - 8
    sig_block = orig[blk_start:cd_off]
    assert len(sig_block) % 4096 == 0, len(sig_block)

    def write_entry(zout: zipfile.ZipFile, name: str, data: bytes, compress_type: int, date_time, external_attr: int) -> None:
        if name.endswith(".dex"):
            dm.verify_dex_strict(data)
        ni = zipfile.ZipInfo(name, date_time=date_time)
        ni.compress_type = compress_type
        ni.external_attr = external_attr
        if compress_type == zipfile.ZIP_STORED:
            cur = zout.fp.tell()
            data_start = cur + 30 + len(name.encode("utf-8"))
            rem = data_start % 4096
            if rem != 0:
                pad = 4096 - rem
                if pad < 4:
                    pad += 4096
                ni.extra = struct.pack("<HH", 0xD935, pad - 4) + b"\x00" * (pad - 4)
        zout.writestr(ni, data, compress_type=compress_type)

    tmp = dst_apk.with_suffix(".apk.tmp")
    written = set()
    with zipfile.ZipFile(src_apk, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for info in zin.infolist():
            name = info.filename
            data = overrides[name] if name in overrides else zin.read(name)
            write_entry(zout, name, data, info.compress_type, info.date_time, info.external_attr)
            written.add(name)
        for name, data in overrides.items():
            if name not in written:
                write_entry(zout, name, data, zipfile.ZIP_STORED, (2009, 1, 1, 0, 0, 0), 0o100644 << 16)

    raw = tmp.read_bytes()
    tmp.unlink()
    eocd2 = raw.rfind(b"\x50\x4b\x05\x06")
    cd2_sz, cd2_off = struct.unpack_from("<II", raw, eocd2 + 12)
    assert cd2_off + cd2_sz == eocd2
    sec1 = raw[:cd2_off]
    sec3 = raw[cd2_off:eocd2]
    new_eocd = bytearray(raw[eocd2:])
    struct.pack_into("<I", new_eocd, 16, cd2_off + len(sig_block))
    dst_apk.write_bytes(sec1 + sig_block + sec3 + bytes(new_eocd))
    strip_fsv_and_oat(dst_apk)


def patch_plugin_classes2(dex_bytes: bytes) -> bytes:
    """Hook DynamicIslandUtils and DynamicIslandContentView to KiIslandGlowHook."""
    m = dm.DexMutator(dex_bytes)

    cls_hook = "Lmiui/systemui/dynamicisland/KiIslandGlowHook;"
    cls_view = "Lmiui/systemui/dynamicisland/window/content/DynamicIslandContentView;"
    cls_var = "Lcom/mi/widget/shader/IslandGlowShader$Variant;"

    # 1. DynamicIslandUtils.islandGlowViewVariant$miui_dynamicisland_release(String) -> Variant
    ci_var = m.code_by_off[
        m._find_method_entry("Lmiui/systemui/dynamicisland/DynamicIslandUtils;", "islandGlowViewVariant$miui_dynamicisland_release", cls_var, ("Ljava/lang/String;",))[2]
    ]
    assert len(ci_var.units) == 24 and ci_var.ins_size == 2 and ci_var.tries == [], (
        f"Unexpected islandGlowViewVariant shape: len={len(ci_var.units)} ins={ci_var.ins_size}"
    )
    a_var = dm.Asm(m)
    a_var.sget_obj(0, cls_var, "PULSE", cls_var)
    a_var.sget_obj(1, cls_var, "HIGHLIGHT", cls_var)
    a_var.invoke_static([3, 0, 1], cls_hook, "resolveVariant", cls_var, ("Ljava/lang/String;", cls_var, cls_var))
    a_var.move_result_obj(0)
    a_var.return_obj(0)
    m.patch_method_at(
        "Lmiui/systemui/dynamicisland/DynamicIslandUtils;",
        "islandGlowViewVariant$miui_dynamicisland_release",
        cls_var,
        ("Ljava/lang/String;",),
        a_var.units(),
        at_u=0,
        replace_units=24,
        new_regs=4,
        new_outs=3,
    )

    # 2. DynamicIslandContentView.onAttachedToWindow()V (regs=3, ins=1 -> p0=v2, end=@23 return-void)
    ci_att = m.code_by_off[m._find_method_entry(cls_view, "onAttachedToWindow", "V", ())[2]]
    assert len(ci_att.units) == 24 and ci_att.registers_size == 3 and ci_att.ins_size == 1 and ci_att.units[23] == 0x000E
    a_att = dm.Asm(m)
    a_att.invoke_static([2], cls_hook, "onAttached", "V", (cls_view,))
    m.patch_method_at(cls_view, "onAttachedToWindow", "V", (), a_att.units(), at_u=23, replace_units=0)

    # 3. DynamicIslandContentView.onDetachedFromWindow()V (regs=5, ins=1 -> p0=v4, end=@95 return-void)
    ci_det = m.code_by_off[m._find_method_entry(cls_view, "onDetachedFromWindow", "V", ())[2]]
    assert len(ci_det.units) == 96 and ci_det.registers_size == 5 and ci_det.ins_size == 1 and ci_det.units[95] == 0x000E
    a_det = dm.Asm(m)
    a_det.invoke_static([4], cls_hook, "onDetached", "V", (cls_view,))
    m.patch_method_at(cls_view, "onDetachedFromWindow", "V", (), a_det.units(), at_u=95, replace_units=0)

    out = m.build()
    dm.verify_dex_strict(out)
    return out


def patch_settings_classes2(dex_bytes: bytes) -> bytes:
    """Hook NotificationStatusBarSettings.onCreate and onResume to KiIslandGlowPref."""
    m = dm.DexMutator(dex_bytes)
    cls_frag = "Lcom/android/settings/NotificationStatusBarSettings;"
    cls_pref = "Lcom/android/settings/KiIslandGlowPref;"
    cls_fcompat = "Landroidx/preference/PreferenceFragmentCompat;"

    # onCreate(Bundle): regs=3, ins=2 -> p0=v1, end=@134 return-void
    ci_cr = m.code_by_off[m._find_method_entry(cls_frag, "onCreate", "V", ("Landroid/os/Bundle;",))[2]]
    assert len(ci_cr.units) == 135 and ci_cr.registers_size == 3 and ci_cr.ins_size == 2 and ci_cr.units[134] == 0x000E
    a_cr = dm.Asm(m)
    a_cr.invoke_static([1], cls_pref, "setup", "V", (cls_fcompat,))
    m.patch_method_at(cls_frag, "onCreate", "V", ("Landroid/os/Bundle;",), a_cr.units(), at_u=134, replace_units=0)

    # onResume(): regs=3, ins=1 -> p0=v2, end=@53 return-void
    ci_rs = m.code_by_off[m._find_method_entry(cls_frag, "onResume", "V", ())[2]]
    assert len(ci_rs.units) == 54 and ci_rs.registers_size == 3 and ci_rs.ins_size == 1 and ci_rs.units[53] == 0x000E
    a_rs = dm.Asm(m)
    a_rs.invoke_static([2], cls_pref, "sync", "V", (cls_fcompat,))
    m.patch_method_at(cls_frag, "onResume", "V", (), a_rs.units(), at_u=53, replace_units=0)

    out = m.build()
    dm.verify_dex_strict(out)
    return out


def ensure_settings_backup() -> None:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    if BACKUP_SETTINGS.exists():
        return
    with zipfile.ZipFile(ROM_SETTINGS, "r") as z:
        assert "classes14.dex" not in z.namelist(), (
            f"{ROM_SETTINGS} already has classes14.dex but backup {BACKUP_SETTINGS} is missing"
        )
    shutil.copy2(ROM_SETTINGS, BACKUP_SETTINGS)


def main() -> None:
    assert BACKUP_PLUGIN.is_file(), f"Missing clean plugin backup: {BACKUP_PLUGIN}"
    assert ROM_SETTINGS.is_file(), f"Missing Settings.apk: {ROM_SETTINGS}"
    ensure_settings_backup()

    plugin_classes4 = compile_single_dex(
        PLUGIN_STUBS,
        "miui/systemui/dynamicisland/KiIslandGlowHook.java",
        PLUGIN_HOOK_JAVA,
    )
    settings_classes14 = compile_single_dex(
        SETTINGS_STUBS,
        "com/android/settings/KiIslandGlowPref.java",
        SETTINGS_PREF_JAVA,
    )

    with zipfile.ZipFile(BACKUP_PLUGIN, "r") as z:
        plugin_c2 = patch_plugin_classes2(z.read("classes2.dex"))
        plugin_agsl = patch_agsl_shader(z.read(AGSL_PATH))

    rewrite_apk_preserving_sigblock(
        BACKUP_PLUGIN,
        ROM_PLUGIN,
        {
            "classes2.dex": plugin_c2,
            "classes4.dex": plugin_classes4,
            AGSL_PATH: plugin_agsl,
        },
    )
    os.chmod(ROM_PLUGIN, 0o644)

    with zipfile.ZipFile(BACKUP_SETTINGS, "r") as z:
        settings_c2 = patch_settings_classes2(z.read("classes2.dex"))

    rewrite_apk_preserving_sigblock(
        BACKUP_SETTINGS,
        ROM_SETTINGS,
        {
            "classes2.dex": settings_c2,
            "classes14.dex": settings_classes14,
        },
    )
    os.chmod(ROM_SETTINGS, 0o644)

    report = {
        "global_key": GLOW_KEY,
        "default_value": 1,
        "plugin": verify_apk(ROM_PLUGIN),
        "settings": verify_apk(ROM_SETTINGS),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
