#!/usr/bin/env python3
"""
Fix IME / chat input box layout & animation stalls:
1. miui-services.jar: Disable MiuiSplitInputMethodImpl.reissueImeControlOnLeashReadyIfNeeded
   which destructively reissues IME leash for com.whatsapp with statsToken=null and
   initiallyVisible=true, triggering PHASE_CLIENT_ON_CONTROLS_CHANGED and 2s pending stalls.
2. miui-framework.jar: Make ViewRootImplStubImpl.shouldApplyInsetsChangedWhenCancel return true
   (matching AOSP default) so cancelled IME animations still dispatch WindowInsets updates.
3. GestureLineOverlay.apk: Use munch reference overlay (navigation_bar_frame_height=20dp)
   to eliminate 48dp (132px) vs 20dp (55px) bottom insets mismatch with Gboard/imeFrame.
"""
from __future__ import annotations

import shutil
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dex_mutator

ROOT = Path("/home/kiki/port-rom/work")
PORT_ROM = ROOT / "port/ROM"
REF_ROM = ROOT / "reference/full"
BUILD_CFG = ROOT / "port/build_config"


def rewrite_jar_dex(jar_path: Path, dex_name: str, mutate_fn) -> None:
    tmp = jar_path.with_suffix(".jar.tmp")
    with zipfile.ZipFile(jar_path, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            if info.filename == dex_name:
                raw = mutate_fn(raw)
                dex_mutator.verify_dex_strict(raw)
            ni = zipfile.ZipInfo(info.filename, date_time=(2009, 1, 1, 0, 0, 0))
            ni.compress_type = info.compress_type
            ni.external_attr = info.external_attr
            zout.writestr(ni, raw)
    tmp.replace(jar_path)


def patch_miui_services() -> None:
    jar_path = PORT_ROM / "system_ext/framework/miui-services.jar"

    def mutate(raw: bytes) -> bytes:
        dm = dex_mutator.DexMutator(raw)
        ci = dm.code_by_off[
            dm._find_method_entry(
                "Lcom/android/server/wm/MiuiSplitInputMethodImpl;",
                "reissueImeControlOnLeashReadyIfNeeded",
                "V",
                (
                    "Lcom/android/server/wm/ImeInsetsSourceProvider;",
                    "Lcom/android/server/wm/InsetsControlTarget;",
                    "Z",
                ),
            )[2]
        ]
        # Avoid stacking duplicate return-void if re-run
        if ci.units and ci.units[0] == 0x000E:
            print("miui-services.jar already patched")
            return raw
        dm.patch_method_at(
            "Lcom/android/server/wm/MiuiSplitInputMethodImpl;",
            "reissueImeControlOnLeashReadyIfNeeded",
            "V",
            (
                "Lcom/android/server/wm/ImeInsetsSourceProvider;",
                "Lcom/android/server/wm/InsetsControlTarget;",
                "Z",
            ),
            [0x000E],  # return-void
            at_u=0,
            replace_units=0,
        )
        return dm.build()

    rewrite_jar_dex(jar_path, "classes.dex", mutate)
    fsv = jar_path.with_name(jar_path.name + ".fsv_meta")
    if fsv.exists():
        fsv.unlink()
    print("Patched:", jar_path)


def patch_miui_framework() -> None:
    jar_path = PORT_ROM / "system_ext/framework/miui-framework.jar"

    def mutate(raw: bytes) -> bytes:
        dm = dex_mutator.DexMutator(raw)
        ci = dm.code_by_off[
            dm._find_method_entry(
                "Landroid/view/ViewRootImplStubImpl;",
                "shouldApplyInsetsChangedWhenCancel",
                "Z",
                ("I",),
            )[2]
        ]
        if ci.units[:2] == [0x1012, 0x000F]:
            print("miui-framework.jar already patched")
            return raw
        dm.patch_method_at(
            "Landroid/view/ViewRootImplStubImpl;",
            "shouldApplyInsetsChangedWhenCancel",
            "Z",
            ("I",),
            [0x1012, 0x000F],  # const/4 v0, 1; return v0
            at_u=0,
            replace_units=0,
        )
        return dm.build()

    rewrite_jar_dex(jar_path, "classes.dex", mutate)
    fsv = jar_path.with_name(jar_path.name + ".fsv_meta")
    if fsv.exists():
        fsv.unlink()
        print("Removed:", fsv)

    fs_cfg = BUILD_CFG / "system_ext_fs_config"
    lines = fs_cfg.read_text().splitlines()
    new_lines = [l for l in lines if not l.startswith("system_ext/framework/miui-framework.jar.fsv_meta ")]
    if len(new_lines) != len(lines):
        fs_cfg.write_text("\n".join(new_lines) + "\n")
        print("Updated:", fs_cfg)
    print("Patched:", jar_path)


def sync_gesture_line_overlay() -> None:
    src = REF_ROM / "product/overlay/GestureLineOverlay.apk"
    dst = PORT_ROM / "product/overlay/GestureLineOverlay.apk"
    shutil.copy2(src, dst)
    print("Synced GestureLineOverlay.apk from reference:", dst)


def main() -> None:
    patch_miui_services()
    patch_miui_framework()
    sync_gesture_line_overlay()


if __name__ == "__main__":
    main()
