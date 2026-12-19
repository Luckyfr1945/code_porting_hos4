#!/usr/bin/env python3
"""Build minimal KernelSU/Magisk module bundling Telephony, CTS, and Depth Wallpaper fixes."""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
WORK = SCRIPTS.parent
ROM = WORK / "port/ROM"
OUT_ZIP = WORK / "output/KiFixes-Telephony-CTS-Depth-HOS4.zip"

sys.path.insert(0, str(SCRIPTS))
from fix_taiyi_depth_sm8250 import REMOVE_CONFIGS, REMOVE_MODELS, REMOVE_PLUGINS

CORE_ANNOTATOR_SRC = WORK / "recovery-package/cts/core_annotator.fb"
EXPECTED_CORE_ANNOTATOR_SHA1 = "df5edec5329f90431796843d91eb68692cb3d93a"

ROM_ASSETS: tuple[tuple[Path, str], ...] = (
    (ROM / "product/overlay/KiNetworkStackOverlay.apk", "system/product/overlay/KiNetworkStackOverlay.apk"),
    (ROM / "product/overlay/KiTelephonyMunchOverlay.apk", "system/product/overlay/KiTelephonyMunchOverlay.apk"),
    (ROM / "product/etc/sysconfig/ki_telephony_powersave.xml", "system/product/etc/sysconfig/ki_telephony_powersave.xml"),
    (ROM / "mi_ext/product/ai/taiyi/config/segment_gpu.json", "taiyi_gpu/config/segment_gpu.json"),
    (
        ROM / "mi_ext/product/ai/taiyi/plugin/segment_v3_gpu/3/plugin-segment-segment_v3_gpu-3.taiyi",
        "taiyi_gpu/plugin/segment_v3_gpu/3/plugin-segment-segment_v3_gpu-3.taiyi",
    ),
    (
        ROM / "mi_ext/product/ai/taiyi/model/segment_model_gpu/1/segment_model_gpu-1.taiyi.model",
        "taiyi_gpu/model/segment_model_gpu/1/segment_model_gpu-1.taiyi.model",
    ),
    (CORE_ANNOTATOR_SRC, "cts/core_annotator.fb"),
)

MODULE_PROP = """id=ki_telephony_cts_depth
name=Ki Fixes: Telephony + CTS + Depth Wallpaper
version=v1.0
versionCode=100
author=Ki Project
description=Compact KernelSU/Magisk hotfix bundle for KiProject HOS4 munch: Telephony/NetworkStack stability, Circle to Search (CTS) fix, and SM8250 Taiyi GPU Depth Wallpaper.
"""

CTS_HEAL_SH = f"""#!/system/bin/sh
# Shared helper sourced by customize.sh and service.sh to repair corrupt CTS core_annotator.fb.
heal_cts_annotator() {{
    mod_base=$1
    clean_fb="$mod_base/cts/core_annotator.fb"
    expected="{EXPECTED_CORE_ANNOTATOR_SHA1}"
    [ -f "$clean_fb" ] || return 0
    for gsa_dir in /data/user/[0-9]*/com.google.android.googlequicksearchbox; do
        [ -d "$gsa_dir" ] || continue
        dd_pub="$gsa_dir/files/googleapp/shared/datadownload/public"
        [ -d "$dd_pub" ] || continue
        cf="$dd_pub/datadownloadfile_1795483764397"
        need_stop=0
        if [ -f "$cf" ]; then
            cf_sum=$(sha1sum < "$cf" 2>/dev/null)
            cf_sum=${{cf_sum%% *}}
            if [ "$cf_sum" != "$expected" ]; then
                need_stop=1
            fi
        fi
        has_empty=0
        for df in "$dd_pub"/datadownloadfile_*; do
            [ -f "$df" ] || continue
            if [ ! -s "$df" ]; then
                has_empty=1
                need_stop=1
                break
            fi
        done
        if [ "$need_stop" = 1 ]; then
            if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && command -v am >/dev/null 2>&1; then
                am force-stop com.google.android.googlequicksearchbox >/dev/null 2>&1 || true
            fi
            if [ -f "$cf" ]; then
                cf_sum=$(sha1sum < "$cf" 2>/dev/null)
                cf_sum=${{cf_sum%% *}}
                if [ "$cf_sum" != "$expected" ]; then
                    cat "$clean_fb" > "$cf" 2>/dev/null || true
                fi
            fi
            if [ "$has_empty" = 1 ]; then
                for df in "$dd_pub"/datadownloadfile_*; do
                    [ -f "$df" ] && [ ! -s "$df" ] && rm -f "$df" 2>/dev/null || true
                done
                rm -f "$gsa_dir"/shared_prefs/gms_icing_mdd*.xml 2>/dev/null || true
            fi
        fi
    done
}}

cleanup_taiyi_8950_caches() {{
    stopped=0
    stop_aiservice() {{
        if [ "$stopped" = 0 ] && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && command -v am >/dev/null 2>&1; then
            am force-stop com.xiaomi.aiservice >/dev/null 2>&1 || true
            stopped=1
        fi
    }}
    if [ -e /data/user/0/com.xiaomi.aiservice/databases/ai_db ]; then
        stop_aiservice
        rm -f /data/user/0/com.xiaomi.aiservice/databases/ai_db* 2>/dev/null || true
    fi
    for p in {' '.join(REMOVE_PLUGINS)}; do
        for dir in \
            "/data/user/0/com.xiaomi.aiservice/files/taiyi_plugin_data/$p" \
            "/data/user/0/com.xiaomi.aiservice/files/taiyi_plugin_persist/$p" \
            "/data/user_de/0/com.xiaomi.aiservice/taiyi/plugin/$p"; do
            if [ -e "$dir" ]; then
                stop_aiservice
                rm -rf "$dir" 2>/dev/null || true
            fi
        done
    done
    for m in {' '.join(REMOVE_MODELS)}; do
        dir="/data/user_de/0/com.xiaomi.aiservice/taiyi/model/$m"
        if [ -e "$dir" ]; then
            stop_aiservice
            rm -rf "$dir" 2>/dev/null || true
        fi
    done
}}
"""


def render_post_fs_data() -> str:
    rm_cfg = "|".join(REMOVE_CONFIGS)
    rm_plg = "|".join(REMOVE_PLUGINS)
    rm_mod = "|".join(REMOVE_MODELS)
    return f"""#!/system/bin/sh
MODDIR=${{0%/*}}
TAIYI_TARGET=/mi_ext/product/ai/taiyi
TAIYI_ALT=/mnt/vendor/mi_ext/product/ai/taiyi
SRC_GPU="$MODDIR/taiyi_gpu"

case "$(getprop ro.product.device)" in
    munch|munchin) ;;
    *) exit 0 ;;
esac

[ -d "$TAIYI_TARGET" ] || exit 0
[ -f "$SRC_GPU/config/segment_gpu.json" ] || exit 0

# Skip if mi_ext.img already includes SM8250 Taiyi GPU and has no SM8950 QNN leftovers.
if [ -f "$TAIYI_TARGET/config/segment_gpu.json" ] && \\
   [ ! -e "$TAIYI_TARGET/config/segment_qcom_qnn_8950.json" ] && \\
   [ ! -d "$TAIYI_TARGET/plugin/segment_v3_npu" ]; then
    exit 0
fi

ORIG=/mnt/ki_taiyi_orig
MERGED=/mnt/ki_taiyi_merged

for m in "$TAIYI_ALT" "$TAIYI_TARGET"; do
    umount "$m" 2>/dev/null || true
done
umount -l "$MERGED" 2>/dev/null || true
umount -l "$ORIG" 2>/dev/null || true

mkdir -p "$ORIG" "$MERGED" || exit 1
mount -o bind "$TAIYI_TARGET" "$ORIG" || exit 1

mount -t tmpfs -o size=16M,mode=0755 tmpfs "$MERGED" || exit 1

mkdir -p "$MERGED/config" "$MERGED/plugin/segment_v3_gpu/3" "$MERGED/model/segment_model_gpu/1" || exit 1

for cfg in "$ORIG"/config/*.json; do
    [ -f "$cfg" ] || continue
    name=${{cfg##*/}}
    case "$name" in
        {rm_cfg}|segment_gpu.json) continue ;;
        *) cp -f "$cfg" "$MERGED/config/$name" ;;
    esac
done
cp -f "$SRC_GPU/config/segment_gpu.json" "$MERGED/config/segment_gpu.json"
cp -f "$SRC_GPU/plugin/segment_v3_gpu/3/plugin-segment-segment_v3_gpu-3.taiyi" \\
    "$MERGED/plugin/segment_v3_gpu/3/plugin-segment-segment_v3_gpu-3.taiyi"
cp -f "$SRC_GPU/model/segment_model_gpu/1/segment_model_gpu-1.taiyi.model" \\
    "$MERGED/model/segment_model_gpu/1/segment_model_gpu-1.taiyi.model"

chmod 0755 "$MERGED" "$MERGED/config" "$MERGED/plugin" "$MERGED/model" \\
    "$MERGED/plugin/segment_v3_gpu" "$MERGED/plugin/segment_v3_gpu/3" \\
    "$MERGED/model/segment_model_gpu" "$MERGED/model/segment_model_gpu/1"
chmod 0644 "$MERGED"/config/*.json \\
    "$MERGED/plugin/segment_v3_gpu/3/plugin-segment-segment_v3_gpu-3.taiyi" \\
    "$MERGED/model/segment_model_gpu/1/segment_model_gpu-1.taiyi.model"

# Label tmpfs files before bind-mounting read-only EROFS subdirectories.
chcon -R u:object_r:system_file:s0 "$MERGED" 2>/dev/null || true

for pdir in "$ORIG"/plugin/*; do
    [ -d "$pdir" ] || continue
    name=${{pdir##*/}}
    case "$name" in
        {rm_plg}|segment_v3_gpu) continue ;;
        *)
            mkdir -p "$MERGED/plugin/$name"
            chmod 0755 "$MERGED/plugin/$name"
            chcon u:object_r:system_file:s0 "$MERGED/plugin/$name" 2>/dev/null || true
            mount -o bind "$pdir" "$MERGED/plugin/$name"
            ;;
    esac
done

for mdir in "$ORIG"/model/*; do
    [ -d "$mdir" ] || continue
    name=${{mdir##*/}}
    case "$name" in
        {rm_mod}|segment_model_gpu) continue ;;
        *)
            mkdir -p "$MERGED/model/$name"
            chmod 0755 "$MERGED/model/$name"
            chcon u:object_r:system_file:s0 "$MERGED/model/$name" 2>/dev/null || true
            mount -o bind "$mdir" "$MERGED/model/$name"
            ;;
    esac
done

mount -o bind "$MERGED" "$TAIYI_TARGET" || exit 1
if [ -d "$TAIYI_ALT" ]; then
    mount -o bind "$MERGED" "$TAIYI_ALT" || true
fi
umount -l "$ORIG" 2>/dev/null || true
rmdir "$ORIG" 2>/dev/null || true
"""


CUSTOMIZE_SH = """case "$(getprop ro.product.device)" in
    munch|munchin) ;;
    *) abort "! This module is for the POCO F4 (munch)." ;;
esac

[ "$(getprop ro.build.version.sdk)" = "37" ] ||
    abort "! This module requires Android 17 (HyperOS 4)."

case "$(getprop ro.build.version.incremental)" in
    OS4.0.*) ;;
    *) ui_print "! Warning: untested incremental $(getprop ro.build.version.incremental)" ;;
esac

ui_print "- Installing Telephony + CTS + Depth Wallpaper fixes"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/cts/heal.sh" 0 0 0755
chcon -R u:object_r:system_file:s0 "$MODPATH/system" 2>/dev/null || true

# Clear static RRO idmaps for our product overlays so reboot regenerates clean mappings.
rm -f /data/resource-cache/product@overlay@KiNetworkStackOverlay.apk@idmap \
      /data/resource-cache/product@overlay@KiTelephonyMunchOverlay.apk@idmap 2>/dev/null || true

. "$MODPATH/cts/heal.sh"
heal_cts_annotator "$MODPATH"
cleanup_taiyi_8950_caches
touch "$MODPATH/.taiyi_cleaned" 2>/dev/null || true
"""

SERVICE_SH = """#!/system/bin/sh
MODDIR=${0%/*}

case "$(getprop ro.product.device)" in
    munch|munchin) ;;
    *) exit 0 ;;
esac

tries=0
until [ "$(getprop sys.boot_completed)" = "1" ]; do
    [ "$tries" -lt 60 ] || exit 1
    tries=$((tries + 1))
    sleep 2
done

# Ensure Telephony & CTS overlays and IWLAN power-save exemption are active.
for ovl in \
    com.projectki.networkstack.overlay \
    com.projectki.telephony.munch \
    com.android.overlay.circletosearch \
    com.google.android.overlay.gmsconfig.gsa; do
    cmd overlay enable --user 0 "$ovl" >/dev/null 2>&1 || true
done
cmd deviceidle whitelist +vendor.qti.iwlan >/dev/null 2>&1 || true

# Ensure CTS / Assist permissions and secure settings match working state.
appops set com.google.android.googlequicksearchbox READ_SCREEN_CONTEXT allow >/dev/null 2>&1 || true
settings put secure assist_screenshot_enabled 1 >/dev/null 2>&1 || true
settings put secure assist_structure_enabled 1 >/dev/null 2>&1 || true
settings put secure contextual_search_package com.google.android.googlequicksearchbox >/dev/null 2>&1 || true
settings put secure search_all_entrypoints_enabled 1 >/dev/null 2>&1 || true
settings put system NavLongPress launch_google_search >/dev/null 2>&1 || true
settings put system long_press_home_key_no_ui launch_google_search >/dev/null 2>&1 || true

. "$MODDIR/cts/heal.sh"
heal_cts_annotator "$MODDIR"

if [ ! -e "$MODDIR/.taiyi_cleaned" ]; then
    cleanup_taiyi_8950_caches
    touch "$MODDIR/.taiyi_cleaned" 2>/dev/null || true
fi
"""


def build_module() -> None:
    for src, _ in ROM_ASSETS:
        assert src.is_file(), f"Missing required asset: {src}"
    core_sha1 = hashlib.sha1(CORE_ANNOTATOR_SRC.read_bytes()).hexdigest()
    assert core_sha1 == EXPECTED_CORE_ANNOTATOR_SHA1, f"Unexpected core_annotator.fb SHA1: {core_sha1}"

    post_fs = render_post_fs_data()

    # Syntax-check all shell scripts before archiving.
    with tempfile.TemporaryDirectory(prefix="ki-mod-chk-") as td:
        td_p = Path(td)
        for name, content in (
            ("customize.sh", CUSTOMIZE_SH),
            ("post-fs-data.sh", post_fs),
            ("service.sh", SERVICE_SH),
            ("heal.sh", CTS_HEAL_SH),
        ):
            p = td_p / name
            p.write_text(content, encoding="utf-8")
            subprocess.run(["sh", "-n", str(p)], check=True)

    partial = OUT_ZIP.with_suffix(".zip.partial")
    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(partial, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("module.prop", MODULE_PROP)
        z.writestr("customize.sh", CUSTOMIZE_SH)
        for script_name, content in (
            ("post-fs-data.sh", post_fs),
            ("service.sh", SERVICE_SH),
            ("cts/heal.sh", CTS_HEAL_SH),
        ):
            zi = zipfile.ZipInfo(script_name)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o100755 << 16
            z.writestr(zi, content.encode("utf-8"))
        for src, dst in ROM_ASSETS:
            z.write(src, dst)

    with zipfile.ZipFile(partial, "r") as z:
        assert z.testzip() is None
        names = set(z.namelist())
        expected_names = {
            "module.prop",
            "customize.sh",
            "post-fs-data.sh",
            "service.sh",
            "cts/heal.sh",
            *(dst for _, dst in ROM_ASSETS),
        }
        assert expected_names.issubset(names), expected_names - names
        for src, dst in ROM_ASSETS:
            assert hashlib.sha256(z.read(dst)).digest() == hashlib.sha256(src.read_bytes()).digest(), dst

    partial.replace(OUT_ZIP)
    mod_sha256 = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    OUT_ZIP.with_suffix(".zip.sha256").write_text(f"{mod_sha256}  {OUT_ZIP.name}\n", encoding="utf-8")
    print(f"Built module: {OUT_ZIP} ({OUT_ZIP.stat().st_size} bytes, sha256={mod_sha256})")


if __name__ == "__main__":
    build_module()
