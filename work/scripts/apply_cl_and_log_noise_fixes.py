#!/usr/bin/env python3
"""2026-11-19 fixes (idempotent, backs up originals once):

1. vendor/lib64/libadreno_compiler_cl.so: reorder clang::LeaveContext teardown so a failed
   OpenCL link returns an error instead of abort() (CapCut export crash, see
   patch_adreno_cl_leavecontext.py).
2. system_ext/etc/build.prop: silence per-frame SurfaceFlinger debug spam
   (MI-SF "setPrivacyMode AidlIntf is null" W/D pairs, Region transparentRegionHint dumps).
3. system_ext_sepolicy.cil: two functional allows (perf HAL reading system_server /proc
   files, system_suspend reading wakeup stats under battery power_supply sysfs) and
   dontaudit rules for high-volume, behaviour-neutral denials seen on device.
"""
from __future__ import annotations

import hashlib
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import patch_adreno_cl_leavecontext as clpatch  # noqa: E402
from fix_boot_errors import update_prop_file  # noqa: E402

WORK = Path(__file__).resolve().parents[1]
ROM = WORK / "port" / "ROM"
BACKUP = WORK / "backups" / "cl-log-noise-20261119"

CL_LIB = ROM / "vendor" / "lib64" / "libadreno_compiler_cl.so"
CL_PATCHED_SHA = "1ce722b4b2165f73f442a29bb3e68cfb7174086602e6f6b1f0be339b19c909eb"

PROP_FILE = ROM / "system_ext" / "etc" / "build.prop"
PROPS = {
    "log.tag.MI-SF": "E",
    "log.tag.Region": "I",
}

CIL_FILE = ROM / "system_ext" / "etc" / "selinux" / "system_ext_sepolicy.cil"
CIL_START = "; BEGIN_KIPROJECT_PERF_NOISE"
CIL_END = "; END_KIPROJECT_PERF_NOISE"
_FILE_R = "(file (read open getattr map))"
CIL_RULES = "\n".join([
    CIL_START,
    "(allow vendor_hal_perf_default system_server (file (read open getattr)))",
    "(allow system_suspend vendor_sysfs_battery_supply (dir (search read open getattr)))",
    "(allow system_suspend vendor_sysfs_battery_supply (file (read open getattr)))",
    *[f"(dontaudit appdomain {t} {_FILE_R})" for t in (
        "vendor_display_prop", "vendor_audio_prop", "vendor_frc_prop", "vendor_turbosched_prop",
        "vendor_mm_mi_prop", "vendor_camera_sensor_prop", "qemu_hw_prop", "oem_unlock_prop",
        "serialno_prop")],
    "(dontaudit appdomain default_android_service (service_manager (find)))",
    "(dontaudit appdomain input_device (dir (search)))",
    "(dontaudit appdomain mnt_vendor_file (dir (search)))",
    "(dontaudit appdomain sysfs_net (dir (search)))",
    "(dontaudit appdomain vendor_sysfs_devfreq (dir (search read)))",
    "(dontaudit appdomain mcd_data_file (dir (search)))",
    "(dontaudit system_app vendor_sysfs_kgsl_gpuclk (file (read open getattr)))",
    f"(dontaudit surfaceflinger vendor_frc_prop {_FILE_R})",
    "(dontaudit vendor_hal_perf_default hal_audio_default (dir (search)))",
    "(dontaudit vendor_hal_citsensorservice_xiaomi_default vendor_diag_device (chr_file (read write open)))",
    *[f"(dontaudit {d} vendor_default_prop {_FILE_R})" for d in ("mediaserver", "cameraserver", "dex2oat")],
    CIL_END,
])


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def backup(p: Path) -> None:
    dst = BACKUP / p.relative_to(ROM)
    if not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dst)


def main() -> None:
    digest = sha256(CL_LIB)
    if digest == clpatch.SHA_STOCK:
        backup(CL_LIB)
        tmp = CL_LIB.with_suffix(".so.tmp")
        clpatch.main(str(CL_LIB), str(tmp))
        shutil.copymode(CL_LIB, tmp)
        tmp.replace(CL_LIB)
        print("[OK] patched", CL_LIB.relative_to(ROM))
    elif digest == CL_PATCHED_SHA:
        print("[SKIP] already patched", CL_LIB.relative_to(ROM))
    else:
        sys.exit(f"unexpected hash for {CL_LIB}: {digest}")
    assert sha256(CL_LIB) == CL_PATCHED_SHA

    backup(PROP_FILE)
    update_prop_file(PROP_FILE, PROPS)
    print("[OK] props", PROP_FILE.relative_to(ROM), PROPS)

    backup(CIL_FILE)
    text = CIL_FILE.read_text(encoding="utf-8")
    if CIL_START in text:
        pre, _, rest = text.partition(CIL_START)
        _, _, post = rest.partition(CIL_END)
        text = (pre.rstrip() + "\n" + post.lstrip()).strip() + "\n"
    CIL_FILE.write_text(text.rstrip() + "\n\n" + CIL_RULES + "\n", encoding="utf-8")
    print("[OK] sepolicy block", CIL_FILE.relative_to(ROM), CIL_RULES.count("\n") - 1, "rules")


if __name__ == "__main__":
    main()
