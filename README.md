# code_porting_hos4

Porting scripts and notes for HyperOS 4 (OS4.0.8.0.XFRMIXM) on POCO F4 (`munch`).

Scripts, recovery installer, and docs only. No ROM dumps, `.img`, `.apk`, `.so`, firmware, or signing keys are included here.

## What's inside

- `work/scripts/` — patch, image build, verify, and repack scripts.
  - `patch_camera_front_fix.py` — fixes the front 3:4 Portrait green glitch (`LF1/n3;->a`, widened tolerance to `0.02f` so it stops falling back to `1600x1200`) and reverts the unconditional UV swap in `libmialgoengine.so` (`flipImage`) so 16:9 / 1:1 / Full stop turning blue.
  - `build_images.py` & `verify_images.py` — ext4 rebuild and metadata checks.
  - `build_super.py` & `compress_recovery_super.py` — builds `super.raw.img` and compresses it with `zstd`.
  - `package_hongkong_release.py` — packs the recovery ZIP with checksums.
- `work/recovery-package/` — `install.sh`, `META-INF/`, and `README-ID.txt` for TWRP/recovery flashing.
- `GUIDE_PORTING_HOS4_MUNCH.md` — porting notes.

## Notes

- No signing keys are stored in this repo. Bring your own key if you repack APKs, and drop any stale `oat/` folder next to replaced APKs.
- After swapping `MiuiCamera.apk` on a dirty install, delete `munch_*_camera_cache.xml` (or clear Camera app data).
- On `munch`, `mi_ext` cannot be flashed directly in `fastbootd`. Rebuild `super.img` and flash it from bootloader or recovery ZIP instead.
