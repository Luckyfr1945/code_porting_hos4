# code_porting_hos4

Porting scripts and notes for HyperOS 4 (OS4.0.8.0.XFRMIXM) on POCO F4 (`munch`).

Scripts, recovery installer, and docs only. No ROM dumps, `.img`, `.apk`, `.so`, firmware, or signing keys are included here.

## Build, Verify, and Repack

- `build_images.py` — builds ext4 partition images (`system`, `system_ext`, `product`, `mi_ext`, `vendor`, `odm`).
- `verify_images.py` — checks ext4 roundtrip files, symlinks, ownership, modes, and SELinux labels.
- `build_boot.py` — builds `boot.img` / `vendor_boot.img`.
- `verify_boot.py` — verifies boot image layout and contents.
- `build_precompiled_sepolicy.py` — compiles SELinux policy.
- `check_policy.py` — validates SELinux policy rules.
- `build_super.py` — packs logical partitions into `super.raw.img` (or sparse `super.img`).
- `compress_recovery_super.py` — compresses `super.raw.img` with `zstd` (`KI_ZSTD_LEVEL`) and checks decompressed SHA-256.
- `package_hongkong_release.py` — builds `kiproject-HOS4-port-hongkong.zip` with CRC, offset alignment, and checksums.
- `package_build.py` / `package_recovery.py` — older/general packaging helpers.
- `test_recovery_installer.py` — runs installer scenario checks.
- `finalize_props.py` — applies final `build.prop` values.
- `finalize_native_art_release.py` — finalizes native/ART release artifacts.
- `port_hongkong_base.py` / `port_hongkong_global_base_20261124.py` — base ROM porting setup.
- `prepare_device.py` / `prepare_compat.py` — prepares `munch` vendor/compatibility files.
- `install_bootctl_aidl.py` — installs AIDL `bootctl` support.

## Camera Fixes

- `patch_camera_front_fix.py` — current front camera fix:
  - `MiuiCamera.apk` (`classes.dex`, `LF1/n3;->a` @ `0x4b3692`): widens high-accuracy ratio tolerance to `0.02f` so 3:4 uses native `5184x3904` / `2592x1952` instead of falling back to `1600x1200` (which caused the 1440x1080/stride-1472 green glitch in Front Portrait).
  - `libmialgoengine.so` (`flipImage` @ `0x2a873`): reverts the old unconditional UV swap back to NV12 passthrough so 16:9 / 1:1 / Full stop turning blue.
- `patch_mia_front_nv21.py` — older UV swap patch kept for reference (reverted by `patch_camera_front_fix.py`).
- `patch_camera_capture_zoom.py` — capture zoom, SR off, and ultra-wide LDC default off patches.
- `apply_iphone_zoom_20261123.py` — smoother zoom curve and lens switch animation.
- `patch_camera_bokeh_deinit_uaf.py` — fixes bokeh deinit use-after-free in `libmialgoengine.so`.
- `patch_camera_depth_model_error.py` — fixes depth model error in `libanc_dc_base.so`.
- `fix_taiyi_depth_sm8250.py` — SM8250 depth fix.
- `patch_camera_zoom.py` / `v2` / `v3` / `patch_miuikamera.py` — earlier camera experiments/patches.

## System, Boot, and Hardware Fixes

- `enable_decrypt_and_brightness.py` — enables decryption and fixes brightness handling.
- `fix_brightness_and_otp.py` — brightness and OTP autofill fixes.
- `fix_boot_errors.py` — fixes early boot errors.
- `build_normal_init_fix.py` — init fixes.
- `fix_cts_rom_20261129.py` — CTS/compatibility fixes.
- `fix_ime_insets.py` / `build_ime_bottom_overlay.py` — keyboard bottom inset fix and overlay.
- `fix_volte_munch_20261201.py` — VoLTE fix for `munch`.
- `build_network_telephony_fixes.py` / `build_phone_product.py` — telephony and network overlays/configs.
- `apply_xiaomi_dialer_sms_20261123.py` — Xiaomi dialer/messaging integration.
- `apply_mediadrm_hidl_fix_20261123.py` — MediaDRM HIDL fix.
- `patch_adreno_cl_leavecontext.py` — Adreno OpenCL compiler link-error fix.
- `bake_kashi_enforce_20261202.py` — keeps SELinux Enforcing setup baked in.
- `prepare_native_appzygote_compat_20261207.py` / `prepare_native_zygote_logfd_20261207.py` / `fit_native_zygote_image_20261207.py` / `native_zygote_logfd_20261207.S` — native zygote/app_zygote compat patches.
- `audit_app_launches_20261207.sh` / `summarize_app_launch_audit_20261207.py` — app launch audit helpers.

## Performance, Thermal, and UI Tweaks

- `apply_boot_speed_fixes.py` — faster boot tweaks.
- `apply_sf_optimization_fixes_20261122.py` — SurfaceFlinger tweaks.
- `apply_scroll_smoothness_20261123.py` / `apply_openclose_smoothness_20261123.py` / `apply_stock_smoothness_20261123.py` — UI/scroll/animation smoothness.
- `apply_rom_blur_thermal_fixes_20261129.py` / `apply_rom_thermal_mem_fixes_r2_20261129.py` — blur, thermal, and memory tweaks.
- `apply_f4_charge_smooth_clean.py` — charging tweaks for `munch`.
- `disable_overheat_notif_20261202.py` — disables overheat warning popup.
- `tune_mglru_ram_20261202.py` — MGLRU tuning script (historical; left untouched on later builds).
- `apply_cl_and_log_noise_fixes.py` / `apply_ufw_log_noise_20261122.py` — cuts noisy logs.
- `apply_freestyle_cc_20261123.py` — Control Center style tweak.
- `apply_dynamic_island_mods_20261124.py` / `apply_island_glow_toggle_20261201.py` / `island-module/` — Dynamic Island positioning and glow toggle module.
- `build_statusbar_padding_module.py` — status bar clock/cutout alignment overlay helper.
- `build_branding_overlay.py` / `build_furina_easter_egg.py` — branding overlay and easter egg app builder.
- `build_malicious_apk.py` / `patch_malicious_backend.py` — custom system tool APK and backend patch.
- `patch_miui_services.py` / `patch_services_flag_secure.py` — framework/services patches (incl. `FLAG_SECURE`).
- `patch_miuihome_search_appvault_20261206.py` — launcher search / App Vault patch.

## Debloat, Apps, and Kernel

- `debloat_20261120.py` / `debloat_google_apps_20261119.py` / `remove_sysapp_updater_20261202.py` / `block_msa_splash_20261202.py` / `hide_wallpaper_carousel_20261206.py` — debloat and ad/updater removal.
- `build_lunaris_dolby_app.py` / `integrate_lunaris_dolby.py` — Lunaris Dolby app build and integration.
- `integrate_corepatch_and_aod_v4.py` / `package_corepatch_aod_v4.py` — CorePatch & AOD integration.
- `integrate_installer_v3.py` / `package_installer_v3.py` — package installer integration.
- `integrate_llions_gallery_filemanager_20261201.py` / `fix_llions_filemanager_20261201.py` — Gallery & File Manager integration/fix.
- `integrate_thememanager_appvault_20261201.py` / `apply_thememanager_adfree_kernel_fix_20261201.py` — Theme Manager & App Vault integration.
- `integrate_unduhan_n_20261206.py` — misc app integration.
- `apply_audit_fixes_20261123.py` / `apply_polish_fixes_20261122.py` / `apply_rom_r3_cleanup_20261129.py` / `apply_rom_r4_20261130.py` — grouped cleanup/polish passes.
- `update_kernel_v17_20261124.py` / `apply_universal_kernel_20261201.py` / `update_kernel_oc_uv.py` / `build_stock_kernel_restore_zip.py` / `build_fixes_ksu_module.py` — kernel and KSU module helpers.
- `dex_mutator.py` — shared helper for safe in-place/rebuilt DEX bytecode edits.

## Other Folders

- `work/recovery-package/` — `install.sh`, `META-INF/`, and `README-ID.txt` for TWRP/recovery flashing.
- `GUIDE_PORTING_HOS4_MUNCH.md` — porting notes.

## Notes

- No signing keys are stored in this repo. Bring your own key if you repack APKs, and drop any stale `oat/` folder next to replaced APKs.
- After swapping `MiuiCamera.apk` on a dirty install, delete `munch_*_camera_cache.xml` (or clear Camera app data).
- On `munch`, `mi_ext` cannot be flashed directly in `fastbootd`. Rebuild `super.img` and flash it from bootloader or recovery ZIP instead.

## License

MIT — see [LICENSE](LICENSE).
