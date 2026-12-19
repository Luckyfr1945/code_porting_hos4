#!/usr/bin/env python3
"""
Package kiproject-HOS4-port-hongkong.zip from verified EXT4/lower images + super.img.zst.
Preserves exact 64-bit SUPER_ZIP_OFFSET alignment for bundled BusyBox dd recovery installer,
verifies every member CRC + payload SHA-256, updates SHA256SUMS / BUILD-STATUS.md,
and generates kiproject-HOS4-port-hongkong.zip.sha256.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import struct
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAGE = ROOT / "recovery-package"
OUT = ROOT / "output"
REVISION = "20261216-HONGKONG-GLOBAL-OS4080-R1"


def load_json(name: str) -> dict:
    return json.loads((ROOT / "reports" / name).read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(8 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    fs = load_json("image-roundtrip-verification.json")
    supercheck = load_json("super-roundtrip-verification.json")
    boot = load_json("boot-verification.json")
    policy = load_json("policy-validation.json")
    compression = load_json("recovery-super-compression.json")
    tests = load_json("recovery-installer-tests.json")
    super_layout = load_json("super-build.json")
    hongkong_report = load_json("hongkong-port-integration.json")

    assert len(fs) == 6 and all(v["ownership_modes_and_labels_match"] for v in fs.values()), "Filesystem verification incomplete"
    assert len(supercheck) == 6 and all(supercheck.values()), "Super roundtrip failed"
    assert all(boot.values()) and policy["passed"], "Boot or SELinux policy verification failed"
    assert compression["decompression_roundtrip_verified"], "zstd roundtrip failed"
    assert compression["raw_sha256"] == super_layout["raw_sha256"], "Compressed super is stale vs verified super build"
    assert all(t["passed"] for t in tests["scenarios"]), "Installer scenario tests failed"

    staged_super = STAGE / "super.img.zst"
    assert staged_super.is_file() and sha256_file(staged_super) == compression["compressed_sha256"]

    all_parts = ("system", "system_ext", "product", "mi_ext", "vendor", "odm", "boot", "vendor_boot", "dtbo", "vbmeta", "vbmeta_system")
    part_info = {}
    for p in all_parts:
        img = OUT / f"{p}.img"
        part_info[p] = {"bytes": img.stat().st_size, "sha256": sha256_file(img)}
        if p in fs:
            assert part_info[p]["sha256"] == fs[p]["sha256"], f"Hash mismatch vs verify_images for {p}"
            assert part_info[p]["sha256"] == super_layout["partition_sha256"][p], f"Stale super payload for {p}"

    images = ["boot", "vendor_boot", "dtbo", "vbmeta_system", "vbmeta"]
    fw_dir = ROOT / "munch-assets/firmware"
    fw_parts = [
        "abl", "aop", "bluetooth", "cmnlib", "cmnlib64", "devcfg", "dsp",
        "featenabler", "hyp", "imagefv", "keymaster", "modem", "qupfw",
        "tz", "uefisecapp", "xbl", "xbl_config",
    ]
    (STAGE / "images").mkdir(exist_ok=True)
    for part in images:
        shutil.copy2(OUT / f"{part}.img", STAGE / "images" / f"{part}.img")
    for part in fw_parts:
        shutil.copy2(fw_dir / f"{part}.img", STAGE / "images" / f"{part}.img")
    all_staged = images + fw_parts
    imageinfo = {
        f"{p}.img": {"bytes": (STAGE / "images" / f"{p}.img").stat().st_size, "sha256": sha256_file(STAGE / "images" / f"{p}.img")}
        for p in all_staged
    }
    (STAGE / "images/SHA256SUMS").write_text(
        "".join(f"{v['sha256']}  {k}\n" for k, v in imageinfo.items()), encoding="utf-8"
    )
    staging_kib = (sum(v["bytes"] for v in imageinfo.values()) + 1023) // 1024 + 65536

    def write_build_env(offset: int) -> None:
        (STAGE / "build.env").write_text(
            f"INSTALLER_REVISION='{REVISION}'\n"
            f"SUPER_BYTES={compression['raw_bytes']}\n"
            f"SUPER_SHA256='{compression['raw_sha256']}'\n"
            f"SUPER_ZST_SHA256='{compression['compressed_sha256']}'\n"
            f"STAGING_KIB={staging_kib}\n"
            f"SUPER_ZIP_OFFSET={offset:<20d}\n"
            f"SUPER_ZIP_BYTES={compression['zstd_bytes']:<20d}\n",
            encoding="utf-8",
        )

    write_build_env(0)

    provenance = {
        "base_migration": "Xiaomi 18 Pro Global (hongkong OS4.0.5.0.XFRMIXM) on munch stock vendor OS1.0.8.0.ULMIDXM + Ki-kernel Universal v1.7 (os_patch_level=2127-12)",
        "modified_partitions": ["system", "system_ext", "product", "mi_ext", "vendor", "boot", "vendor_boot"],
        "retained_verified_partitions": ["odm", "dtbo", "vbmeta", "vbmeta_system"],
        "partitions": part_info,
    }

    manifest = {
        "name": "Ki Project - HOS4 Port (POCO F4 / munch, Xiaomi 18 Pro Global OS4.0.5.0 Base)",
        "installer_revision": REVISION,
        "type": "recovery shell update-binary ZIP installer; TWRP recovery included",
        "devices": ["munch", "munchin"],
        "device_boot_tested": True,
        "device_installer_tested": False,
        "pre_stable_audit": load_json("pre-stable-device-20261207.json"),
        "native_zygote_compatibility": load_json("native-zygote-logfd-20261207.json"),
        "app_launch_audit": load_json("app-launch-audit-post-v2-20261207.json"),
        "kernel": "4.19.325-Ki-kernel-v1.7 (KSU+SUSFS, Mon Nov 23 22:21:45 WIB 2026, default OC+UV dtb_oc, os_patch_level=2127-12)",
        "source_archives": {
            "stock_vendor": "munch_id_global_images_OS1.0.8.0.ULMIDXM_20250409.0000.00_14.0_id_e7da784880.tgz",
            "donor": "hongkong_global_images_OS4.0.5.0.XFRMIXM_20261113.0000.00_17.0_global_9863d2134f.tgz",
            "reference_compat": "OS4.0.24.0.XKKCNXM (32-bit compat libs/apex/vndk30/selinux30 + dual-stack HIDL/AIDL ims/QtiTelephony)",
        },
        "derived_image_provenance": provenance,
        "hongkong_port_integration": hongkong_report,
        "small_images": imageinfo,
        "super": compression,
        "partition_layout": super_layout,
        "verification": {
            "filesystem_roundtrip": fs,
            "super_roundtrip": supercheck,
            "boot": boot,
            "policy": policy,
            "installer_host_simulation": tests,
        },
        "limitations": [
            "App launch audit was stopped at the user's request for packaging and handoff; remaining apps and complete in-app flows are not fully verified. See external app-launch audit report.",
            "User confirmed camera Foto -> Potret -> Foto no longer crashes and portrait blur is normal; complete stable hardware/suspend tests remain pending.",
            "Modified system, system_ext, product, mi_ext, vendor, boot, and vendor_boot partitions have been flashed via fastbootd, booted, and verified crash-free on a POCO F4 (d6c799dc, slot _a, SELinux Enforcing); the full recovery ZIP package itself has been verified on host and has not yet been flashed end-to-end inside TWRP.",
            "Decrypted build (FBE/metadata encryption/wrappedkey/inlinecrypt disabled in vendor, boot, vendor_boot fstabs): requires one-time Format Data (yes) in TWRP if current /data is encrypted.",
            "Normal/manual max brightness boosted slightly via display_id_4630946736638489729.xml transitionPoint 0.49975574 -> 0.64973131 (~500 -> ~620 nits; outdoor HBM 900 nits & 2047 max hardware step preserved).",
            "Stock HyperOS Control Center, SurfaceFlinger background blur and backpressure enabled, and the Malicious signature toggle removed. The separate CorePatch integration is unchanged.",
            "Adreno OpenCL compiler (vendor/lib64) patched: a failed program link now returns CL_OUT_OF_HOST_MEMORY instead of aborting the app (cause of the CapCut 20.3.0 export crash). Verified with an on-device clBuildProgram harness; a full CapCut export has not been confirmed yet. The 32-bit compiler is unchanged.",
            "SurfaceFlinger MI-SF/Region debug log spam silenced via log.tag props; high-volume harmless SELinux denials dontaudit-ed; perf HAL may read system_server /proc and system_suspend may read battery wakeup stats.",
            "Boot speed: vendor/etc/selinux/precompiled_sepolicy (compiled on device with the ROM secilc and init arguments; partition *_sepolicy_and_mapping.sha256 are content hashes, check_policy.py rejects stale output) and the 5 s opconfig wait removed. Measured on device: SELinux setup 8.62 s -> 0.58 s, boot animation end 41.3 s -> 26.3 s.",
            "Slim build: Gmail, Maps, Google Photos, YouTube, Link to Windows, Chrome, MIServiceGlobal, MiuiMmsGlobal, DownloadProviderUi, and MIUINotes moved to work/debloat-backup (core DownloadProvider and MmsService preserved). Static KiStatusBarEdgeOverlay (isStatic=true, priority=1005, padding=28px, top=28px, cut_out_center_y=54px) baked into product/overlay (APK verified with aapt2 & on-device idmap2 --policy product).",
            "Faster installer: no post-flash readback. A local ZIP's compressed super payload is SHA-256 checked before writing (recovery toybox/BoringSSL when available, BusyBox fallback). adb sideload reads the ZIP once and relies on zstd's frame content-size + XXH64 checksum; a corrupt sideload aborts after super (boot/TWRP untouched) with 'Do NOT reboot'. Host-simulated only (bash and arm64 BusyBox ash); pipeline timed on device against /dev/null.",
            "MiuiCamera 6.7.000070.0 photo zoom fixed (scripts/patch_camera_capture_zoom.py): still requests now get the preview's zoom crop (Ln9/r0;->o1 before build() in ShotParallelBurst.startSessionCapture) and photo mode no longer switches zoomed shots to the HAL super-resolution path, which on munch needs Xiaomi feature-hint/crop tags this camera never sends (results were always 1x). Verified on device at 2x/10x via bind mount; zoomed shots use MFNR instead of SR. APK re-signed with keys/camera (original was signed with an Android Debug key).",
            "AOSP cached-apps freezer cannot work with this kernel (binder driver lacks BINDER_FREEZE/BINDER_GET_FROZEN_INFO) and millet is disabled, so background apps are not frozen.",
            "Haptic bridge, legacy VINTF compatibility, power-button menu default, and locale-aware Additional settings overlay are included. The haptic bridge and VINTF changes were verified after a partition flash. The overlay resolved to English on the owner's en-US device.",
            "67W MAX charging fixed for POCO F4 (munch): apdo_max fallback in MiuiBatteryServiceImpl + quick_charge_type=4 gating on >=50W chargers (slow chargers unchanged), persist.vendor.accelerate.charge=true, and SystemUI lockscreen/HyperIsland 67W MAX display (MiuiSystemUI V2/V3 MIUI sigblock preserved via CorePatch).",
            "Smoothness & cleanup: UniperfClient bridged to Qualcomm BoostFramework, libqti-perfd-client_system AIDL perf2 probe bypassed directly to HIDL @2.2, SurfaceFlinger/animator pinned to big cores (4-6 / 6-7) with 120Hz default, Wallpaper Carousel removed, and unsupported donor features (DevicesOverlay gxzw/subscreen/satellite/eSIM/AON/UWB/qvirt/mosey/virtual_keyboard/sxrauxd) cleaned without editing .cil SELinux files.",
            "SurfaceFlinger optimized for SM8250 (munch): backpressure disabled (disable_backpressure=1, latch_unsignaled=1, predict_hwc_composition_strategy=0) with stock SM8250 high-FPS phase offsets, SF idle/touch timers at 2147483647 so DisplayModeDirector controls refresh rate, display cpu.shares raised to 6144, SurfaceFlinger & RenderEngine pinned to /dev/cpuset/misf (Gold cores 4-6) leaving Prime core 7 for UI/RenderThread, enable_frame_rate_override=true, and libdolphin loop removed.",
            "Lunaris Dolby Atmos + non-kernel open/close smoothness + audit cleanups: LunarisDolby integrated over munch native DAX3 3.6.0.12; ZRAM switched back to lz4 with perfinit/mimd swappiness tuning, UMMS watermarks calibrated to kernel zoneinfo, Adreno 650 Perflock GPU floors (0x42804000), transition_bigcores & hot_start_dynamic_boost enabled; schedboost_config.xml fixed for 3-cluster kona Prime (0x40800200/0x40804200) and valid GPU pwrlevel 4, dead missing-binary init services disabled, broken permission XMLs & 56.25 MB incompatible donor pipeline_infos removed, AAudio MMAP AUTO enabled, ART heap & USAP pool tuned, and recovery install.sh sideload single-pass size check fixed with stat -c %s.",
            "SurfaceFlinger optimized for SM8250 (munch): backpressure active (disable_backpressure=0, latch_unsignaled=0 AutoSingleLayer, predict_hwc_composition_strategy=1), modern WorkDuration VSync timing for 60/90/120Hz (late 5.5/10.5ms, early 6.5/9.5ms, earlyGl 7.5/8.5ms), display cpu.shares raised to 4096, SurfaceFlinger & HWC composer pinned to /dev/cpuset/misf (4-7) with all 3 Gold cores active and Prime core 7 allowed, MIUI 3000ms TouchTimer capped to <=1000ms in libmisurfaceflinger, game_default_frame_rate_override restored to 120, and per-frame blur debug log spam silenced.",
            "LunarisDolby integrated with Xiaomi Control Center Dolby tile (dolbyatomssound): tap toggles Dolby ON/OFF in bidirectional sync with LunarisDolby (EFFECT_PRIORITY=0, MiuiDolbySyncReceiver, ACTION_SYSTEM_UI_HARMAN_EFFECT_SWITCH refresh) and long-press opens LunarisDolby via miui.intent.action.HEADSET_SETTINGS.",
            "Dynamic Island Slim & Rainbow Ring: static RRO overlay KiDynamicIslandOverlay.apk (priority 1005, island_height=28dp, island_fixed_width=26dp, big_island_min_width=92dp) and rotating 360-degree AGSL rainbowRing shader in MIUISystemUIPlugin.apk (preserving Xiaomi APK Sig Block 42).",
            "Nov 25-27 updates: embedded 5-toggle English KiMaliciousFragment inside Settings.apk (10s risk timer toggle removed; Call Recording unlocked by default), automatic toggle-less KiAutoBypass (100% / 4 min) in miui-services.jar, AI button disabled (input_shortcut_support_ai_key=false), full MIUIAICR v3.0.1 restored (27 native libs incl. libmiocr.so/libmiaimatting_v2.so/libsubjectSeg.so) for Gallery OCR & Depth wallpaper, MiSound.apk restored with persist.vendor.audio.misound.disable=true for Sound Assistant alongside LunarisDolby, Enhanced Keyboard unlocked (ro.miui.support_miui_ime_bottom=1 + Global/Gboard hooks) with compact RRO KiImeBottomCompactOverlay.apk (55dp->36dp), HyperOS Updater.apk replaced with KiFurina.apk (com.projectki.furina) linked from About phone, Camera Photo->Portrait->Photo FC fixed (MiaNodeJiiGANCapBokeh::DeInit() UAF in libmialgoengine.so), IQspmhal dmesg spam silenced (libtrigger-handler.so), and SELinux AVC denials pruned (system_ext_sepolicy.cil + synced precompiled_sepolicy).",
            "Nov 28-29 updates: SM8250 Taiyi GPU depth-wallpaper segmentation restored (mi_ext/product/ai/taiyi segment_gpu replacing SM8950 QNN v85 models + dirty-flash AIService cache cleanup), mobile-data/telephony hardened for munch (KiNetworkStackOverlay captive portal validation, KiTelephonyMunchOverlay disabling 18 SM8950 modem flags, ki_telephony_powersave.xml IWLAN exemption), and Circle to Search fixed cleanly (VoiceInteractionManagerService.isAssistStructureEnabledInternal no longer poisons assist_structure_enabled/assist_screenshot_enabled to 0 before ROLE_ASSISTANT assignment, plus dirty-flash SHA-1 in-place repair of corrupt Google App MDD core_annotator.fb).",
            "Nov 29-R2 ROM visual & thermal fixes (kernel untouched): Option 1 HyperOS 4 Advanced Textures / Bionic Glass / App-launch blur defaults enabled (persist.sys.background_blur_supported=true, persist.sys.advanced_visual_release=6, persist.sys.background_blur_status_default=true, persist.sys.bionic_material_supported=true, ro.launcher.blur.appLaunch=1); ROM-side anti-heat cleanup applied in init.qcom.post_boot.sh (kona cpu4/core_ctl/min_cpus 3->2, thresholds 50/25->60/30, cpu7 45/20->60/30), perfboostsconfig.xml (removed 0x42804000,3 GPU floor on routine Prefling 0x1080/4 & Drag 0x1087/1 while keeping 0x42804000,2 app-launch boost), powmillet/GreezeMotionDetector/SSR ramdump/sensors diag log disabled, and noisy telephony/MediaCodec/QC2/MiSight logcat tags silenced.",
            "Nov 29-R3 ROM memory/ART/logging fixes (kernel untouched): aligned /dev/memcg/{.,apps,system,camera}/memory.swappiness & vm.swappiness (100->60) and qcom bg memcg (140->80), disabled ExtM 4GB backing loopfile (persist.miui.extm.enable=0, extm_on=0), kept 8GB ZRAM cleanly with def_bdsize=0 in perfinit_bdsize_zram.conf, capped 8GB dex2oat/bg-dexoat threads in perfinit.conf (6/6/8 -> 4/4/2), defaulted persist.sys.power.default.powermode=middle, patched lib64/libhwui.so (32 SkJpegCodec INFO/DEBUG skia-debug logs silenced + 4 vendor.video.jpegopt.enable calls bypassed to default 1 avoiding untrusted_app SELinux denials), debloated product/app/MSA-Global (5.46 MB MIUI System Ads -> work/debloat-backup), clamped Rust logger::init to LevelFilter::Warn in system & product liblogger.dylib.so (silencing hyos_spawner/hyper_launcher_app D/I spam), and NOP-silenced 21 unconditional SchedBoost Slog.i/d calls in miui-services.jar classes2.dex.",
            "Nov 30-R4 ROM memory/Dolby/logging fixes (kernel untouched): raised /proc/sys/vm/watermark_scale_factor (10->80 via init.rc & vendor.watermark_scale_factor=80) to widen the free-RAM cushion (~7.6MB -> ~61MB) and cut direct-reclaim allocstalls, relaxed persist.sys.umms.selfcheck_interval_ms (100->500), silenced PowerInsight_* / ResourceControl / EventHandler / MiuiDecorationController / FastPlayerJni / MiuiRefreshRatePolicy debug/info logcat spam, and rebuilt LunarisDolby.apk (versionCode=3) with upstream crdroid 86edc469 AudioEffect parameter-rejection recovery in DolbyRepository.applySavedState.",
            "Dec 1 updates: VoLTE/ViLTE/VoWiFi munch CarrierConfig & CDMA MBN fix (mi_ext vendor_device.xml + vendor oem_sw_l11r_global.txt), Dynamic Island glow on/off toggle in Settings -> Notification & status bar (ki_island_glow, default=1), Settings MyDeviceInfo kernel version regex fix (Settings.apk classes3.dex), ThemeManager V7 (patched ad-free) + AppVault V5, and [LLions] Gallery Mod v4.3.1.16 + File Manager Mod v9.2.3.2 (patched missing fe.intent.action.PRIVACY loop, storage permission prompt flow, and SettingActivity direct launch).",
            "Dec 1-Universal Kernel updates: converted all 6 dynamic partitions (system, system_ext, product, mi_ext, vendor, odm) from EROFS to deduplicated EXT4 (8448.4 MiB total vs 8702.0 MiB super limit; safe slimming of SM8350+ QNN blobs, AVF com.android.virt.apex, non-framework product/system_ext oat, optional Play-available Google apps, and non-munch QRD/MTP panel XMLs -> work/debloat-backup/universal-ext4-20261201) so kernels lacking CONFIG_EROFS_FS (e.g. Oxygen+ 5.10, FakeDreamer, PitchKernel) as well as EROFS 4.19/5.10 kernels (Ki-kernel, RE404) can mount and boot; updated vendor/etc/fstab.qcom & vendor_boot.img first_stage_ramdisk/fstab.qcom to ext4; added ro.miui.build.region=global & ro.mi.os.version.name=OS4.0 to product/etc/build.prop for AnyKernel3 auto-detection; fixed 5.x kernel version parsing ($KernelVersionNum) and ZRAM comp_algorithm fallback in vendor/bin/init.qcom.{post,early}_boot.sh; removed reboot_on_failure from hyper_bpfloader.rc; and stripped leftover e404_args= from stock boot.img cmdline. Verified on host via fsck.ext4, debugfs roundtrip (files, symlinks, UID/GID/mode, capabilities, SELinux EAs), super lpunpack, SELinux policy, zstd roundtrip, and installer simulation.",
            "Dec 2 updates: KashiEnforceHooks baked into services.jar & Settings.apk (-1 AppVault V5 + Theme Personalize redirect + localized AOD shortcut; MIUIGlobalMinusScreenWidget debloated), thermal overheat notification/lockout disabled in MIUISecurityCenterGlobal (non-critical cooling restored), MGLRU kernel-guarded sysfs init + ZRAM page-cluster=0 + tuned PSI LMKD + sm8250-munch perfconfig tuned, SplashScreenServiceDelegate hardened in miui-services.jar against MSA splash injection, MIUISystemAppUpdater (com.xiaomi.discover) removed from product + hidden from Settings & Search, and release ZIP stripped of JSON metadata.",
        ],
    }

    (STAGE / "README-ID.txt").write_text(
        "KiProject - HyperOS 4 for POCO F4 (munch / munchin) [DECRYPTED]\n\n"
        "Donor Baru: Xiaomi 18 Pro Global (hongkong OS4.0.5.0.XFRMIXM, Android 17, region global / munch_global).\n"
        "Vendor & Kernel: stock POCO F4 ID OS1.0.8.0.ULMIDXM + Ki-Kernel Universal v1.7 KSU+SUSFS (Nov 23 2026, default OC+UV dtb_oc, os_patch_level=2127-12) + TWRP (Decrypted fstab).\n\n"
        "Fitur & Perbaikan Terintegrasi:\n"
        "- Update 7 Desember R2: registry native AppZygote disesuaikan untuk socket logdw yang sudah ditutup; native service Chrome tetap memakai jalur native. Diverifikasi di HP dengan kernel 4.19.404R.\n"
        "- Audit pembukaan aplikasi masih parsial dan dihentikan atas permintaan pengguna; paket ini bukan klaim semua aplikasi/alur penggunaan sudah lolos.\n"
        "- Update 7 Desember: guard exception model depth kamera; perpindahan Foto -> Potret -> Foto dan blur Potret dikonfirmasi normal oleh pengguna.\n"
        "- Launcher: pilihan pencarian tersimpan, duplikat menu pencarian dibersihkan, dan rute widget AppVault diperbaiki.\n"
        "- Decrypted /data & /metadata (FBE, metadata_encryption, wrappedkey, inlinecrypt dinonaktifkan di vendor, boot, vendor_boot).\n"
        "- Brightness kalibrasi stock munch (transitionPoint 0.49975574, mulus 0-100% ke 2047 max hardware step tanpa wrap-around).\n"
        "- Kompatibilitas 32-bit native HAL, dual-ABI Bionic runtime, VNDK 30 & mapping SELinux 30.0.\n"
        "- Built-in CorePatch (framework.jar & services.jar) + ro.control_privapp_permissions=enforce.\n"
        "- HyperOS 4 AOD v4.0 + 5 native arm64 libs + guard anti-bootloop full_screen_aod_on=0.\n"
        "- New UI Package Installer V3, Rust Launcher v1.4 (+ HyperLauncherExt), Control Center Stock HyperOS, Security V8.\n"
        "- Malicious Settings (capture/spoof/call-rec/volsteps/no-timer), Fix Brightness 12-bit (2047),\n"
        "  Fix IME insets, Fix Side-Fingerprint screen-off, Dual-stack HIDL+AIDL IMS/QtiTelephony (OTP/VoLTE),\n"
        "  MiuiCamera pengganti (uji buka dan simpan foto lolos; zoom 2x/5x/10x di hasil foto sudah diperbaiki), ART 4/2 threads, on-demand charge_logger.\n"
        "- Versi ramping: Gmail, Maps, Google Photos, YouTube, Link to Windows, Chrome, Layanan dan masukan (MIServiceGlobal), Messages UI (MiuiMmsGlobal), Unduhan UI (DownloadProviderUi), dan Catatan (MIUINotes) dihapus ke backup (DownloadProvider & MmsService inti tetap ada).\n"
        "  PENTING: tidak ada browser bawaan; pasang browser/Messages/Notes dari Play Store setelah setup.\n"
        "- Debloat 10 aplikasi tambahan, blur dan backpressure SurfaceFlinger aktif, toggle signature di Malicious dihapus.\n"
        "- Status bar edge overlay statis (priority 1005): padding samping 28px (+4px start = 32px), padding atas 28px, cutout center Y 54px.\n"
        "- Compiler OpenCL Adreno 64-bit di-patch: kegagalan link tidak lagi membuat aplikasi crash (penyebab crash ekspor CapCut).\n"
        "  Lolos uji harness clBuildProgram di HP; ekspor CapCut penuh belum dikonfirmasi.\n"
        "- Spam log SurfaceFlinger (MI-SF/Region) diredam, denial SELinux yang ramai di-dontaudit.\n"
        "- Boot lebih cepat: SELinux policy precompiled (8,6 s -> 0,6 s) dan tunggu partisi opconfig 5 s dihapus;\n"
        "  terukur di HP: animasi boot selesai 41,3 s -> 26,3 s.\n"
        "- Catatan: dukungan freezer mengikuti kernel yang dipakai; pada kernel 4.19.404R pengujian mendeteksi proses frozen aktif.\n\n"
        "- Haptic bridge POCO F4, perbaikan dialog VINTF, tekan lama tombol power untuk menu daya, dan bahasa Additional settings mengikuti sistem.\n"
        "- Kamera: warna foto depan diperbaiki dan LDC preview ultrawide dimatikan secara default.\n"
        "- Fast charging 67W MAX POCO F4 (munch) diperbaiki end-to-end (apdo_max fallback, quick_charge_type=4 khusus >=50W, SystemUI lockscreen & HyperIsland 67W MAX).\n"
        "- Kelancaran animasi & 120Hz default: bridge UniperfClient -> Qualcomm BoostFramework, bypass probe perf2 AIDL -> HIDL @2.2, SurfaceFlinger/animator big-core (4-6 / 6-7), default 120Hz.\n"
        "- Wallpaper Carousel (MiGalleryLockScreen) dan fitur donor non-POCO (DevicesOverlay gxzw, SubScreen/RearScreen, Satellite, eSIM, AON, UWB overlays, qvirt/mosey/virtual_keyboard/sxrauxd) dibersihkan tanpa menyentuh SELinux .cil.\n\n"
        "- Smoothness setara Stock F4: SF backpressure off (disable_backpressure=1, latch_unsignaled=1, predict_hwc=0) dengan high-FPS phase offset stock SM8250, timer refresh 120Hz tetap (2147483647), sfui/sfre & cpuset misf di Gold core 4-6 (Prime core 7 bebas untuk UI/RenderThread), input/Dex2Oat speed-profile, dan loop perf-hal libdolphin dihapus.\n"
        "- Lunaris Dolby Atmos (di atas native DAX3 3.6.0.12) & kelancaran buka-tutup aplikasi non-kernel: ZRAM lz4 + swappiness perfinit/mimd diturunkan, watermark UMMS selaras kernel, floor GPU Adreno 650 pada Perflock, transition_bigcores & hot_start_dynamic_boost aktif, serta display cpu.shares 6144.\n"
        "- Perbaikan audit: schedboost cluster-2 Prime core (0x40800200/0x40804200) + level GPU valid (4), pembersihan XML permission & service init biner hilang, hapus 56,25 MB shader cache donor (pipeline_infos), AAudio MMAP AUTO, tuning heap ART & USAP pool, serta fix single-pass adb sideload di install.sh (stat -c %s).\n"
        "\n"
        "- Optimasi SurfaceFlinger penuh: backpressure aktif + AutoSingleLayer, prediksi strategi HWC aktif, pipeline VSync WorkDuration (60/90/120Hz), display cpu.shares 4096 + cpuset misf (4-7) untuk SF & HWC, semua 3 Gold core aktif (core 7 bantu burst), cap TouchTimer 3000ms -> 1000ms, game default FPS 120, dan log spam blur dibungkam.\n"
        "- FreeStyle Control Centre Mod v1 (OS4), Dialer/InCallUI/Contacts & SMS Global Xiaomi (menggantikan Google Dialer/Messages/Contacts), dan iPhone-style smooth camera zoom (320ms DecelerateInterpolator).\n"
        "- Scroll smoothness YouTube/Facebook/Instagram (content_detection=false, scroll_opt=true, perf_pkgconfig) dan fix MediaDRM/Canva AIDL deadlock di libmediadrm.so (32/64-bit fallback ke HIDL DRM 1.3).\n"
        "- boot.img memakai os_patch_level=2127-12 (selaras TWRP & build 24 Nov agar dirty flash tidak downgrade Keymaster/lockscreen), fix popup 'internal problem' di boot pertama, dan tahan tombol Power langsung membuka Advanced Power Menu 3-slider.\n"
        "- Face Unlock (Biometric.apk), pembersihan 3 daemon loop (traced, millet_monitor, GNSS AIDL poll), serta kamera: fix 1x->0.6x (tidak berhenti di 0.9x), smooth zoom 400ms DecelerateInterpolator(2.5f), dan tab zoom saat rekam video.\n"
        "- Integrasi LunarisDolby Atmos dengan Control Center Xiaomi: tap tile Dolby ON/OFF sinkron dua arah, dan tekan lama langsung membuka aplikasi LunarisDolby.\n"
        "- Dynamic Island Slim (tinggi 28dp via KiDynamicIslandOverlay.apk) + efek Rainbow Ring glow berputar di sekeliling Dynamic Island.\n"
        "- Pembaruan 25-27 Nov: KiMaliciousFragment 5-toggle (bahasa Inggris) tertanam di Settings.apk (toggle timer 10 detik dihapus; Call Recording aktif bawaan), KiAutoBypass otomatis tanpa toggle (100% / 4 menit) di miui-services.jar, tombol AI dimatikan, MIUIAICR v3.0.1 penuh dipulihkan (27 lib native termasuk OCR & Depth wallpaper), MiSound.apk + persist.vendor.audio.misound.disable=true untuk Sound Assistant berdampingan dengan LunarisDolby, Enhanced Keyboard dibuka untuk Global & Gboard dengan bar bawah ramping KiImeBottomCompactOverlay.apk (36dp), Updater.apk diganti KiFurina.apk via About phone, fix FC Camera Photo->Portrait->Photo di libmialgoengine.so, silence spam IQspmhal, serta pembersihan SELinux AVC + precompiled_sepolicy.\n"
        "- Pembaruan 28-29 Nov: Depth Wallpaper lockscreen SM8250 dipulihkan via Taiyi GPU (segment_gpu menggantikan QNN SM8950 + pembersihan cache AIService), stabilitas teleponi/seluler munch (KiNetworkStackOverlay, KiTelephonyMunchOverlay 18 flag SM8950, ki_telephony_powersave.xml untuk vendor.qti.iwlan), dan fix Circle to Search (services.jar mencegah assist_screenshot_enabled/assist_structure_enabled ter-set 0 sebelum ROLE_ASSISTANT + perbaikan otomatis core_annotator.fb korup saat dirty flash).\n"
        "- Pembaruan 29 Nov-R2 (ROM only, kernel tidak disentuh): Blur/Bionic Glass Opsi 1 aktif permanen (advanced_visual_release=6, background_blur_supported, bionic_material_supported, blur.appLaunch=1), dan perbaikan anti-panas ROM: core_ctl Gold 3->2 + threshold 60/30, hapus floor GPU di scroll/drag (boost buka app tetap), matikan GreezeMotionDetector/powmillet/SSR ramdump/diag sensor & redam spam log MediaCodec/Teleponi/MiSight.\n"
        "- Pembaruan 29 Nov-R3 (ROM only): turunkan memcg apps/system/camera swappiness 100->60 (bg 140->80), matikan loop ExtM 4 GB (extm.enable=0, extm_on=0), ZRAM 8 GB (8192 MB, tanpa backing file ExtM), batasi bg-dex2oat perfinit (8->2 thread), default powermode=middle, patch lib64/libhwui.so (bungkam 32 log skia-debug SkJpegCodec + bypass 4 probe vendor.video.jpegopt.enable bebas denial libc), debloat MSA-Global (5,46 MB iklan sistem ke backup), clamp log Rust liblogger.dylib.so ke Warn (bungkam spam D/I hyos_spawner & hyper_launcher_app), serta bungkam 21 Slog.i/d SchedBoost di miui-services.jar.\n"
        "- Pembaruan 30 Nov-R4 (ROM only): naikkan watermark_scale_factor (10->80) untuk memperlebar bantalan RAM bebas (~7,6 MB -> ~61 MB) dan menekan allocstall/kswapd, longgarkan umms.selfcheck_interval_ms (100->500), redam log PowerInsight/ResourceControl/EventHandler, serta rebuild LunarisDolby v3 dengan fix upstream 86edc469 (recover/retry applySavedState AudioEffect).\n"
        "- Pembaruan 1 Des: perbaikan VoLTE/ViLTE/VoWiFi munch (mi_ext vendor_device.xml + vendor oem_sw_l11r_global.txt), toggle on/off glow Dynamic Island di Setelan -> Notifikasi & bilah status (ki_island_glow), perbaikan regex versi kernel di Info detail & spesifikasi, ThemeManager V7 (bebas iklan) + AppVault V5, serta [LLions] Galeri Mod v4.3.1.16 & File Manager Mod v9.2.3.2 (perbaikan alur izin storage/privasi & Setelan langsung).\n"
        "- Pembaruan Universal Kernel: semua 6 partisi dinamis (system, system_ext, product, mi_ext, vendor, odm) dikonversi ke EXT4 terdedupikasi (fstab.qcom & vendor_boot diperbarui) agar kompatibel dengan kernel 4.19 & 5.10 baik non-EROFS maupun EROFS; deteksi MIUI/HyperOS AnyKernel3 di product/etc/build.prop (ro.miui.build.region=global & ro.mi.os.version.name=OS4.0), perbaikan cek versi kernel 5.x + fallback ZRAM di init.qcom.post_boot.sh, hyper_bpfloader non-fatal, cmdline boot.img bersih, os_patch_level=2127-12 selaras TWRP & build 24 Nov agar dirty flash tidak downgrade Keymaster/lockscreen, pembersihan cache dirty flash diperkuat (fallback mount + APEX ART cache), dan slimming aman komponen non-munch/opsional Play Store ke backup.\n"
        "- Pembaruan 2 Des: KashiEnforce bawaan di services.jar & Settings.apk (-1 AppVault V5, redirect Personalize, shortcut AOD), notifikasi/lockout overheat dinonaktifkan di SecurityCenter (pendinginan non-kritis tetap aktif), MGLRU aman untuk kernel non-MGLRU + page-cluster=0 + tuning LMKD PSI, hardening SplashScreenServiceDelegate di miui-services.jar melawan iklan splash MSA, hapus MIUISystemAppUpdater (com.xiaomi.discover) & menu Pembaruan aplikasi sistem di Settings, serta paket ZIP bebas file JSON.\n"
        "- Pembaruan 6 Des: perbaikan VINTF manifest vibrator (vendor.xiaomi.hardware.vibratorfeature.service.xml menyertakan IVibrator/default untuk vibrator-bridge agar haptic aktif normal), posisi Dynamic Island diturunkan ke cut_out_center_y=60px di KiStatusBarEdgeOverlay.apk, serta tuning LMKD (thrashing_limit=25, psi_partial_stall_ms=70, swap_free_low_percentage=20) + watermark_scale_factor=50 & vfs_cache_pressure=120 khusus kernel non-MGLRU agar buka aplikasi tetap responsif.\n"
        "\n"
        "Cara Flash:\n"
        "1. Flash kiproject-HOS4-port-hongkong.zip lewat TWRP (Slot A aktif).\n"
        "   - Dari memori internal (paling cepat, +-1 menit): cek payload +-15 detik lalu tulis super.\n"
        "   - Lewat adb sideload: ZIP dibaca sekali saja (+-2 menit, tergantung kecepatan USB).\n"
        "     Kalau muncul 'Do NOT reboot', jangan reboot; sideload ulang ZIP-nya.\n"
        "2. PENTING (Wajib 1x jika sebelumnya encrypted): Pilih Wipe -> Format Data -> ketik 'yes' di TWRP sebelum Reboot System,\n"
        "   karena ROM ini sudah Decrypted (tanpa itu /data encrypted lama tidak akan ter-mount dengan benar).\n"
        "3. Reboot System setelah selesai.\n"
        "4. Paket ZIP EXT4 universal kernel terverifikasi penuh di host (fsck.ext4, roundtrip isi/SELinux/capability, super lpunpack, zstd, dan simulasi installer; belum diuji flash penuh atau boot live dengan kernel 5.10 di HP).\n",
        encoding="utf-8",
    )

    files = sorted(
        p for p in STAGE.rglob("*")
        if p.is_file() and p.name != "super.img.zst" and p.suffix.lower() != ".json"
    )
    files.append(staged_super)

    def local_header_bytes(p: Path) -> int:
        return 30 + len(p.relative_to(STAGE).as_posix().encode("utf-8")) + (20 if p.stat().st_size * 1.05 > zipfile.ZIP64_LIMIT else 0)

    payload_offset = sum(local_header_bytes(p) + p.stat().st_size for p in files[:-1]) + local_header_bytes(files[-1])
    write_build_env(payload_offset)

    archive = OUT / "kiproject-HOS4-port-hongkong.zip"
    partial = archive.with_suffix(".zip.partial")
    with zipfile.ZipFile(partial, "w", zipfile.ZIP_STORED, allowZip64=True) as z:
        for p in files:
            z.write(p, p.relative_to(STAGE).as_posix())

    print("Recovery ZIP built:", partial.stat().st_size, "bytes; verifying CRC & super offset...", flush=True)
    with zipfile.ZipFile(partial, "r") as z:
        info = z.getinfo("super.img.zst")
        assert info.compress_type == zipfile.ZIP_STORED
        with partial.open("rb") as f:
            f.seek(info.header_offset)
            header = f.read(30)
            name_len, extra_len = struct.unpack_from("<HH", header, 26)
        assert info.header_offset + 30 + name_len + extra_len == payload_offset, (
            info.header_offset + 30 + name_len + extra_len,
            payload_offset,
        )
        for member in z.infolist():
            h = hashlib.sha256()
            with z.open(member) as mf:
                while chunk := mf.read(8 * 1024 * 1024):
                    h.update(chunk)
            if member.filename == "super.img.zst":
                assert h.hexdigest() == compression["compressed_sha256"]
            elif member.filename.startswith("images/") and member.filename.endswith(".img"):
                assert h.hexdigest() == imageinfo[member.filename.split("/")[-1]]["sha256"]
        assert "META-INF/com/google/android/update-binary" in z.namelist()
        assert z.getinfo("META-INF/com/google/android/update-binary").external_attr >> 16 & 0o111
        assert not any(n.lower().endswith(".json") for n in z.namelist()), "Unexpected JSON inside release ZIP"
        assert z.testzip() is None

    archive_sha = sha256_file(partial)
    partial.replace(archive)
    archive.with_suffix(".zip.sha256").write_text(f"{archive_sha}  {archive.name}\n", encoding="utf-8")

    # Update SHA256SUMS and BUILD-STATUS.md
    sha_lines = []
    for p in (*images, "mi_ext", "odm", "product", "system", "system_ext", "vendor"):
        sha_lines.append(f"{part_info[p]['sha256']}  {p}.img\n")
    sha_lines.append(f"{archive_sha}  {archive.name}\n")
    (OUT / "SHA256SUMS").write_text("".join(sha_lines), encoding="utf-8")
    (OUT / "BUILD-MANIFEST.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    shutil.copy2(STAGE / "README-ID.txt", OUT / "README-ID.txt")

    status_lines = [
        f"# Ki Project HOS4 Port Build Status (`munch` / POCO F4)\n\n",
        f"- Revision: `{REVISION}`\n",
        f"- Recovery ZIP: `{archive}` (`{archive.stat().st_size:,}` bytes, SHA-256 `{archive_sha}`)\n",
        f"- Sparse Super Image: `{OUT / 'super.img'}` (`{super_layout['partition_total']:,}` bytes logical of `{super_layout['group_limit']:,}` limit)\n",
        f"- Compressed Super (`super.img.zst`): `{compression['zstd_bytes']:,}` bytes (decompressed SHA-256 `{compression['raw_sha256']}`)\n",
        f"- Installer Host Scenarios: `{sum(1 for t in tests['scenarios'] if t['passed'])}/{len(tests['scenarios'])} PASS`\n\n",
        "## Partition Checksums (`SHA256SUMS`)\n\n",
        *[f"- `{p}.img`: `{part_info[p]['bytes']:,}` bytes (`{part_info[p]['sha256']}`)\n" for p in (*images, "mi_ext", "odm", "product", "system", "system_ext", "vendor")],
    ]
    (OUT / "BUILD-STATUS.md").write_text("".join(status_lines), encoding="utf-8")

    staged_super.unlink(missing_ok=True)
    shutil.rmtree(STAGE / "images", ignore_errors=True)
    print(f"Verified recovery ZIP: {archive} ({archive.stat().st_size} bytes)")
    print(f"SHA-256: {archive_sha}")


if __name__ == "__main__":
    main()
