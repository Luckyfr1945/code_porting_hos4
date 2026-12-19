KiProject - HyperOS 4 for POCO F4 (munch / munchin) [DECRYPTED]

Donor Baru: Xiaomi 18 Pro Global (hongkong OS4.0.5.0.XFRMIXM, Android 17, region global / munch_global).
Vendor & Kernel: stock POCO F4 ID OS1.0.8.0.ULMIDXM + Ki-Kernel Universal v1.7 KSU+SUSFS (Nov 23 2026, default OC+UV dtb_oc, os_patch_level=2127-12) + TWRP (Decrypted fstab).

Fitur & Perbaikan Terintegrasi:
- Update 7 Desember R2: registry native AppZygote disesuaikan untuk socket logdw yang sudah ditutup; native service Chrome tetap memakai jalur native. Diverifikasi di HP dengan kernel 4.19.404R.
- Audit pembukaan aplikasi masih parsial dan dihentikan atas permintaan pengguna; paket ini bukan klaim semua aplikasi/alur penggunaan sudah lolos.
- Update 7 Desember: guard exception model depth kamera; perpindahan Foto -> Potret -> Foto dan blur Potret dikonfirmasi normal oleh pengguna.
- Launcher: pilihan pencarian tersimpan, duplikat menu pencarian dibersihkan, dan rute widget AppVault diperbaiki.
- Decrypted /data & /metadata (FBE, metadata_encryption, wrappedkey, inlinecrypt dinonaktifkan di vendor, boot, vendor_boot).
- Brightness kalibrasi stock munch (transitionPoint 0.49975574, mulus 0-100% ke 2047 max hardware step tanpa wrap-around).
- Kompatibilitas 32-bit native HAL, dual-ABI Bionic runtime, VNDK 30 & mapping SELinux 30.0.
- Built-in CorePatch (framework.jar & services.jar) + ro.control_privapp_permissions=enforce.
- HyperOS 4 AOD v4.0 + 5 native arm64 libs + guard anti-bootloop full_screen_aod_on=0.
- New UI Package Installer V3, Rust Launcher v1.4 (+ HyperLauncherExt), Control Center Stock HyperOS, Security V8.
- Malicious Settings (capture/spoof/call-rec/volsteps/no-timer), Fix Brightness 12-bit (2047),
  Fix IME insets, Fix Side-Fingerprint screen-off, Dual-stack HIDL+AIDL IMS/QtiTelephony (OTP/VoLTE),
  MiuiCamera pengganti (uji buka dan simpan foto lolos; zoom 2x/5x/10x di hasil foto sudah diperbaiki), ART 4/2 threads, on-demand charge_logger.
- Versi ramping: Gmail, Maps, Google Photos, YouTube, Link to Windows, Chrome, Layanan dan masukan (MIServiceGlobal), Messages UI (MiuiMmsGlobal), Unduhan UI (DownloadProviderUi), dan Catatan (MIUINotes) dihapus ke backup (DownloadProvider & MmsService inti tetap ada).
  PENTING: tidak ada browser bawaan; pasang browser/Messages/Notes dari Play Store setelah setup.
- Debloat 10 aplikasi tambahan, blur dan backpressure SurfaceFlinger aktif, toggle signature di Malicious dihapus.
- Status bar edge overlay statis (priority 1005): padding samping 28px (+4px start = 32px), padding atas 28px, cutout center Y 54px.
- Compiler OpenCL Adreno 64-bit di-patch: kegagalan link tidak lagi membuat aplikasi crash (penyebab crash ekspor CapCut).
  Lolos uji harness clBuildProgram di HP; ekspor CapCut penuh belum dikonfirmasi.
- Spam log SurfaceFlinger (MI-SF/Region) diredam, denial SELinux yang ramai di-dontaudit.
- Boot lebih cepat: SELinux policy precompiled (8,6 s -> 0,6 s) dan tunggu partisi opconfig 5 s dihapus;
  terukur di HP: animasi boot selesai 41,3 s -> 26,3 s.
- Catatan: dukungan freezer mengikuti kernel yang dipakai; pada kernel 4.19.404R pengujian mendeteksi proses frozen aktif.

- Haptic bridge POCO F4, perbaikan dialog VINTF, tekan lama tombol power untuk menu daya, dan bahasa Additional settings mengikuti sistem.
- Kamera: warna foto depan diperbaiki dan LDC preview ultrawide dimatikan secara default.
- Fast charging 67W MAX POCO F4 (munch) diperbaiki end-to-end (apdo_max fallback, quick_charge_type=4 khusus >=50W, SystemUI lockscreen & HyperIsland 67W MAX).
- Kelancaran animasi & 120Hz default: bridge UniperfClient -> Qualcomm BoostFramework, bypass probe perf2 AIDL -> HIDL @2.2, SurfaceFlinger/animator big-core (4-6 / 6-7), default 120Hz.
- Wallpaper Carousel (MiGalleryLockScreen) dan fitur donor non-POCO (DevicesOverlay gxzw, SubScreen/RearScreen, Satellite, eSIM, AON, UWB overlays, qvirt/mosey/virtual_keyboard/sxrauxd) dibersihkan tanpa menyentuh SELinux .cil.

- Smoothness setara Stock F4: SF backpressure off (disable_backpressure=1, latch_unsignaled=1, predict_hwc=0) dengan high-FPS phase offset stock SM8250, timer refresh 120Hz tetap (2147483647), sfui/sfre & cpuset misf di Gold core 4-6 (Prime core 7 bebas untuk UI/RenderThread), input/Dex2Oat speed-profile, dan loop perf-hal libdolphin dihapus.
- Lunaris Dolby Atmos (di atas native DAX3 3.6.0.12) & kelancaran buka-tutup aplikasi non-kernel: ZRAM lz4 + swappiness perfinit/mimd diturunkan, watermark UMMS selaras kernel, floor GPU Adreno 650 pada Perflock, transition_bigcores & hot_start_dynamic_boost aktif, serta display cpu.shares 6144.
- Perbaikan audit: schedboost cluster-2 Prime core (0x40800200/0x40804200) + level GPU valid (4), pembersihan XML permission & service init biner hilang, hapus 56,25 MB shader cache donor (pipeline_infos), AAudio MMAP AUTO, tuning heap ART & USAP pool, serta fix single-pass adb sideload di install.sh (stat -c %s).

- Optimasi SurfaceFlinger penuh: backpressure aktif + AutoSingleLayer, prediksi strategi HWC aktif, pipeline VSync WorkDuration (60/90/120Hz), display cpu.shares 4096 + cpuset misf (4-7) untuk SF & HWC, semua 3 Gold core aktif (core 7 bantu burst), cap TouchTimer 3000ms -> 1000ms, game default FPS 120, dan log spam blur dibungkam.
- FreeStyle Control Centre Mod v1 (OS4), Dialer/InCallUI/Contacts & SMS Global Xiaomi (menggantikan Google Dialer/Messages/Contacts), dan iPhone-style smooth camera zoom (320ms DecelerateInterpolator).
- Scroll smoothness YouTube/Facebook/Instagram (content_detection=false, scroll_opt=true, perf_pkgconfig) dan fix MediaDRM/Canva AIDL deadlock di libmediadrm.so (32/64-bit fallback ke HIDL DRM 1.3).
- boot.img memakai os_patch_level=2127-12 (selaras TWRP & build 24 Nov agar dirty flash tidak downgrade Keymaster/lockscreen), fix popup 'internal problem' di boot pertama, dan tahan tombol Power langsung membuka Advanced Power Menu 3-slider.
- Face Unlock (Biometric.apk), pembersihan 3 daemon loop (traced, millet_monitor, GNSS AIDL poll), serta kamera: fix 1x->0.6x (tidak berhenti di 0.9x), smooth zoom 400ms DecelerateInterpolator(2.5f), dan tab zoom saat rekam video.
- Integrasi LunarisDolby Atmos dengan Control Center Xiaomi: tap tile Dolby ON/OFF sinkron dua arah, dan tekan lama langsung membuka aplikasi LunarisDolby.
- Dynamic Island Slim (tinggi 28dp via KiDynamicIslandOverlay.apk) + efek Rainbow Ring glow berputar di sekeliling Dynamic Island.
- Pembaruan 25-27 Nov: KiMaliciousFragment 5-toggle (bahasa Inggris) tertanam di Settings.apk (toggle timer 10 detik dihapus; Call Recording aktif bawaan), KiAutoBypass otomatis tanpa toggle (100% / 4 menit) di miui-services.jar, tombol AI dimatikan, MIUIAICR v3.0.1 penuh dipulihkan (27 lib native termasuk OCR & Depth wallpaper), MiSound.apk + persist.vendor.audio.misound.disable=true untuk Sound Assistant berdampingan dengan LunarisDolby, Enhanced Keyboard dibuka untuk Global & Gboard dengan bar bawah ramping KiImeBottomCompactOverlay.apk (36dp), Updater.apk diganti KiFurina.apk via About phone, fix FC Camera Photo->Portrait->Photo di libmialgoengine.so, silence spam IQspmhal, serta pembersihan SELinux AVC + precompiled_sepolicy.
- Pembaruan 28-29 Nov: Depth Wallpaper lockscreen SM8250 dipulihkan via Taiyi GPU (segment_gpu menggantikan QNN SM8950 + pembersihan cache AIService), stabilitas teleponi/seluler munch (KiNetworkStackOverlay, KiTelephonyMunchOverlay 18 flag SM8950, ki_telephony_powersave.xml untuk vendor.qti.iwlan), dan fix Circle to Search (services.jar mencegah assist_screenshot_enabled/assist_structure_enabled ter-set 0 sebelum ROLE_ASSISTANT + perbaikan otomatis core_annotator.fb korup saat dirty flash).
- Pembaruan 29 Nov-R2 (ROM only, kernel tidak disentuh): Blur/Bionic Glass Opsi 1 aktif permanen (advanced_visual_release=6, background_blur_supported, bionic_material_supported, blur.appLaunch=1), dan perbaikan anti-panas ROM: core_ctl Gold 3->2 + threshold 60/30, hapus floor GPU di scroll/drag (boost buka app tetap), matikan GreezeMotionDetector/powmillet/SSR ramdump/diag sensor & redam spam log MediaCodec/Teleponi/MiSight.
- Pembaruan 29 Nov-R3 (ROM only): turunkan memcg apps/system/camera swappiness 100->60 (bg 140->80), matikan loop ExtM 4 GB (extm.enable=0, extm_on=0), ZRAM 8 GB (8192 MB, tanpa backing file ExtM), batasi bg-dex2oat perfinit (8->2 thread), default powermode=middle, patch lib64/libhwui.so (bungkam 32 log skia-debug SkJpegCodec + bypass 4 probe vendor.video.jpegopt.enable bebas denial libc), debloat MSA-Global (5,46 MB iklan sistem ke backup), clamp log Rust liblogger.dylib.so ke Warn (bungkam spam D/I hyos_spawner & hyper_launcher_app), serta bungkam 21 Slog.i/d SchedBoost di miui-services.jar.
- Pembaruan 30 Nov-R4 (ROM only): naikkan watermark_scale_factor (10->80) untuk memperlebar bantalan RAM bebas (~7,6 MB -> ~61 MB) dan menekan allocstall/kswapd, longgarkan umms.selfcheck_interval_ms (100->500), redam log PowerInsight/ResourceControl/EventHandler, serta rebuild LunarisDolby v3 dengan fix upstream 86edc469 (recover/retry applySavedState AudioEffect).
- Pembaruan 1 Des: perbaikan VoLTE/ViLTE/VoWiFi munch (mi_ext vendor_device.xml + vendor oem_sw_l11r_global.txt), toggle on/off glow Dynamic Island di Setelan -> Notifikasi & bilah status (ki_island_glow), perbaikan regex versi kernel di Info detail & spesifikasi, ThemeManager V7 (bebas iklan) + AppVault V5, serta [LLions] Galeri Mod v4.3.1.16 & File Manager Mod v9.2.3.2 (perbaikan alur izin storage/privasi & Setelan langsung).
- Pembaruan Universal Kernel: semua 6 partisi dinamis (system, system_ext, product, mi_ext, vendor, odm) dikonversi ke EXT4 terdedupikasi (fstab.qcom & vendor_boot diperbarui) agar kompatibel dengan kernel 4.19 & 5.10 baik non-EROFS maupun EROFS; deteksi MIUI/HyperOS AnyKernel3 di product/etc/build.prop (ro.miui.build.region=global & ro.mi.os.version.name=OS4.0), perbaikan cek versi kernel 5.x + fallback ZRAM di init.qcom.post_boot.sh, hyper_bpfloader non-fatal, cmdline boot.img bersih, os_patch_level=2127-12 selaras TWRP & build 24 Nov agar dirty flash tidak downgrade Keymaster/lockscreen, pembersihan cache dirty flash diperkuat (fallback mount + APEX ART cache), dan slimming aman komponen non-munch/opsional Play Store ke backup.
- Pembaruan 2 Des: KashiEnforce bawaan di services.jar & Settings.apk (-1 AppVault V5, redirect Personalize, shortcut AOD), notifikasi/lockout overheat dinonaktifkan di SecurityCenter (pendinginan non-kritis tetap aktif), MGLRU aman untuk kernel non-MGLRU + page-cluster=0 + tuning LMKD PSI, hardening SplashScreenServiceDelegate di miui-services.jar melawan iklan splash MSA, hapus MIUISystemAppUpdater (com.xiaomi.discover) & menu Pembaruan aplikasi sistem di Settings, serta paket ZIP bebas file JSON.
- Pembaruan 6 Des: perbaikan VINTF manifest vibrator (vendor.xiaomi.hardware.vibratorfeature.service.xml menyertakan IVibrator/default untuk vibrator-bridge agar haptic aktif normal), posisi Dynamic Island diturunkan ke cut_out_center_y=60px di KiStatusBarEdgeOverlay.apk, serta tuning LMKD (thrashing_limit=25, psi_partial_stall_ms=70, swap_free_low_percentage=20) + watermark_scale_factor=50 & vfs_cache_pressure=120 khusus kernel non-MGLRU agar buka aplikasi tetap responsif.

Cara Flash:
1. Flash kiproject-HOS4-port-hongkong.zip lewat TWRP (Slot A aktif).
   - Dari memori internal (paling cepat, +-1 menit): cek payload +-15 detik lalu tulis super.
   - Lewat adb sideload: ZIP dibaca sekali saja (+-2 menit, tergantung kecepatan USB).
     Kalau muncul 'Do NOT reboot', jangan reboot; sideload ulang ZIP-nya.
2. PENTING (Wajib 1x jika sebelumnya encrypted): Pilih Wipe -> Format Data -> ketik 'yes' di TWRP sebelum Reboot System,
   karena ROM ini sudah Decrypted (tanpa itu /data encrypted lama tidak akan ter-mount dengan benar).
3. Reboot System setelah selesai.
4. Paket ZIP EXT4 universal kernel terverifikasi penuh di host (fsck.ext4, roundtrip isi/SELinux/capability, super lpunpack, zstd, dan simulasi installer; belum diuji flash penuh atau boot live dengan kernel 5.10 di HP).
