# Panduan Lengkap Porting HyperOS 4 (Android 17) ke POCO F4 (`munch` / `munchin`)

Panduan ini disusun dari pipeline real **KiProject (`munch`, SM8250 / Snapdragon 870, VNDK 30)** menggunakan base vendor stock POCO F4 (`OS1.0.8.0.ULMIDXM` Android 14) dan donor HyperOS 4 Android 17 (contoh: `hongkong_global_images_OS4.0.5.0.XFRMIXM`, `munch_global`, `ro.miui.build.region=global`).

---

## 0. Persiapan Environment & Tools (Linux x86_64)

Siapkan folder kerja terstruktur, misalnya:
```text
port-rom/
├── donor/          # ROM donor HyperOS 4 (OTA .zip atau Fastboot .tgz)
├── stock/          # ROM stock POCO F4 (munch)
├── tools/          # Tools ekstraksi, repack EROFS, super, APK, DEX
└── work/port/ROM/  # Workspace partisi gabungan
```

Tools yang wajib tersedia:
- `unzip`, `tar`, `zstd`, `python3` (3.10+)
- **Ekstrak `payload.bin` (OTA ZIP)**: [`payload-dumper-go`](https://github.com/ssut/payload-dumper-go) atau [`payload_dumper`](https://github.com/5kind/payload_dumper) (Python)
- **Ekstrak Fastboot `.tgz` (`super.img`)**: `simg2img`, `lpunpack`, `lpmake` (dari Android `otatools` / `RomTools`)
- **EROFS**: `extract.erofs` & `mkfs.erofs` (`-zlz4hc -b4096`)
- **Boot & Kernel**: `magiskboot`
- **APK/DEX/Shader**: `aapt2`, `apksigner`, `jadx`, `d2j-baksmali`, `dex_mutator.py` (untuk patch bytecode Dalvik presisi sambil menjaga V2/V3 Signature Block asli)
- **ELF / Native**: `nm`, `readelf`, `aarch64-linux-gnu-*` atau script Python patcher ELF

---

## 1. Ekstrak ROM Donor & Stock (Jalur `payload.bin` maupun Fastboot `.tgz`)

Ada dua format ROM Xiaomi: **Recovery / OTA ZIP** (berisi `payload.bin`) dan **Fastboot `.tgz`** (berisi `images/super.img` + `.img` terpisah).

### Jalur A — Dari Recovery / OTA ZIP (`payload.bin`)

1. Keluarkan `payload.bin` dari file ZIP donor (atau gunakan tool yang langsung membaca `.zip`):
   ```bash
   mkdir -p donor_raw donor_imgs
   unzip donor_ota_hos4.zip payload.bin -d donor_raw/
   ```

2. Ekstrak **hanya partisi upper** yang dibutuhkan dari `payload.bin` (atau ekstrak semua lalu pilih):
   - Menggunakan **`payload-dumper-go`**:
     ```bash
     payload-dumper-go \
       -p system,system_ext,product,mi_ext \
       -o donor_imgs \
       donor_raw/payload.bin
     ```
   - Atau menggunakan **Python `payload_dumper`**:
     ```bash
     python3 -m payload_dumper \
       --partitions system,system_ext,product,mi_ext \
       --out donor_imgs \
       donor_raw/payload.bin
     ```

3. Jika base stock `munch` kamu juga berupa OTA ZIP (`payload.bin`), ekstrak **partisi lower + boot**:
   ```bash
   mkdir -p stock_imgs
   payload-dumper-go \
     -p vendor,odm,boot,vendor_boot,dtbo,vbmeta,vbmeta_system \
     -o stock_imgs \
     stock_munch_ota/payload.bin
   ```

> **Catatan `payload.bin`:** Output dari `payload-dumper-go` langsung berupa raw partition `.img` (bukan sparse), jadi tidak perlu `simg2img` ataupun `lpunpack`! Bisa langsung lanjut ke langkah ekstrak EROFS.

---

### Jalur B — Dari Fastboot ROM (`.tgz`)

1. Ekstrak arsip `.tgz`:
   ```bash
   mkdir -p donor_tgz donor_imgs
   tar -xzf hongkong_global_images_OS4.0.5.0.XFRMIXM_*.tgz -C donor_tgz
   ```

2. Konversi sparse `super.img` menjadi raw lalu bongkar dengan `lpunpack`:
   ```bash
   simg2img donor_tgz/*/images/super.img donor_tgz/super.raw.img
   lpunpack donor_tgz/super.raw.img donor_imgs/
   ```
   Hasilnya akan ada `system_a.img`, `system_ext_a.img`, `product_a.img`, `mi_ext_a.img` (kadang tanpa `_a`, tergantung skema build donor).

3. Untuk stock `munch` Fastboot `.tgz`, lakukan hal yang sama lalu ambil:
   - `vendor.img`, `odm.img` (dari `super.img`)
   - `boot.img`, `vendor_boot.img`, `dtbo.img`, `vbmeta.img`, `vbmeta_system.img` (langsung dari folder `images/`).

---

### Ekstrak Partisi EROFS ke Direktori Kerja (`ROM/`)

Untuk setiap partisi (`system`, `system_ext`, `product`, `mi_ext` dari donor; `vendor`, `odm` dari stock `munch`), ekstrak isi file beserta **metadata `fs_config` dan `file_contexts`**:

```bash
mkdir -p work/port/ROM/config
for part in system system_ext product mi_ext; do
    extract.erofs -i "donor_imgs/${part}_a.img" -o work/port/ROM -x
    # Normalisasi nama folder jika berakhiran _a, dan pindahkan config/* ke ROM/config/
done

for part in vendor odm; do
    extract.erofs -i "stock_imgs/${part}_a.img" -o work/port/ROM -x
done
```

> **Penting:** Pastikan semua symlink, permission (`*_fs_config`), dan label SELinux (`*_file_contexts`) tersimpan rapi karena akan dipakai ulang saat repack `mkfs.erofs`.

---

## 2. Komposisi Partisi Port HyperOS 4 di `munch`

| Partisi | Sumber | Keterangan |
|---|---|---|
| `system` | Donor HyperOS 4 | Android 17 framework, APEX, Bionic, `libmediadrm.so` |
| `system_ext` | Donor HyperOS 4 | SystemUI base, `services`/frameworks ext, LunarisDolby, SELinux mapping |
| `product` | Donor HyperOS 4 | MIUI/HyperOS apps (`MIUISystemUIPlugin`, Launcher, Settings), overlays |
| `mi_ext` | Donor HyperOS 4 | Ekstensi MIUI/HyperOS region Global (`munch_global`) |
| `vendor` | Stock POCO F4 (`munch`) | HAL audio/camera/display/sensors SM8250, VNDK 30, proprietary blobs |
| `odm` | Stock POCO F4 (`munch`) | Konfigurasi SKU/ODM `munch` |
| `boot` | Stock + Ki-Kernel v1.7 | Kernel 4.19 KSU+SUSFS (`dtb_oc`) + header `os_patch_level=2127-12` + fstab decrypted |
| `vendor_boot` | Stock POCO F4 (`munch`) | Ramdisk recovery/first-stage + fstab decrypted |
| `dtbo`, `vbmeta`, `vbmeta_system` | Stock POCO F4 (`munch`) | Dipertahankan dari stock verified |

---

## 3. Daftar Patch Wajib Agar Booting, Lancar & Semua Fitur Jalan di `munch`

POCO F4 (`munch`) memakai **vendor VNDK 30 (Android 11/14 vendor)** sedangkan HyperOS 4 adalah **Android 17 (SDK 37)**. Tanpa patch di bawah ini, ROM akan bootloop, Keymaster gagal, atau aplikasi/kamera crash:

### A. Fondasi Boot, VNDK 30, 32-bit Compat & SELinux
1. **32-bit Native & Dual-ABI Runtime + VNDK 30**:
   - Pertahankan/pasang dukungan library 32-bit, runtime Bionic dual-ABI, `vndk30`, dan `system_ext` SELinux mapping `30.0` agar HAL vendor 32-bit/VNDK 30 tetap termuat.
   - Pastikan **Dual-stack HIDL + AIDL IMS/QtiTelephony** aktif agar VoLTE/SMS OTP/sinyal stabil.
2. **Precompiled SELinux Policy (Boot Cepat)**:
   - Compile `vendor/etc/selinux/precompiled_sepolicy` menggunakan `secilc` ROM + argumen `init`, disertai hash `*_sepolicy_and_mapping.sha256`. Ini memangkas waktu setup SELinux saat boot dari **~8,6 detik menjadi ~0,6 detik**.
   - Validasi dengan `check_policy.py` (pastikan SELinux tetap **`Enforcing`**!).
3. **Decrypted `/data` & `/metadata`**:
   - Hapus flag `fileencryption=...`, `metadata_encryption=...`, `wrappedkey`, dan `inlinecrypt` di `fstab.qcom` pada:
     - `vendor/etc/fstab.qcom`
     - `boot` ramdisk
     - `vendor_boot` ramdisk
   - Wajib clean format `/data` satu kali bila sebelumnya terenkripsi.
4. **Boot Control AIDL (`android.hardware.boot-service.qti`)**:
   - Pasang service Boot Control AIDL di `system_ext` beserta aturan SELinux CIL (`BEGIN_KIPROJECT_BOOTCTL_AIDL` di `system_ext_sepolicy.cil`) agar OTA/slot A/B dan TWRP merge status terbaca normal.

### B. Kernel + Keymaster + DRM (`libmediadrm.so`)
5. **Kernel Ki-Kernel Universal v1.7 (KSU+SUSFS) + Fix Keymaster `2127-12`**:
   - Ekstrak `Image.gz` + `dtb_oc` dari ZIP `KSU+SUSFS_Ki-kernel-Universal-v1.7_munch`, repack `boot.img` dengan `magiskboot`.
   - Set **Security Patch Level (`os_patch_level`) di header `boot.img` ke `2127-12`** (atau samakan tinggi) supaya Keymaster 4.0 vendor tidak menolak kunci Android 17 saat setup/lockscreen.
6. **Fix Deadlock DRM HIDL 1.3 di Android 17 (`apply_mediadrm_hidl_fix_20261123.py`)**:
   - Di Android 17, `libmediadrm.so` memanggil `AServiceManager_waitForService("android.hardware.drm.IDrmFactory/clearkey")` yang hang/deadlock pada vendor DRM HIDL 1.3 (`munch`), menyebabkan login beberapa aplikasi (contoh: Canva) abu-abu/hang.
   - Patch fungsi `android::DrmHal::makeDrmFactoriesAidl` & `makeDrmFactoriesAidlForUuid` pada `system/system/lib64/libmediadrm.so` dan `system/system/lib/libmediadrm.so` (temukan offset simbol secara dinamis via `nm -DC` + `readelf -lW`) agar langsung mengembalikan vektor kosong (`DrmHal` otomatis fallback ke `DrmHalHidl`).

### C. CorePatch, Display, Kamera, Charging 67W, OpenCL
7. **Built-in CorePatch (`framework.jar` & `services.jar`)**:
   - Memungkinkan modifikasi APK sistem/plugin (mis. `MIUISystemUIPlugin.apk`, `MiuiSystemUI.apk`, `MiuiCamera`) sambil mempertahankan signature asli (`APK Sig Block 42`) dan `ro.control_privapp_permissions=enforce`.
8. **Brightness 12-bit (2047) + Boost Kurva Normal + Overlay Edge**:
   - Kalibrasi `display_id_4630946736638489729.xml` untuk rentang hardware 12-bit (`2047`) tanpa wrap-around, dan static RRO overlay status bar padding (`padding=28px`, `top=28px`, `cut_out_center_y=54px`).
9. **Side-Fingerprint, Haptic Bridge & Power Menu**:
   - Patch layar mati tetap bisa sidik jari, bridge haptic POCO F4, VINTF legacy compatibility, dan tombol power tahan lama -> menu daya.
10. **Fast Charging 67W MAX POCO F4**:
    - Patch `apdo_max` fallback di `MiuiBatteryServiceImpl`, `quick_charge_type=4` untuk charger >=50W, `persist.vendor.accelerate.charge=true`, serta tampilan `67W MAX` di Lockscreen/HyperIsland.
11. **Adreno OpenCL Compiler Patch (`vendor/lib64`)**:
    - Patch `clBuildProgram` linker failure agar return `CL_OUT_OF_HOST_MEMORY` daripada memicu `abort()`, mencegah crash ekspor CapCut.
12. **MiuiCamera Zoom & Smooth Zoom**:
    - Terapkan crop zoom ke request still capture (`ShotParallelBurst.startSessionCapture`), nonaktifkan path SR yang tidak didukung HAL `munch`, perbaikan warna kamera depan, serta smooth zoom bergaya iPhone (320ms `DecelerateInterpolator`) + prop `camera.debug.faceview.smooth.enable=true`, `persist.vendor.sat.gyro.stable.threshold=1.5`, `persist.vendor.sat.fallback.delay.manual=300`.

### D. Performa, Smoothness SM8250, UI, Audio & Dynamic Island
13. **Tuning SurfaceFlinger & Perflock SM8250**:
    - Pipeline WorkDuration VSync (60/90/120Hz), pin SF/HWC ke `/dev/cpuset/misf` (core 4–7), `UniperfClient` bridge ke Qualcomm BoostFramework, bypass probe `perf2` AIDL -> HIDL `@2.2`, `schedboost_config.xml` 3-cluster kona Prime + GPU pwrlevel valid (4), ZRAM `lz4` + tuning `mimd`/`perfinit`, dan hapus 56 MB shader cache donor (`pipeline_infos`) yang tidak kompatibel.
14. **HyperOS 4 AOD v4.0, Launcher, Control Center, Dialer/SMS Global & Debloat**:
    - Hapus bloatware Google/MIUI berlebih (termasuk Wallpaper Carousel & fitur non-POCO seperti `gxzw`/FOD, SubScreen, Satellite, eSIM, UWB), pasang FreeStyle Control Centre Mod v1, dan gunakan Dialer/InCallUI/Contacts + SMS MIUI Global.
15. **LunarisDolby Atmos + Integrasi Native Control Center Xiaomi**:
    - Integrasikan `LunarisDolby.apk` di `system_ext/priv-app/LunarisDolby/` di atas native vendor `DAX3_3.6.0.12_r1` (`persist.vendor.audio.misound.disable=true`).
    - Set `EFFECT_PRIORITY = 0` di `DolbyRepository.kt`, tambahkan intent-filter `miui.intent.action.HEADSET_SETTINGS` pada `DolbyActivity` (long-press tile Dolby), serta `MiuiDolbySyncReceiver` (`ACTION_SYSTEM_UI_DOLBY_EFFECT_SWITCH`) + broadcast `ACTION_SYSTEM_UI_HARMAN_EFFECT_SWITCH` agar toggle di Control Center sinkron dua arah.
16. **Dynamic Island Slim + Rainbow Ring (`apply_dynamic_island_mods_20261124.py`)**:
    - Buat static RRO overlay `KiDynamicIslandOverlay.apk` (`targetPackage=miui.systemui.plugin`, `isStatic=true`, `priority=1005`) di `product/overlay/` dengan `island_height=28dp`, `island_fixed_width=26dp`, `big_island_min_width=92dp`.
    - Patch `MIUISystemUIPlugin.apk` (`classes2.dex` pada `DynamicIslandUtils.islandGlowViewVariant$miui_dynamicisland_release` + `res/JC-.agsl` fungsi `rainbowRing()`) dengan tetap mempertahankan `APK Sig Block 42` asli Xiaomi (`oat/` lama dihapus).

---

## 4. Repack EROFS -> `super.img` -> `super.img.zst` -> Flashable TWRP ZIP

Di workspace KiProject, seluruh proses repack dan validasi sudah otomatis lewat script Python:

```bash
# 1. Build & verifikasi roundtrip seluruh partisi EROFS
python3 work/scripts/build_images.py
python3 work/scripts/verify_images.py

# 2. Susun super.img (9,126,805,504 byte untuk POCO F4 munch) + verifikasi lpunpack/EROFS
python3 work/scripts/build_super.py

# 3. Kompres super raw menjadi super.img.zst (zstd level 8, verifikasi SHA-256)
python3 work/scripts/compress_recovery_super.py

# 4. Bungkus ke ZIP TWRP flasher + hitung 64-bit SUPER_ZIP_OFFSET + CRC + .sha256
python3 work/scripts/package_hongkong_release.py
```

Hasil akhir: `work/output/kiproject-HOS4-port-hongkong.zip` (beserta `kiproject-HOS4-port-hongkong.zip.sha256`).

> Jika ingin memodifikasi manual dengan `lpmake` tanpa script, pastikan ukuran partisi super `munch` = `9126805504`, grup `qti_dynamic_partitions_a` / `_b` sesuai slot target, metadata slots = `2` (atau `3` virtual-AB/dynamic stock), dan kompresi EROFS menggunakan `-zlz4hc -b4096`.

---

## 5. Cara Install / Flash

### A. Clean Flash (Wajib saat Pindah Region / Ganti Base / Dari Encrypted)
1. Masuk ke **TWRP** (`adb reboot recovery`).
2. Wipe / Format Data (`Format Data` -> ketik `yes`).
   - **Solusi jika TWRP gagal format dengan error `E:Unable to check merge status`**: jalankan format manual via terminal TWRP / `adb shell`:
     ```sh
     umount /sdcard /data /metadata 2>/dev/null
     make_f2fs -f -g android /dev/block/bootdevice/by-name/userdata
     mke2fs -t ext4 -F /dev/block/bootdevice/by-name/metadata
     ```
3. Flash `kiproject-HOS4-port-hongkong.zip` via **TWRP Install** atau **`adb sideload`**.
4. Reboot System.

### B. Update Cepat per Partisi (Tanpa Hapus Data / `fastbootd`)
Jika cuma mengupdate satu/dua partisi (mis. `system_ext.img` & `product.img`):
```bash
adb reboot fastboot
fastboot flash system_ext_a work/output/system_ext.img
fastboot flash product_a work/output/product.img
fastboot reboot
```
