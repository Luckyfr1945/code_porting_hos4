# code_porting_hos4

Script & catatan porting HyperOS 4 (OS4.0.8.0.XFRMIXM) ke POCO F4 (`munch`).

Repo ini cuma berisi script, recovery installer, dan panduan porting. File ROM, `.img`, `.apk`, `.so`, firmware, dan signing key nggak di-upload.

## Isi

- `work/scripts/` — script patch, build image, verifikasi, dan repack ZIP.
  - `patch_camera_front_fix.py` — fix glitch hijau Portrait depan 3:4 (`LF1/n3;->a`, toleransi `0.02f` biar nggak jatuh ke `1600x1200`) + revert swap UV di `libmialgoengine.so` (`flipImage`) biar rasio lain (16:9, 1:1, Full) nggak biru.
  - `build_images.py` & `verify_images.py` — rebuild + cek metadata ext4.
  - `build_super.py` & `compress_recovery_super.py` — bangun `super.raw.img` dan kompres `zstd`.
  - `package_hongkong_release.py` — bungkus ZIP recovery beserta checksum.
- `work/recovery-package/` — `install.sh`, `META-INF/`, dan `README-ID.txt` buat installer TWRP/recovery.
- `GUIDE_PORTING_HOS4_MUNCH.md` — catatan alur porting.

## Catatan

- Tidak ada signing key di repo ini. Kalau patch APK sendiri, pakai key milikmu dan hapus folder `oat/` lama kalau ada.
- Setelah ganti `MiuiCamera.apk` di install kotor, hapus cache `munch_*_camera_cache.xml` (atau clear data Kamera).
- `mi_ext` nggak bisa di-flash langsung via `fastbootd` di `munch` — rebuild `super.img` lalu flash lewat bootloader atau ZIP recovery.
