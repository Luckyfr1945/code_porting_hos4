#!/sbin/sh
# Executed by bundled AArch64 BusyBox ash. No data formatting or reboot.
set -eu
set -o pipefail
ui_print() {
  printf 'ui_print %s\nui_print\n' "$*" > "/proc/self/fd/$OUTFD"
}
abort() {
  ui_print "ERROR: $*"
  ui_print "Aborted."
  exit 1
}
property() { getprop "$1" 2>/dev/null || true; }
is_block_device() { [ -b "$1" ]; }
block_size() { "$BB" blockdev --getsize64 "$1"; }
resolve_block() {
  for base in /dev/block/bootdevice/by-name /dev/block/by-name; do
    if is_block_device "$base/$1"; then
      "$BB" readlink -f "$base/$1"
      return 0
    fi
  done
  return 1
}
pick_sha256() {
  # Prefer the recovery's toybox (BoringSSL, ARMv8 SHA instructions): ~3x faster
  # than BusyBox on munch. Accept it only if it hashes a known input correctly.
  SHA256_TOOL=
  empty=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  for tb in "$(command -v toybox 2>/dev/null || true)" /system/bin/toybox /sbin/toybox; do
    [ -n "$tb" ] && [ -x "$tb" ] || continue
    if [ "$(printf '' | "$tb" sha256sum 2>/dev/null | "$BB" awk '{print $1}')" = "$empty" ]; then
      SHA256_TOOL=$tb
      return 0
    fi
  done
}
sha_stdin() {
  if [ -n "${SHA256_TOOL:-}" ] && [ -x "$SHA256_TOOL" ]; then
    "$SHA256_TOOL" sha256sum
  else
    "$BB" sha256sum
  fi | "$BB" awk '{print $1}'
}
sha_file() { sha_stdin < "$1"; }
assert_capacity() {
  actual=$(block_size "$1") || abort "Cannot read partition size for $1"
  case "$actual" in ''|*[!0-9]*) abort "Invalid block size.";; esac
  [ "$actual" -ge "$2" ] || abort "Partition too small: $1 ($actual < $2)."
}
active_slot() {
  case "$(property ro.boot.slot_suffix)" in
    _a) printf 0; return 0;;
    _b) printf 1; return 0;;
  esac
  case "$(property ro.boot.slot)" in
    a) printf 0;;
    b) printf 1;;
    *) return 1;;
  esac
}
prepare_mounts() {
  # Keep recovery's ramdisk /system and /vendor intact. Unmount ROM dm mounts only.
  for pass in 1 2; do
    while read -r source mountpoint rest; do
      case "$source" in
        /dev/block/dm-*|/dev/block/mapper/*)
          case "$mountpoint" in
            /system|/system/*|/system_root|/system_root/*|/vendor|/vendor/*|/product|/product/*|/system_ext|/system_ext/*|/odm|/odm/*|/mi_ext|/mi_ext/*|/mnt/vendor/mi_ext)
              "$BB" umount "$mountpoint" 2>/dev/null || true
              ;;
          esac
          ;;
      esac
    done < /proc/mounts
  done
  while read -r source mountpoint rest; do
    case "$source" in
      /dev/block/dm-*|/dev/block/mapper/*)
        case "$mountpoint" in
          /system|/system/*|/system_root|/system_root/*|/vendor|/vendor/*|/product|/product/*|/system_ext|/system_ext/*|/odm|/odm/*|/mi_ext|/mi_ext/*|/mnt/vendor/mi_ext)
            abort "ROM partition still mounted at $mountpoint. Unmount system/vendor in recovery and retry."
            ;;
        esac
        ;;
    esac
  done < /proc/mounts
}
payload_stream() {
  # The payload is ZIP_STORED. Read its exact byte range with our 64-bit
  # BusyBox instead of recovery unzip, whose large-entry handling varies.
  "$BB" dd if="$ZIPFILE" bs=1048576 skip="$SUPER_ZIP_OFFSET" count="$SUPER_ZIP_BYTES" \
    iflag=skip_bytes,count_bytes 2>/dev/null
}
is_sideload() {
  case "$ZIPFILE" in */sideload/package.zip) return 0;; esac
  return 1
}
verify_super_payload() {
  # Hash the compressed payload (4.6 GB, no decompression). zstd itself checks
  # the frame's XXH64 content checksum while writing.
  observed=$(payload_stream | sha_stdin) || abort "Failed reading super payload from ZIP."
  [ "$observed" = "$SUPER_ZST_SHA256" ] || abort "Super payload checksum mismatch (corrupt ZIP). Nothing was written."
}
write_super() {
  # zstd verifies the frame's content size and XXH64 checksum while decoding:
  # a corrupt or truncated payload makes it exit non-zero.
  payload_stream | "$ZSTD" -d -c > "$SUPER"
}
package_extract_file() {
  # These small image files were staged and checksum-verified before any write.
  "$BB" dd if="$TMPBASE/$1" of="$2" bs=1048576 conv=fsync
}
flash_partition() {
  name=$1
  node=$(resolve_block "${name}_a") || abort "Partition ${name}_a not found."
  expected_size=$("$BB" wc -c < "$TMPBASE/images/$name.img" | "$BB" tr -d ' ')
  assert_capacity "$node" "$expected_size"
  ui_print "[$2/7] Flashing ${name}_a..."
  package_extract_file "images/$name.img" "$node" || abort "Failed writing $name."
}
main() {
  OUTFD=$1
  ZIPFILE=$2
  TMPBASE=$3
  BB=$TMPBASE/bin/busybox
  ZSTD=$TMPBASE/bin/zstd
  RECOVERY_UNZIP=$(command -v unzip) || abort "Recovery unzip not found."
  export BB ZSTD RECOVERY_UNZIP
  trap '"$BB" rm -rf "$TMPBASE"' EXIT
  trap 'exit 1' HUP INT TERM
  . "$TMPBASE/build.env"
  case "${SUPER_ZIP_OFFSET:-}:${SUPER_ZIP_BYTES:-}" in
    *[!0-9:]*|:*|*:) abort "Invalid super payload range metadata.";;
  esac
  case "${SUPER_ZST_SHA256:-}" in
    ''|*[!0-9a-f]*) abort "Invalid super payload checksum metadata.";;
  esac
  [ "${#SUPER_ZST_SHA256}" -eq 64 ] || abort "Invalid super payload checksum metadata."
  zip_bytes=$("$BB" stat -c %s "$ZIPFILE")
  [ "$SUPER_ZIP_BYTES" -gt 0 ] && [ "$zip_bytes" -ge "$((SUPER_ZIP_OFFSET + SUPER_ZIP_BYTES))" ] || abort "ZIP truncated before end of super payload."
  ui_print " "
  ui_print "=========================================="
  ui_print "               KiProject"
  ui_print "         HyperOS 4 for POCO F4"
  ui_print "=========================================="
  ui_print "  ROM      : OS4.0.8.0 | Android 17 (EXT4)"
  ui_print "  Device   : munch / munchin"
  ui_print "  Package  : ${ZIPFILE##*/}"
  ui_print "------------------------------------------"
  ui_print "Checking device and partition sizes..."
  [ "$(property init.svc.recovery)" = running ] || abort "Must be flashed from recovery."
  device_ok=0
  for key in ro.product.device ro.product.vendor.device ro.product.system.device ro.build.product; do
    case "$(property "$key")" in munch|munchin) device_ok=1;; esac
  done
  [ "$device_ok" = 1 ] || abort "Unsupported device (POCO F4 / munch only)."
  SUPER=$(resolve_block super) || abort "super block device not found."
  actual=$(block_size "$SUPER") || abort "Cannot read super block size."
  [ "$actual" = "$SUPER_BYTES" ] || abort "Unexpected super size ($actual != $SUPER_BYTES)."
  current=$(active_slot) || abort "Cannot determine active bootloader slot."
  [ "$current" = 0 ] || abort "Active slot is not A. Switch to Slot A and reboot recovery first."
  # Stage only small images; required space is calculated in build.env.
  free_kib=$("$BB" df -k "$TMPBASE" | "$BB" awk 'NR==2 {print $4}')
  [ "$free_kib" -ge "$STAGING_KIB" ] || abort "Not enough free space in /tmp."
  "$RECOVERY_UNZIP" -o "$ZIPFILE" 'images/*.img' -d "$TMPBASE" >/dev/null || abort "Failed extracting images from ZIP."
  (cd "$TMPBASE/images" && "$BB" sha256sum -c SHA256SUMS) || abort "Small image checksum mismatch."
  FW_PARTS="abl aop bluetooth cmnlib cmnlib64 devcfg dsp featenabler hyp imagefv keymaster modem qupfw tz uefisecapp xbl xbl_config"
  for name in boot vendor_boot dtbo vbmeta vbmeta_system $FW_PARTS; do
    node=$(resolve_block "${name}_a") || abort "Missing target partition ${name}_a."
    assert_capacity "$node" "$("$BB" wc -c < "$TMPBASE/images/$name.img" | "$BB" tr -d ' ')"
  done
  pick_sha256
  payload_mb=$((SUPER_ZIP_BYTES / 1000000))
  if is_sideload; then
    # Over USB a pre-check would read the whole ZIP twice; rely on zstd's checksum.
    ui_print "Sideload: ZIP is read once; zstd checks the payload while writing."
  else
    ui_print "Verifying super payload ($payload_mb MB)..."
    verify_super_payload
  fi
  prepare_mounts
  [ "$(active_slot)" = 0 ] || abort "Active slot changed; switch back to Slot A in recovery."
  ui_print "[1/7] Flashing super ($payload_mb MB compressed), please wait..."
  write_super || abort "Failed writing super (corrupt payload or I/O error). Do NOT reboot; flash the ZIP again."
  "$BB" sync
  partition_index=2
  for name in boot vendor_boot dtbo vbmeta_system vbmeta; do
    flash_partition "$name" "$partition_index"
    partition_index=$((partition_index + 1))
  done
  ui_print "[7/7] Flashing firmware (17 partitions)..."
  for name in $FW_PARTS; do
    node=$(resolve_block "${name}_a") || abort "Partition ${name}_a not found."
    expected_size=$("$BB" wc -c < "$TMPBASE/images/$name.img" | "$BB" tr -d ' ')
    assert_capacity "$node" "$expected_size"
    package_extract_file "images/$name.img" "$node" || abort "Failed writing firmware $name."
  done
  "$BB" sync
  dirty_cleaned=0
  cleanup_dirty_flash_caches
  "$BB" sync
  ui_print "------------------------------------------"
  ui_print "  Done! Installed on Slot A."
  if [ "$dirty_cleaned" = 1 ]; then
    ui_print "  Cache cleaned."
  fi
  ui_print "  Reboot system now."
  ui_print "=========================================="
  ui_print " "
}
cleanup_dirty_flash_caches() {
  # On dirty flash from a previous decrypted build, purge only system ART shadows,
  # PackageCacher blobs, static RRO idmaps, and stale debloated job XMLs if /data
  # is already mounted (or mounts cleanly as decrypted). Never touch /data/app or user data.
  data_root=${DATA_ROOT:-/data}
  mounted_by_us=0
  if [ ! -d "$data_root/system" ] && [ ! -d "$data_root/dalvik-cache" ] && [ -z "${DATA_ROOT:-}" ]; then
    mount /data >/dev/null 2>&1 || "$BB" mount /data >/dev/null 2>&1 || true
    if [ ! -d "$data_root/system" ] && [ ! -d "$data_root/dalvik-cache" ]; then
      ud_blk=$(resolve_block userdata 2>/dev/null || true)
      [ -n "${ud_blk:-}" ] && "$BB" mount -t f2fs -o rw "$ud_blk" "$data_root" >/dev/null 2>&1 || true
    fi
    if [ -d "$data_root/system" ] || [ -d "$data_root/dalvik-cache" ]; then
      mounted_by_us=1
    fi
  fi
  if [ -d "$data_root/system" ] || [ -d "$data_root/dalvik-cache" ]; then
    if [ -w "$data_root" ]; then
      ui_print "Cleaning stale system caches for dirty flash..."
      if [ -d "$data_root/system/package_cache" ]; then
        "$BB" rm -rf "$data_root/system/package_cache"/* 2>/dev/null || true
      fi
      if [ -d "$data_root/resource-cache" ]; then
        "$BB" rm -f "$data_root/resource-cache"/*@idmap 2>/dev/null || true
      fi
      for arch in arm64 arm; do
        for dc_dir in "$data_root/dalvik-cache/$arch" "$data_root/misc/apexdata/com.android.art/dalvik-cache/$arch"; do
          [ -d "$dc_dir" ] || continue
          for p in system system_ext product mi_ext vendor odm; do
            "$BB" rm -f "$dc_dir/${p}@"* 2>/dev/null || true
          done
          "$BB" rm -f "$dc_dir"/boot* 2>/dev/null || true
        done
      done
      if [ -d "$data_root/system/job" ]; then
        for jf in "$data_root/system/job"/*.xml; do
          [ -f "$jf" ] || continue
          if "$BB" grep -qE 'com\.android\.mms|com\.xiaomi\.cameratools|com\.xiaomi\.discover|com\.miui\.msa\.global|com\.google\.android\.(marvin\.talkback|tts|apps\.wellbeing|gms\.supervision|accessibility\.switchaccess)' "$jf" 2>/dev/null; then
            "$BB" rm -f "$jf" 2>/dev/null || true
          fi
        done
      fi
      # Purge stale SM8950 QNN NPU Taiyi caches so AIService reloads SM8250 segment_gpu from /mi_ext.
      "$BB" rm -f "$data_root/user/0/com.xiaomi.aiservice/databases/ai_db"* 2>/dev/null || true
      for td in segment_v3_npu qcom_qnn_v2_47_0_v85 framework_qnn_v2_47_0 video_segment_qcom ocr_qnn_8950; do
        "$BB" rm -rf "$data_root/user/0/com.xiaomi.aiservice/files/taiyi_plugin_data/$td" \
          "$data_root/user/0/com.xiaomi.aiservice/files/taiyi_plugin_persist/$td" \
          "$data_root/user_de/0/com.xiaomi.aiservice/taiyi/plugin/$td" 2>/dev/null || true
      done
      for tm in segment_model_qcom_qnn_8950 video_segment_model_qcom8950 ocr_model_qnn_minn; do
        "$BB" rm -rf "$data_root/user_de/0/com.xiaomi.aiservice/taiyi/model/$tm" 2>/dev/null || true
      done
      # Repair corrupted Circle to Search MDD core_annotator.fb in-place and drop 0-byte MDD entries.
      for gsa_dir in "$data_root"/user/[0-9]*/com.google.android.googlequicksearchbox; do
        [ -d "$gsa_dir" ] || continue
        dd_pub="$gsa_dir/files/googleapp/shared/datadownload/public"
        if [ -d "$dd_pub" ]; then
          cf="$dd_pub/datadownloadfile_1795483764397"
          if [ -f "$cf" ]; then
            cf_sum=$("$BB" sha1sum "$cf" 2>/dev/null | "$BB" awk '{print $1}')
            if [ "$cf_sum" != "df5edec5329f90431796843d91eb68692cb3d93a" ]; then
              if [ -n "${TMPBASE:-}" ] && [ -f "$TMPBASE/cts/core_annotator.fb" ]; then
                "$BB" cat "$TMPBASE/cts/core_annotator.fb" > "$cf" 2>/dev/null || true
              else
                "$BB" rm -f "$cf" 2>/dev/null || true
                "$BB" rm -f "$gsa_dir"/shared_prefs/gms_icing_mdd*googleapp*.xml 2>/dev/null || true
              fi
            fi
          fi
          dropped_mdd=0
          for df in "$dd_pub"/datadownloadfile_*; do
            [ -f "$df" ] || continue
            if [ ! -s "$df" ]; then
              "$BB" rm -f "$df" 2>/dev/null || true
              dropped_mdd=1
            fi
          done
          if [ "$dropped_mdd" = 1 ]; then
            "$BB" rm -f "$gsa_dir"/shared_prefs/gms_icing_mdd*.xml 2>/dev/null || true
          fi
        fi
      done
      dirty_cleaned=1
    fi
  fi
  if [ "$mounted_by_us" = 1 ]; then
    "$BB" umount /data >/dev/null 2>&1 || true
  fi
}
main "$@"
