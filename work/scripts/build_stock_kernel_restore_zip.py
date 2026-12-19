#!/usr/bin/env python3
"""Build & host-verify KiRestore-StockKernel-HOS4-munch.zip (restores ROM default boot, vendor_boot, dtbo)."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path

WORK = Path("/home/kiki/port-rom/work")
OUT = WORK / "output"
BUSYBOX = WORK / "recovery-package/bin/busybox"
OUT_ZIP = OUT / "KiRestore-StockKernel-HOS4-munch.zip"

IMAGES = ("boot", "vendor_boot", "dtbo")

UPDATER_SCRIPT = "# KiProject Stock Kernel Restore (TWRP shell installer)\n"

UPDATE_BINARY = """#!/sbin/sh
ZIPFILE=$3
OUTFD=$2
TMPBASE=/tmp/ki-stock-kernel.$$
bootstrap_abort() {
  echo "ui_print ERROR: $1" > "/proc/self/fd/$OUTFD"
  echo "ui_print" > "/proc/self/fd/$OUTFD"
  exit 1
}
[ -f "$ZIPFILE" ] || bootstrap_abort "ZIP file not found."
mkdir -p "$TMPBASE" || bootstrap_abort "Failed creating temp dir."
if ! unzip -o "$ZIPFILE" bin/busybox install.sh images/SHA256SUMS images/boot.img images/vendor_boot.img images/dtbo.img -d "$TMPBASE" >/dev/null 2>&1; then
  rm -rf "$TMPBASE"
  bootstrap_abort "Failed extracting restore payload."
fi
chmod 755 "$TMPBASE/bin/busybox" || bootstrap_abort "Failed setting busybox permission."
exec "$TMPBASE/bin/busybox" sh "$TMPBASE/install.sh" "$OUTFD" "$ZIPFILE" "$TMPBASE"
"""

INSTALL_SH = """#!/sbin/sh
set -eu
set -o pipefail

OUTFD=$1
ZIPFILE=$2
TMPBASE=$3
BB=$TMPBASE/bin/busybox
export BB

ui_print() {
  printf 'ui_print %s\\nui_print\\n' "$*" > "/proc/self/fd/$OUTFD"
}
abort() {
  ui_print "ERROR: $*"
  ui_print "Aborted."
  exit 1
}
property() { getprop "$1" 2>/dev/null || true; }
resolve_block() {
  for base in /dev/block/bootdevice/by-name /dev/block/by-name; do
    if [ -b "$base/$1" ]; then
      "$BB" readlink -f "$base/$1"
      return 0
    fi
  done
  return 1
}
active_slot_suffix() {
  s=$(property ro.boot.slot_suffix)
  case "$s" in
    _a|_b) printf '%s' "$s"; return 0;;
  esac
  case "$(property ro.boot.slot)" in
    a) printf _a; return 0;;
    b) printf _b; return 0;;
  esac
  return 1
}

main() {
  trap '"$BB" rm -rf "$TMPBASE"' EXIT
  trap 'exit 1' HUP INT TERM

  [ "$(property init.svc.recovery)" = running ] || abort "Must be flashed from recovery (TWRP/OrangeFox)."

  device_ok=0
  for key in ro.product.device ro.product.vendor.device ro.product.system.device ro.build.product; do
    case "$(property "$key")" in munch|munchin) device_ok=1;; esac
  done
  [ "$device_ok" = 1 ] || abort "Unsupported device (POCO F4 / munch only)."

  slot=$(active_slot_suffix) || abort "Cannot determine active slot."

  ui_print " "
  ui_print "=========================================="
  ui_print "   KiProject - Restore Stock ROM Kernel"
  ui_print "   Ki-Kernel v1.7 + TWRP + vendor_boot + dtbo"
  ui_print "=========================================="
  ui_print "  Active slot : $slot"

  (cd "$TMPBASE/images" && "$BB" sha256sum -c SHA256SUMS) || abort "Image checksum verification failed."

  for name in boot vendor_boot dtbo; do
    node=$(resolve_block "${name}${slot}") || abort "Missing partition ${name}${slot}."
    actual=$("$BB" blockdev --getsize64 "$node") || abort "Cannot read size of ${name}${slot}."
    expected=$("$BB" wc -c < "$TMPBASE/images/$name.img" | "$BB" tr -d ' ')
    [ "$actual" -ge "$expected" ] || abort "Partition ${name}${slot} too small ($actual < $expected)."
  done

  idx=1
  for name in boot vendor_boot dtbo; do
    node=$(resolve_block "${name}${slot}")
    ui_print "[$idx/3] Restoring ${name}${slot}..."
    "$BB" dd if="$TMPBASE/images/$name.img" of="$node" bs=1048576 conv=fsync 2>/dev/null || abort "Failed writing ${name}${slot}."
    idx=$((idx + 1))
  done
  "$BB" sync
  ui_print "Done! Reboot System."
}

main "$@"
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def add_bytes(z: zipfile.ZipFile, name: str, data: bytes, mode: int, compress: int = zipfile.ZIP_DEFLATED) -> None:
    zi = zipfile.ZipInfo(name, date_time=(2026, 12, 1, 22, 27, 0))
    zi.compress_type = compress
    zi.external_attr = (stat.S_IFREG | mode) << 16
    z.writestr(zi, data)


def self_test_zip(zip_path: Path, expected_hashes: dict[str, str]) -> None:
    with zipfile.ZipFile(zip_path, "r") as z:
        assert z.testzip() is None, "CRC verification failed"
        for name, expected in expected_hashes.items():
            h = hashlib.sha256()
            with z.open(f"images/{name}.img") as src:
                for chunk in iter(lambda: src.read(8 * 1024 * 1024), b""):
                    h.update(chunk)
            assert h.hexdigest() == expected, f"ZIP payload mismatch for {name}.img"

    # Host simulation of install.sh with fake block files (same logic without hardware /dev access)
    with tempfile.TemporaryDirectory(prefix="ki-restore-test-", dir="/tmp") as td:
        base = Path(td)
        stage = base / "stage"
        (stage / "bin").mkdir(parents=True)
        (stage / "images").mkdir()
        (base / "blocks").mkdir()
        (base / "fakebin").mkdir()

        shutil.copy2(BUSYBOX, stage / "bin/busybox")
        os.chmod(stage / "bin/busybox", 0o755)
        with zipfile.ZipFile(zip_path, "r") as z:
            for member in z.namelist():
                if member == "install.sh" or member.startswith("images/"):
                    out_p = stage / member
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    out_p.write_bytes(z.read(member))

        for name in IMAGES:
            sz = (OUT / f"{name}.img").stat().st_size
            (base / "blocks" / f"{name}_a").write_bytes(b"\0" * sz)

        # Fake getprop wrapper + override resolve_block/blockdev functions on temporary test copy only.
        (base / "fakebin/getprop").write_text(
            "#!/bin/sh\n"
            "case \"$1\" in\n"
            "  init.svc.recovery) echo running;;\n"
            "  ro.product.device) echo munch;;\n"
            "  ro.boot.slot_suffix) echo _a;;\n"
            "esac\n",
            encoding="utf-8",
        )
        os.chmod(base / "fakebin/getprop", 0o755)

        test_sh = (stage / "install.sh").read_text(encoding="utf-8")
        # Override block lookup and blockdev in test copy to operate on regular temp files.
        shim = (
            f'resolve_block() {{ local p="{base}/blocks/$1"; [ -f "$p" ] && printf "%s" "$p"; }}\n'
        )
        patched = test_sh.replace(
            '"$BB" blockdev --getsize64 "$node"',
            '"$BB" stat -c %s "$node"',
        )
        idx = patched.index("resolve_block() {")
        end_idx = patched.index("active_slot_suffix() {")
        patched = patched[:idx] + shim + patched[end_idx:]
        test_script = base / "test_install.sh"
        test_script.write_text(patched, encoding="utf-8")

        env = dict(os.environ, PATH=f"{base / 'fakebin'}:/usr/bin:/bin")
        r_fd, w_fd = os.pipe()
        try:
            subprocess.run(
                [str(BUSYBOX), "sh", str(test_script), str(w_fd), str(zip_path), str(stage)],
                env=env,
                pass_fds=(w_fd,),
                check=True,
                capture_output=True,
            )
        finally:
            os.close(w_fd)
            os.close(r_fd)

        assert not stage.exists(), "install.sh EXIT trap did not clean up TMPBASE"
        for name in IMAGES:
            assert sha256_file(base / "blocks" / f"{name}_a") == expected_hashes[name], (
                f"Simulated flash mismatch for {name}_a"
            )


def main() -> None:
    assert BUSYBOX.is_file(), f"Missing {BUSYBOX}"
    hashes = {}
    for name in IMAGES:
        p = OUT / f"{name}.img"
        assert p.is_file(), f"Missing {p}"
        hashes[name] = sha256_file(p)

    sha_sums = "".join(f"{hashes[n]}  {n}.img\n" for n in IMAGES).encode("utf-8")

    partial = OUT_ZIP.with_suffix(".zip.partial")
    with zipfile.ZipFile(partial, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        add_bytes(z, "META-INF/com/google/android/updater-script", UPDATER_SCRIPT.encode("utf-8"), 0o644)
        add_bytes(z, "META-INF/com/google/android/update-binary", UPDATE_BINARY.encode("utf-8"), 0o755)
        add_bytes(z, "install.sh", INSTALL_SH.encode("utf-8"), 0o755)
        add_bytes(z, "bin/busybox", BUSYBOX.read_bytes(), 0o755)
        add_bytes(z, "images/SHA256SUMS", sha_sums, 0o644)
        for name in IMAGES:
            z.write(OUT / f"{name}.img", f"images/{name}.img", compress_type=zipfile.ZIP_DEFLATED)

    self_test_zip(partial, hashes)
    zip_sha = sha256_file(partial)
    partial.replace(OUT_ZIP)
    OUT_ZIP.with_suffix(".zip.sha256").write_text(f"{zip_sha}  {OUT_ZIP.name}\n", encoding="utf-8")
    print(f"Verified restore ZIP: {OUT_ZIP} ({OUT_ZIP.stat().st_size} bytes, sha256={zip_sha})")


if __name__ == "__main__":
    main()
