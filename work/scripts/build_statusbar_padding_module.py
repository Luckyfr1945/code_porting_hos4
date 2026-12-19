"""Build a product RRO that adjusts status-bar side padding only."""
import argparse
import struct
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

from build_branding_overlay import build_manifest_axml, encode_string_pool, make_config
from patch_miuikamera import sign_apk_v2

PACKAGE = "com.projectki.statusbar.edge"
TARGET = "com.android.systemui"


def resources(padding_px: int, top_px: int, island_y_px: int | None = None, bottom_px: int | None = None) -> bytes:
    types = encode_string_pool(["dimen"], utf8=True)
    dimensions = [
        ("rounded_corner_content_padding", padding_px),
        ("status_bar_padding_top", top_px),
    ]
    if bottom_px is not None:
        dimensions.append(("status_bar_padding_bottom", bottom_px))
    if island_y_px is not None:
        dimensions.append(("cut_out_center_y", island_y_px))
    count = len(dimensions)
    keys = encode_string_pool([name for name, _ in dimensions], utf8=True)
    globals_ = encode_string_pool([], utf8=True)
    spec = struct.pack("<HHIBBHI", 0x0202, 16, 16 + 4 * count, 1, 0, 0, count)
    spec += struct.pack(f"<{count}I", *([0x40000000] * count))
    config = make_config(0xfffe, 0)  # Match the existing anydpi SystemUI overlay.
    header = 20 + len(config)
    entries = b"".join(
        struct.pack("<HHIHBBI", 8, 0, key, 8, 0, 5, value << 8)
        for key, value in enumerate(value for _, value in dimensions)
    )
    offsets = struct.pack(f"<{count}I", *(16 * index for index in range(count)))
    entries_start = header + len(offsets)
    values = struct.pack("<HHIBBHII", 0x0201, header, entries_start + len(entries),
                         1, 0, 0, count, entries_start)
    body = types + keys + spec + values + config + offsets + entries
    package = struct.pack("<HHII", 0x0200, 288, 288 + len(body), 0x7f)
    package += PACKAGE.encode("utf-16le").ljust(256, b"\0")
    package += struct.pack("<IIIII", 288, 1, 288 + len(types), 2, 0)
    table = globals_ + package + body
    return struct.pack("<HHII", 2, 12, 12 + len(table), 1) + table


def activation_script(padding_px: int, top_px: int, island_y_px: int | None = None) -> str:
    previous_island = island_check = island_changed = ""
    if island_y_px is not None:
        previous_island = 'before_island=$(lookup cut_out_center_y)\n'
        island_check = f'[ "$(lookup cut_out_center_y)" = "{island_y_px}.0px" ] || exit 1\n'
        island_changed = f' || [ "$before_island" != "{island_y_px}.0px" ]'
    return f"""#!/system/bin/sh
case "$(getprop ro.product.device)" in
    munch|munchin) ;;
    *) exit 0 ;;
esac

tries=0
until [ "$(getprop sys.boot_completed)" = 1 ]; do
    [ "$tries" -lt 60 ] || exit 1
    tries=$((tries + 1))
    sleep 2
done

lookup() {{
    cmd overlay lookup {TARGET} "{TARGET}:dimen/$1"
}}

before_side=$(lookup rounded_corner_content_padding)
before_top=$(lookup status_bar_padding_top)
{previous_island}cmd overlay enable --user 0 {PACKAGE} || exit 1
cmd overlay set-priority --user 0 {PACKAGE} highest || exit 1
[ "$(lookup rounded_corner_content_padding)" = "{padding_px}.0px" ] || exit 1
[ "$(lookup status_bar_padding_top)" = "{top_px}.0px" ] || exit 1

{island_check}
# SystemUI caches the original insets if the overlay was inactive when it started.
if [ "$before_side" != "{padding_px}.0px" ] || [ "$before_top" != "{top_px}.0px" ]{island_changed}; then
    for pid in $(pidof {TARGET}); do
        kill -TERM "$pid"
    done
fi
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--padding-px", type=int, default=28)
    parser.add_argument("--top-px", type=int, default=28)
    parser.add_argument("--bottom-px", type=int, default=None)
    parser.add_argument("--island-y-px", type=int, default=54, choices=range(45, 77))
    parser.add_argument(
        "--rom-overlay",
        action="store_true",
        help="Write static priority-1005 KiStatusBarEdgeOverlay.apk directly into ROM product/overlay",
    )
    args = parser.parse_args()
    if not 16 <= args.padding_px <= 100:
        parser.error("--padding-px must be between 16 and 100")
    if not 20 <= args.top_px <= 34:
        parser.error("--top-px must be between 20 and 34")
    work_dir = Path(__file__).resolve().parents[1]
    output = work_dir / "output"
    output.mkdir(exist_ok=True)
    with TemporaryDirectory() as temp:
        unsigned = Path(temp) / "unsigned.apk"
        apk = Path(temp) / "KiStatusBarEdgeOverlay.apk"
        with ZipFile(unsigned, "w", ZIP_STORED) as z:
            z.writestr(
                "AndroidManifest.xml",
                build_manifest_axml(
                    PACKAGE,
                    TARGET,
                    is_static=args.rom_overlay,
                    priority=1005,
                ),
            )
            z.writestr("resources.arsc", resources(args.padding_px, args.top_px, args.island_y_px, args.bottom_px))
        sign_apk_v2(unsigned, apk)
        if args.rom_overlay:
            rom_apk = work_dir / "port" / "ROM" / "product" / "overlay" / "KiStatusBarEdgeOverlay.apk"
            rom_apk.parent.mkdir(parents=True, exist_ok=True)
            rom_apk.write_bytes(apk.read_bytes())
            print(f"Wrote static ROM overlay {rom_apk} ({rom_apk.stat().st_size} bytes)")
            return
        dest = output / f"KiStatusBarEdge-{args.padding_px}px-KernelSU.zip"
        version = "1.2"
        version_code = 3
        description = f"Set status-bar side padding to {args.padding_px}px and top padding to {args.top_px}px."
        if args.island_y_px is not None:
            dest = output / "KiStatusBarEdge-Island-Native-KernelSU.zip"
            version = "1.4"
            version_code = 7
            description += f" Set Dynamic Island center to {args.island_y_px}px."
        with ZipFile(dest, "w", ZIP_DEFLATED) as mod:
            mod.writestr("module.prop", "id=ki_statusbar_edge\nname=Ki Status Bar Edge\n"
                         f"version={version}\nversionCode={version_code}\nauthor=Ki Project\n"
                         f"description={description}\n")
            mod.writestr("service.sh", activation_script(args.padding_px, args.top_px, args.island_y_px))
            mod.write(apk, "system/product/overlay/KiStatusBarEdgeOverlay.apk")
        print(dest)


if __name__ == "__main__":
    main()
