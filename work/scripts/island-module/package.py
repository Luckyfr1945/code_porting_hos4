"""Combine the existing Edge overlay and the Vector position hook into one module."""
import shutil
import struct
import sys
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

HERE = Path(__file__).resolve().parent
WORK = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
from patch_miuikamera import sign_apk_v2

scratch = Path(sys.argv[1])
unsigned = scratch / "unsigned.apk"
signed = scratch / "KiIslandPosition.apk"
shutil.copyfile(scratch / "base.apk", unsigned)
with ZipFile(unsigned, "a") as apk:
    apk.write(scratch / "dex/classes.dex", "classes.dex")
    apk.writestr("assets/xposed_init", "com.projectki.islandposition.IslandPosition\n")
sign_apk_v2(unsigned, signed)
with ZipFile(signed) as apk, signed.open("rb") as raw:
    resources = apk.getinfo("resources.arsc")
    raw.seek(resources.header_offset + 26)
    name_length, extra_length = struct.unpack("<HH", raw.read(4))
    assert resources.compress_type == 0
    assert (resources.header_offset + 30 + name_length + extra_length) % 4 == 0

configure_hook = """restart_for_island=0
hook=com.projectki.islandposition
vector=/data/adb/lspd/cli
marker="${0%/*}/.island-configured"
if [ ! -e "$marker" ] && [ -x "$vector" ] && pm path "$hook" >/dev/null; then
    if "$vector" scope add "$hook" com.android.systemui/0 &&
       "$vector" modules enable "$hook"; then
        touch "$marker"
        restart_for_island=1
    else
        log -t KiIsland "Vector setup failed"
    fi
fi

"""
output = WORK / "output"
destination = Path(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2] else output / "KiStatusBarEdge-Island-KernelSU.zip"
overlay = "system/product/overlay/KiStatusBarEdgeOverlay.apk"
with ZipFile(output / "KiStatusBarEdge.zip") as edge, ZipFile(destination, "w", ZIP_DEFLATED) as mod:
    props = edge.read("module.prop").decode().splitlines()
    props = [line for line in props if not line.startswith(("version=", "versionCode=", "description="))]
    props += [
        "version=1.3.2",
        "versionCode=6",
        "description=64 px status bar sides, 30 px top and Dynamic Island 8 dp higher. Requires Zygisk Vector.",
    ]
    service = edge.read("service.sh").decode()
    original = 'if [ "$before_side" != "64.0px" ] || [ "$before_top" != "30.0px" ]; then'
    assert service.count(original) == 1
    service = service.replace(original, configure_hook + original.replace("; then", ' || [ "$restart_for_island" = 1 ]; then'))
    mod.writestr("module.prop", "\n".join(props) + "\n")
    mod.writestr("service.sh", service)
    mod.write(HERE / "customize.sh", "customize.sh")
    mod.writestr(overlay, edge.read(overlay))
    mod.write(signed, "system/product/app/KiIslandPosition/KiIslandPosition.apk")
with ZipFile(destination) as mod:
    assert mod.testzip() is None
print(destination)
