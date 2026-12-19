#!/usr/bin/env python3
"""Apply Dynamic Island mods for HyperOS 4 (munch):

1. Rotating Rainbow Ring Glow around active Dynamic Islands in MIUISystemUIPlugin.apk:
   - NOPs the null-return gate in DynamicIslandUtils.islandGlowViewVariant$miui_dynamicisland_release
     so every Dynamic Island notification gets the active IslandGlowShader foreground.
   - Replaces tricolorCycle() in res/JC-.agsl (raw/light_glow_island) with a smooth
     360-degree rotating full-spectrum rainbow ring.
   - Preserves Xiaomi's genuine V2/V3 APK Signature Block cleanly.

2. Slimmer Dynamic Island pill dimensions via static RRO overlay:
   - Compiles & signs /product/overlay/KiDynamicIslandOverlay.apk targeting miui.systemui.plugin
     (isStatic=true, priority=1005) shrinking island height (34dp -> 28dp), fixed width, padding,
     icons, and big-island minimum width cleanly without modifying layout XMLs.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

WORK = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))

import dex_mutator as dm  # noqa: E402
from apply_f4_charge_smooth_clean import rewrite_apk_preserving_sigblock  # noqa: E402
from apply_freestyle_cc_20261123 import verify_apk  # noqa: E402
from patch_miuikamera import sign_apk_v2  # noqa: E402

ROM_PLUGIN = WORK / "port/ROM/product/app/MIUISystemUIPlugin/MIUISystemUIPlugin.apk"
BACKUP_DIR = WORK / "backups/dynamic-island-rainbow-20261124"
BACKUP_PLUGIN = BACKUP_DIR / "MIUISystemUIPlugin.apk"

OVERLAY_DEST = WORK / "port/ROM/product/overlay/KiDynamicIslandOverlay.apk"
OVERLAY_PKG = "com.projectki.dynamicisland.slim"
TARGET_PKG = "miui.systemui.plugin"

AAPT2 = WORK / "tools/android-build/sdk/build-tools/37.0.0/aapt2"
ANDROID_JAR = WORK / "tools/android-build/sdk/platforms/android-37.2/android.jar"
REPORT = WORK / "reports/dynamic-island-mods-20261124.json"

AGSL_PATH = "res/JC-.agsl"

DIMENS_XML = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <dimen name="island_height">30dp</dimen>
    <dimen name="island_fixed_width">28dp</dimen>
    <dimen name="island_area_padding">7dp</dimen>
    <dimen name="island_app_icon_size">18dp</dimen>
    <dimen name="island_big_icon_size">22dp</dimen>
    <dimen name="island_fix_icon_container_size">20dp</dimen>
    <dimen name="island_fix_icon_size">17dp</dimen>
    <dimen name="island_title_size">13dp</dimen>
    <dimen name="island_content_size">11dp</dimen>
    <dimen name="island_icon_margin">2dp</dimen>
    <dimen name="island_radius">26dp</dimen>
    <dimen name="big_island_min_width">98dp</dimen>
</resources>
"""

OVERLAY_MANIFEST_XML = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{OVERLAY_PKG}"
    android:versionCode="1"
    android:versionName="1.0">
    <overlay
        android:targetPackage="{TARGET_PKG}"
        android:isStatic="true"
        android:priority="1005" />
    <application android:hasCode="false" />
</manifest>
"""


def recompute_dex_hashes(dex: bytearray) -> bytes:
    """Recompute DEX SHA-1 signature and Adler-32 checksum in place."""
    sig = hashlib.sha1(dex[32:]).digest()
    dex[12:32] = sig
    adler = zlib.adler32(dex[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", dex, 8, adler)
    return bytes(dex)


def patch_classes2_dex(dex_bytes: bytes) -> tuple[bytes, str]:
    """NOP the if-eqz gate in DynamicIslandUtils.islandGlowViewVariant$miui_dynamicisland_release."""
    m = dm.DexMutator(dex_bytes)
    target_code_off = None
    target_ci = None

    for cd in m.class_defs:
        cname = dm.decode_mutf8_item(m.strings[m.types[cd[0]]])
        if cname != "Lmiui/systemui/dynamicisland/DynamicIslandUtils;":
            continue
        cdata = m.class_data_by_off[cd[6]]
        for kind in ("dmethods", "vmethods"):
            for mid, _acc, coff in cdata[kind]:
                _cls, _proto, name_i = m.methods[mid]
                mname = dm.decode_mutf8_item(m.strings[name_i])
                if mname == "islandGlowViewVariant$miui_dynamicisland_release":
                    target_code_off = coff
                    target_ci = m.code_by_off[coff]
                    break

    assert target_code_off is not None and target_ci is not None, (
        "DynamicIslandUtils.islandGlowViewVariant$miui_dynamicisland_release not found"
    )
    words = list(target_ci.units)
    assert len(words) == 24, f"Unexpected insns length: {len(words)}"
    assert (words[8] & 0xFF) == 0x62 and (words[19] & 0xFF) == 0x62, (
        f"Unexpected sget-object opcodes: {hex(words[8])}, {hex(words[19])}"
    )
    assert words[17] == 0x0038 and words[18] == 0x0005, (
        f"Expected if-eqz (0x0038, 0x0005) at @17..@18, got {[hex(x) for x in words[17:19]]}"
    )
    # In DEX code_item, 16-byte header precedes the 16-bit insns array.
    insns_size_in_file = struct.unpack_from("<I", dex_bytes, target_code_off + 12)[0]
    assert insns_size_in_file == len(words), (
        f"code_item header insns_size mismatch: {insns_size_in_file} != {len(words)}"
    )

    out = bytearray(dex_bytes)
    # Double-check bytes at file offset match words[17..18]
    u17, u18 = struct.unpack_from("<HH", out, target_code_off + 16 + 17 * 2)
    assert (u17, u18) == (0x0038, 0x0005), f"File offset mismatch: {(hex(u17), hex(u18))}"
    # Replace @17..@18 (if-eqz v0, +5 -> return null) with nop; nop so default Variant.PULSE is returned
    struct.pack_into("<HH", out, target_code_off + 16 + 17 * 2, 0x0000, 0x0000)

    patched = recompute_dex_hashes(out)
    dm.verify_dex_strict(patched)
    return patched, hex(target_code_off)


def patch_agsl_shader(agsl_bytes: bytes) -> bytes:
    """Replace tricolorCycle() in res/JC-.agsl with rotating 360-degree rainbow ring glow."""
    src = agsl_bytes.decode("utf-8")

    replacements = [
        (
            "const half  BRIGHTNESS         = 0.69;",
            "const half  BRIGHTNESS         = 0.85;",
        ),
        (
            "const half  RIM_INTENSITY      = 1.0;",
            "const half  RIM_INTENSITY      = 1.15;",
        ),
        (
            """half3 tricolorCycle(float t) {
    t = fract(t);
    half wOrange = smoothstep(0.0, 0.25, t) - smoothstep(0.25, 0.5, t);
    half wBlue = smoothstep(0.5, 0.75, t) - smoothstep(0.75, 1.0, t);
    half wWhite = 1.0 - wOrange - wBlue;
    return COLOR_WHITE * wWhite + COLOR_ORANGE * wOrange + COLOR_BLUE * wBlue;
}""",
            """half3 rainbowRing(float angleNorm, float t) {
    float a = fract(angleNorm - t) * 6.2831853;
    return half3(
        half(0.52 + 0.48 * cos(a)),
        half(0.52 + 0.48 * cos(a - 2.0943951)),
        half(0.52 + 0.48 * cos(a - 4.1887902))
    );
}""",
        ),
        (
            "    half3 lightColor = tricolorCycle(uTime * COLOR_CYCLE_SPEED);",
            "    float angleNorm = atan(float(uv.y), float(uv.x)) / 6.2831853 + 0.5;\n"
            "    half3 lightColor = rainbowRing(angleNorm, uTime * 0.28);",
        ),
    ]

    for old, new in replacements:
        assert old in src, f"Missing target block in {AGSL_PATH}: {old[:60]!r}"
        assert src.count(old) == 1, f"Ambiguous target block in {AGSL_PATH}: {old[:60]!r}"
        src = src.replace(old, new)

    assert "rainbowRing" in src and "tricolorCycle" not in src
    return src.encode("utf-8")


def build_slim_overlay() -> dict:
    """Compile and sign KiDynamicIslandOverlay.apk into product/overlay."""
    assert AAPT2.is_file(), f"Missing {AAPT2}"
    assert ANDROID_JAR.is_file(), f"Missing {ANDROID_JAR}"

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        res_dir = td_path / "res/values"
        res_dir.mkdir(parents=True)
        (res_dir / "dimens.xml").write_text(DIMENS_XML, encoding="utf-8")
        manifest = td_path / "AndroidManifest.xml"
        manifest.write_text(OVERLAY_MANIFEST_XML, encoding="utf-8")

        compiled = td_path / "compiled"
        compiled.mkdir()
        subprocess.run(
            [str(AAPT2), "compile", "--dir", str(td_path / "res"), "-o", str(compiled)],
            check=True,
        )
        flata = sorted(compiled.glob("*.flat"))
        assert flata, "No compiled .flat files produced"

        unsigned = td_path / "unsigned.apk"
        subprocess.run(
            [
                str(AAPT2),
                "link",
                "-I",
                str(ANDROID_JAR),
                "--manifest",
                str(manifest),
                "--min-sdk-version",
                "34",
                "--target-sdk-version",
                "36",
                "-o",
                str(unsigned),
                *[str(f) for f in flata],
            ],
            check=True,
        )

        OVERLAY_DEST.parent.mkdir(parents=True, exist_ok=True)
        sign_apk_v2(unsigned, OVERLAY_DEST)
        os.chmod(OVERLAY_DEST, 0o644)

    return {
        "path": str(OVERLAY_DEST.relative_to(WORK)),
        "size": OVERLAY_DEST.stat().st_size,
        "sha256": hashlib.sha256(OVERLAY_DEST.read_bytes()).hexdigest(),
        "package": OVERLAY_PKG,
        "target_package": TARGET_PKG,
        "priority": 1005,
        "is_static": True,
    }


def main() -> None:
    assert ROM_PLUGIN.is_file(), f"Missing {ROM_PLUGIN}"
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    if not BACKUP_PLUGIN.exists():
        shutil.copy2(ROM_PLUGIN, BACKUP_PLUGIN)

    with zipfile.ZipFile(BACKUP_PLUGIN, "r") as z:
        orig_dex = z.read("classes2.dex")
        orig_agsl = z.read(AGSL_PATH)

    patched_dex, code_off = patch_classes2_dex(orig_dex)
    patched_agsl = patch_agsl_shader(orig_agsl)

    rewrite_apk_preserving_sigblock(
        BACKUP_PLUGIN,
        ROM_PLUGIN,
        {
            "classes2.dex": patched_dex,
            AGSL_PATH: patched_agsl,
        },
    )
    os.chmod(ROM_PLUGIN, 0o644)

    plugin_info = verify_apk(ROM_PLUGIN)
    overlay_info = build_slim_overlay()

    report = {
        "rainbow_ring_plugin": {
            "path": str(ROM_PLUGIN.relative_to(WORK)),
            "backup": str(BACKUP_PLUGIN.relative_to(WORK)),
            "dex_method": "Lmiui/systemui/dynamicisland/DynamicIslandUtils;->islandGlowViewVariant$miui_dynamicisland_release",
            "code_off": code_off,
            "agsl_entry": AGSL_PATH,
            **plugin_info,
        },
        "slim_overlay": overlay_info,
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
