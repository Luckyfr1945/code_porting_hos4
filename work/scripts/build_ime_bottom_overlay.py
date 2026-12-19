#!/usr/bin/env python3
"""Build compact static RRO for com.miui.phrase bottom bar height (KiImeBottomCompactOverlay.apk)."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

WORK = Path("/home/kiki/port-rom/work")
OUT_APK = WORK / "port/ROM/product/overlay/KiImeBottomCompactOverlay.apk"
TOOLS = WORK / "tools/android-build"
JDK = TOOLS / "jdk21"
SDK = TOOLS / "sdk"
BUILD_TOOLS = SDK / ("build-tools/37.0.0" if (SDK / "build-tools/37.0.0/aapt2").exists() else "build-tools/36.0.0")
ANDROID_JAR = SDK / "platforms/android-37.2/android.jar"
KEYDIR = WORK / "keys/lunaris-dolby"

MANIFEST_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.projectki.imebottom.compact"
    android:versionCode="1"
    android:versionName="1.0">
    <uses-sdk android:minSdkVersion="34" android:targetSdkVersion="36" />
    <overlay
        android:targetPackage="com.miui.phrase"
        android:isStatic="true"
        android:priority="1005" />
    <application android:hasCode="false" />
</manifest>
"""

DIMENS_XML = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <dimen name="input_bottom_height">36dp</dimen>
    <dimen name="input_bottom_low_height">34dp</dimen>
    <dimen name="input_bottom_button_height">24dp</dimen>
    <dimen name="input_bottom_low_button_height">24dp</dimen>
    <dimen name="input_bottom_button_margin_top">4dp</dimen>
    <dimen name="input_bottom_low_button_margin_top">3dp</dimen>
</resources>
"""


def main() -> None:
    env = os.environ.copy()
    env["JAVA_HOME"] = str(JDK)
    env["PATH"] = f"{JDK / 'bin'}:{env.get('PATH', '')}"
    s = dict(
        line.split("=", 1)
        for line in (KEYDIR / "signing.properties").read_text(encoding="utf-8").splitlines()
        if "=" in line
    )

    with tempfile.TemporaryDirectory(prefix="ki-ime-rro-") as td:
        td_p = Path(td)
        res_dir = td_p / "res/values"
        res_dir.mkdir(parents=True)
        (res_dir / "dimens.xml").write_text(DIMENS_XML, encoding="utf-8")
        manifest = td_p / "AndroidManifest.xml"
        manifest.write_text(MANIFEST_XML, encoding="utf-8")

        res_zip = td_p / "res.zip"
        unsigned = td_p / "unsigned.apk"
        aligned = td_p / "aligned.apk"
        signed = td_p / "signed.apk"

        subprocess.run([str(BUILD_TOOLS / "aapt2"), "compile", "--dir", str(td_p / "res"), "-o", str(res_zip)], check=True, env=env)
        subprocess.run(
            [
                str(BUILD_TOOLS / "aapt2"), "link",
                "-o", str(unsigned),
                "-I", str(ANDROID_JAR),
                "--manifest", str(manifest),
                "--min-sdk-version", "34",
                "--target-sdk-version", "36",
                "--no-resource-deduping",
                "--no-resource-removal",
                str(res_zip),
            ],
            check=True,
            env=env,
        )
        subprocess.run([str(BUILD_TOOLS / "zipalign"), "-f", "-p", "4", str(unsigned), str(aligned)], check=True, env=env)
        subprocess.run(
            [
                str(BUILD_TOOLS / "apksigner"), "sign",
                "--ks", s["storeFile"],
                "--ks-pass", f"pass:{s['storePassword']}",
                "--ks-key-alias", s["keyAlias"],
                "--key-pass", f"pass:{s['keyPassword']}",
                "--out", str(signed),
                str(aligned),
            ],
            check=True,
            env=env,
        )
        subprocess.run([str(BUILD_TOOLS / "apksigner"), "verify", str(signed)], check=True, env=env)
        dump = subprocess.check_output([str(BUILD_TOOLS / "aapt2"), "dump", "resources", str(signed)], text=True, env=env)
        print(dump)
        for name in ("input_bottom_height", "input_bottom_low_height", "input_bottom_button_height", "input_bottom_button_margin_top"):
            assert name in dump, f"Missing {name}"

        OUT_APK.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(signed, OUT_APK)
        os.chmod(OUT_APK, 0o644)
        print(f"Installed RRO: {OUT_APK} ({OUT_APK.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
