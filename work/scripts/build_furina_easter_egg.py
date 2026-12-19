#!/usr/bin/env python3
"""Build minimal fullscreen KiFurina.apk (com.projectki.furina) using direct SDK tools."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

WORK = Path("/home/kiki/port-rom/work")
SRC_IMAGE = Path(
    "/home/kiki/.gemini/antigravity/brain/f241b6a2-f4b8-4d12-948d-984064fc1d3a/"
    "happy_birthday_furina_1795787867071.jpg"
)
OUT_DIR = WORK / "munch-assets/ki-furina"
TOOLS = WORK / "tools/android-build"
JDK = TOOLS / "jdk21"
SDK = TOOLS / "sdk"
BUILD_TOOLS = SDK / ("build-tools/37.0.0" if (SDK / "build-tools/37.0.0/aapt2").exists() else "build-tools/36.0.0")
ANDROID_JAR = SDK / "platforms/android-37.2/android.jar"
KEYDIR = WORK / "keys/lunaris-dolby"

MANIFEST_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.projectki.furina"
    android:versionCode="1"
    android:versionName="1.0">
    <uses-sdk android:minSdkVersion="34" android:targetSdkVersion="36" />
    <application
        android:label="Happy Birthday Furina"
        android:theme="@android:style/Theme.DeviceDefault.NoActionBar.Fullscreen">
        <activity
            android:name=".MainActivity"
            android:exported="true"
            android:screenOrientation="portrait" />
    </application>
</manifest>
"""

MAIN_ACTIVITY_JAVA = """package com.projectki.furina;

import android.app.Activity;
import android.os.Bundle;
import android.view.ViewGroup;
import android.widget.ImageView;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setDecorFitsSystemWindows(false);
        ImageView iv = new ImageView(this);
        iv.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        iv.setBackgroundColor(0xFF0A1428);
        iv.setScaleType(ImageView.ScaleType.FIT_CENTER);
        iv.setImageResource(R.drawable.furina_birthday);
        setContentView(iv);
    }
}
"""


def tool_env() -> dict[str, str]:
    e = os.environ.copy()
    e["JAVA_HOME"] = str(JDK)
    e["PATH"] = f"{JDK / 'bin'}:{e.get('PATH', '')}"
    return e


def load_signing() -> dict[str, str]:
    return dict(
        line.split("=", 1)
        for line in (KEYDIR / "signing.properties").read_text(encoding="utf-8").splitlines()
        if "=" in line
    )


def build_apk() -> Path:
    assert SRC_IMAGE.is_file(), f"Missing image: {SRC_IMAGE}"
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    res_dir = OUT_DIR / "res/drawable-nodpi"
    res_dir.mkdir(parents=True, exist_ok=True)
    java_dir = OUT_DIR / "src/com/projectki/furina"
    java_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(SRC_IMAGE, res_dir / "furina_birthday.jpg")
    (OUT_DIR / "AndroidManifest.xml").write_text(MANIFEST_XML, encoding="utf-8")
    (java_dir / "MainActivity.java").write_text(MAIN_ACTIVITY_JAVA, encoding="utf-8")

    out_apk = OUT_DIR / "KiFurina.apk"
    env = tool_env()
    s = load_signing()

    with tempfile.TemporaryDirectory(prefix="ki-furina-") as td:
        td_path = Path(td)
        res_zip = td_path / "res.zip"
        gen_src = td_path / "gen_src"
        classes_dir = td_path / "classes"
        dex_out = td_path / "dex_out"
        linked_apk = td_path / "linked.apk"
        merged_apk = td_path / "merged.apk"
        aligned_apk = td_path / "aligned.apk"
        gen_src.mkdir()
        classes_dir.mkdir()
        dex_out.mkdir()

        subprocess.run(
            [str(BUILD_TOOLS / "aapt2"), "compile", "--dir", str(OUT_DIR / "res"), "-o", str(res_zip)],
            check=True,
            env=env,
        )
        subprocess.run(
            [
                str(BUILD_TOOLS / "aapt2"), "link",
                "-I", str(ANDROID_JAR),
                "--manifest", str(OUT_DIR / "AndroidManifest.xml"),
                "--java", str(gen_src),
                "-o", str(linked_apk),
                str(res_zip),
            ],
            check=True,
            env=env,
        )
        java_files = [str(p) for p in gen_src.rglob("*.java")] + [str(java_dir / "MainActivity.java")]
        subprocess.run(
            [
                str(JDK / "bin/javac"),
                "--release", "17",
                "-cp", str(ANDROID_JAR),
                "-d", str(classes_dir),
                *java_files,
            ],
            check=True,
            env=env,
        )
        class_files = [str(p) for p in classes_dir.rglob("*.class")]
        subprocess.run(
            [
                str(BUILD_TOOLS / "d8"),
                "--min-api", "34",
                "--lib", str(ANDROID_JAR),
                "--output", str(dex_out),
                *class_files,
            ],
            check=True,
            env=env,
        )

        dex_bytes = (dex_out / "classes.dex").read_bytes()
        with zipfile.ZipFile(linked_apk, "r") as zin, zipfile.ZipFile(merged_apk, "w") as zout:
            for info in zin.infolist():
                data = zin.read(info.filename)
                ctype = zipfile.ZIP_STORED if info.filename == "resources.arsc" else info.compress_type
                ni = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                zout.writestr(ni, data, compress_type=ctype)
            zout.writestr(zipfile.ZipInfo("classes.dex"), dex_bytes, compress_type=zipfile.ZIP_STORED)

        subprocess.run(
            [str(BUILD_TOOLS / "zipalign"), "-f", "-p", "4", str(merged_apk), str(aligned_apk)],
            check=True,
            env=env,
        )
        subprocess.run(
            [
                str(BUILD_TOOLS / "apksigner"), "sign",
                "--ks", s["storeFile"],
                "--ks-pass", f"pass:{s['storePassword']}",
                "--ks-key-alias", s["keyAlias"],
                "--key-pass", f"pass:{s['keyPassword']}",
                "--out", str(out_apk),
                str(aligned_apk),
            ],
            check=True,
            env=env,
        )
        subprocess.run([str(BUILD_TOOLS / "apksigner"), "verify", "--verbose", str(out_apk)], check=True, env=env)

    print(f"Built & verified: {out_apk} ({out_apk.stat().st_size} bytes)")
    return out_apk


if __name__ == "__main__":
    build_apk()
