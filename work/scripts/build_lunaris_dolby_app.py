#!/usr/bin/env python3
"""
Build LunarisDolby.apk and XiaomiDolbyResCommon.apk from work/munch-assets/lunaris-dolby (vendor_lunaris_dolby,
pinned commit in SOURCE.txt) without an AOSP tree.

Toolchain (all local, under work/tools/android-build): Temurin JDK 21, Android SDK (platforms/android-37.2 whose
android.jar has the HOS4 port's own android.media.audiofx.AudioEffect classes merged in, see HIDDEN_API_PATCH.txt
there; build-tools 37.0.0), Gradle 9.9.2 with AGP 9.5.2 + Kotlin/Compose 2.4.21.

- LunarisDolby: Android.bp android_app (platform_apis, privileged, system_ext, sharedUserId=android.uid.system).
  Built as a Gradle app module whose sources/resources point at the vendored tree; the manifest is copied without
  the package= attribute (AGP takes the namespace from the build file) and with android:usesNonSdkApi="true"
  added, as Soong's manifest_fixer does for platform_apis apps. R8 shrinking is on (AOSP android_app
  default) with the app's own classes kept. Signed with work/keys/lunaris-dolby (the platform certificate of this
  port is Xiaomi's, so sharedUserId=android.uid.system relies on the ROM's built-in CorePatch).
- XiaomiDolbyResCommon: Android.bp runtime_resource_overlay -> aapt2 compile/link (hasCode=false), zipalign,
  apksigner with the same key, like Soong builds RROs.

Output: work/munch-assets/lunaris-dolby-build/{LunarisDolby.apk,XiaomiDolbyResCommon.apk,BUILD-INFO.json}
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

WORK = Path("/home/kiki/port-rom/work")
SRC = WORK / "munch-assets/lunaris-dolby"
OUT = WORK / "munch-assets/lunaris-dolby-build"
TOOLS = WORK / "tools/android-build"
JDK = TOOLS / "jdk21"
SDK = TOOLS / "sdk"
GRADLE = TOOLS / "gradle-9.9.2/bin/gradle"
BUILD_TOOLS = SDK / "build-tools/37.0.0"
PLATFORM = SDK / "platforms/android-37.2"
ANDROID_JAR = PLATFORM / "android.jar"
PROJECT = TOOLS / "lunaris-app"
KEYDIR = WORK / "keys/lunaris-dolby"
DEX2JAR = TOOLS / "dex-tools/d2j-dex2jar.sh"
FRAMEWORK_JAR = WORK / "port/ROM/system/system/framework/framework.jar"
# Framework classes whose @hide/@SystemApi members LunarisDolby uses (platform_apis: true)
HIDDEN_CLASSES = [
    "android/media/audiofx/AudioEffect",       # AudioEffect(UUID,UUID,int,int), EFFECT_TYPE_NULL, set/getParameter
    "android/media/AudioManager",              # getDevicesForAttributes(AudioAttributes)
    "android/media/AudioDeviceAttributes",     # return type of getDevicesForAttributes (type, address)
    "android/media/AudioPlaybackConfiguration",  # isActive()
    "android/os/VibrationEffect",              # EFFECT_TEXTURE_TICK
]

VERSIONS = {
    # One coherent mid-2025 set (AOSP 16 era): the source uses the Material3 1.4.0-alpha Expressive API shapes
    # (ToggleButtonDefaults.toggleButtonColors/shapes, menuAnchor()), which the 1.4.0/1.5.0 stables dropped.
    "agp": "9.5.2",
    "kotlin": "2.4.21",
    "compose": "1.9.5",
    "material3": "1.4.0-alpha18",
    "icons_extended": "1.7.8",
    "activity": "1.11.0",
    "lifecycle": "2.9.4",
    "navigation": "2.9.8",
    "material": "1.12.0",
    "coroutines": "1.10.2",
}


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def signing() -> dict:
    props = dict(line.split("=", 1) for line in (KEYDIR / "signing.properties").read_text().splitlines() if "=" in line)
    return props


def ensure_hidden_api_jar() -> str:
    """Merge the port's own framework classes (with @hide members) into the SDK android.jar (platform_apis)."""
    marker = PLATFORM / "HIDDEN_API_PATCH.txt"
    fw_sha = sha256(FRAMEWORK_JAR)
    if marker.exists() and f"framework.jar sha256={fw_sha}" in marker.read_text():
        return fw_sha
    orig = PLATFORM / "android.jar.orig"
    if not orig.exists():
        shutil.copy2(ANDROID_JAR, orig)
    shutil.copy2(orig, ANDROID_JAR)
    with tempfile.TemporaryDirectory(prefix="hidden-api-") as tmp:
        tmp = Path(tmp)
        classes = tmp / "classes"
        merged = []
        with zipfile.ZipFile(FRAMEWORK_JAR) as fz:
            dexes = [n for n in fz.namelist() if re.fullmatch(r"classes\d*\.dex", n)]
            for dex in dexes:
                raw = fz.read(dex)
                wanted = [c for c in HIDDEN_CLASSES if f"L{c};".encode() in raw]
                if not wanted:
                    continue
                (tmp / dex).write_bytes(raw)
                subprocess.run([str(DEX2JAR), "-f", "-o", str(tmp / f"{dex}.jar"), str(tmp / dex)], check=True,
                               env=env(), capture_output=True)
                with zipfile.ZipFile(tmp / f"{dex}.jar") as z:
                    names = [n for n in z.namelist() for c in wanted
                             if n == f"{c}.class" or (n.startswith(f"{c}$") and n.endswith(".class"))]
                    z.extractall(classes, names)
                    merged += names
        for c in HIDDEN_CLASSES:
            assert f"{c}.class" in merged, f"{c} not found in framework.jar"
        merged = sorted(set(merged))
        subprocess.run([str(JDK / "bin/jar"), "uf", str(ANDROID_JAR), *merged], cwd=classes, check=True)
    marker.write_text(
        f"android.jar patched: {', '.join(HIDDEN_CLASSES)} (+ inner classes) replaced with the HOS4 port "
        f"framework.jar versions (dex2jar) to expose the @hide/@SystemApi members LunarisDolby uses "
        f"(platform_apis: true).\n"
        f"framework.jar sha256={fw_sha}\noriginal: android.jar.orig\n")
    return fw_sha


def env() -> dict:
    e = dict(os.environ)
    e.update(JAVA_HOME=str(JDK), ANDROID_HOME=str(SDK), ANDROID_SDK_ROOT=str(SDK),
             GRADLE_USER_HOME=str(TOOLS / "gradle-home"), PATH=f"{JDK}/bin:{e['PATH']}")
    return e


def write_project() -> None:
    app = SRC / "LunarisDolby"
    v = VERSIONS
    (PROJECT / "app/src/main").mkdir(parents=True, exist_ok=True)
    (PROJECT / "settings.gradle.kts").write_text(f"""pluginManagement {{
    repositories {{ google(); mavenCentral(); gradlePluginPortal() }}
}}
dependencyResolutionManagement {{
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {{ google(); mavenCentral() }}
}}
rootProject.name = "LunarisDolbyBuild"
include(":app")
""")
    (PROJECT / "build.gradle.kts").write_text(f"""plugins {{
    id("com.android.application") version "{v['agp']}" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "{v['kotlin']}" apply false
}}
""")
    (PROJECT / "gradle.properties").write_text(
        "org.gradle.jvmargs=-Xmx4g -Dfile.encoding=UTF-8\nandroid.useAndroidX=true\n"
        "org.gradle.configuration-cache=false\n")
    s = signing()
    (PROJECT / "app/build.gradle.kts").write_text(f"""plugins {{
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}}

android {{
    namespace = "org.lunaris.dolby"
    compileSdk = 37
    compileSdkMinor = 2
    defaultConfig {{
        applicationId = "org.lunaris.dolby"
        minSdk = 34
        targetSdk = 36
        versionCode = 3
        versionName = "lunaris-{(SRC / 'SOURCE.txt').read_text().split('commit=')[1][:7]}-kiproject"
    }}
    signingConfigs {{
        create("ki") {{
            storeFile = file("{s['storeFile']}")
            storePassword = "{s['storePassword']}"
            keyAlias = "{s['keyAlias']}"
            keyPassword = "{s['keyPassword']}"
        }}
    }}
    buildTypes {{
        getByName("release") {{
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.getByName("ki")
        }}
    }}
    sourceSets {{
        getByName("main") {{
            manifest.srcFile("src/main/AndroidManifest.xml")
            kotlin.srcDir("{app}/src")
            res.srcDir("{app}/res")
        }}
    }}
    buildFeatures {{ compose = true }}
    compileOptions {{
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }}
    lint {{ checkReleaseBuilds = false; abortOnError = false }}
    packaging {{ resources {{ excludes += "/META-INF/{{AL2.0,LGPL2.1}}" }} }}
}}

dependencies {{
    implementation("androidx.activity:activity-compose:{v['activity']}")
    implementation("androidx.compose.animation:animation:{v['compose']}")
    implementation("androidx.compose.foundation:foundation:{v['compose']}")
    implementation("androidx.compose.material3:material3") {{ version {{ strictly("{v['material3']}") }} }}
    implementation("androidx.compose.material:material-icons-extended:{v['icons_extended']}")
    implementation("androidx.compose.runtime:runtime:{v['compose']}")
    implementation("androidx.compose.ui:ui:{v['compose']}")
    implementation("androidx.compose.ui:ui-tooling-preview:{v['compose']}")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:{v['lifecycle']}")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:{v['lifecycle']}")
    implementation("androidx.navigation:navigation-compose:{v['navigation']}")
    implementation("com.google.android.material:material:{v['material']}")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:{v['coroutines']}")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:{v['coroutines']}")
}}
""")
    (PROJECT / "app/proguard-rules.pro").write_text(
        "-keep class org.lunaris.dolby.** { *; }\n-dontwarn android.**\n-dontwarn com.android.**\n")
    manifest = (app / "AndroidManifest.xml").read_text(encoding="utf-8")
    manifest, n = re.subn(r'\s+package="org\.lunaris\.dolby"', "", manifest, count=1)
    assert n == 1
    # Soong's manifest_fixer adds usesNonSdkApi="true" to apps built with platform APIs (no sdk_version);
    # without it a system app not signed with the platform key is denied the @hide AudioEffect members.
    manifest, n = re.subn(r"<application\b", '<application\n        android:usesNonSdkApi="true"', manifest, count=1)
    assert n == 1
    (PROJECT / "app/src/main/AndroidManifest.xml").write_text(manifest, encoding="utf-8")


def build_app() -> Path:
    write_project()
    proc = subprocess.run([str(GRADLE), "--no-daemon", "-p", str(PROJECT), ":app:assembleRelease", "--stacktrace"],
                          env=env(), capture_output=True, text=True, timeout=3600)
    (OUT / "gradle-build.log").write_text(proc.stdout + "\n" + proc.stderr)
    if proc.returncode != 0:
        tail = "\n".join((proc.stdout + proc.stderr).splitlines()[-60:])
        raise SystemExit(f"gradle failed (log: {OUT / 'gradle-build.log'})\n{tail}")
    apk = PROJECT / "app/build/outputs/apk/release/app-release.apk"
    assert apk.is_file(), apk
    dst = OUT / "LunarisDolby.apk"
    shutil.copyfile(apk, dst)
    return dst


def build_overlay() -> Path:
    src = SRC / "overlay/XiaomiDolbyResCommon"
    s = signing()
    with tempfile.TemporaryDirectory(prefix="dolby-rro-") as tmp:
        tmp = Path(tmp)
        manifest = (src / "AndroidManifest.xml").read_text(encoding="utf-8")
        manifest = manifest.replace("</manifest>", '    <application android:hasCode="false" />\n</manifest>')
        (tmp / "AndroidManifest.xml").write_text(manifest, encoding="utf-8")
        subprocess.run([str(BUILD_TOOLS / "aapt2"), "compile", "--dir", str(src / "res"), "-o", str(tmp / "res.zip")],
                       check=True)
        subprocess.run([str(BUILD_TOOLS / "aapt2"), "link", "-o", str(tmp / "unsigned.apk"), "-I", str(ANDROID_JAR),
                        "--manifest", str(tmp / "AndroidManifest.xml"), "--min-sdk-version", "34",
                        "--target-sdk-version", "36", "--no-resource-deduping", "--no-resource-removal",
                        str(tmp / "res.zip")], check=True)
        subprocess.run([str(BUILD_TOOLS / "zipalign"), "-f", "-p", "4", str(tmp / "unsigned.apk"),
                        str(tmp / "aligned.apk")], check=True)
        dst = OUT / "XiaomiDolbyResCommon.apk"
        subprocess.run([str(BUILD_TOOLS / "apksigner"), "sign", "--ks", s["storeFile"], "--ks-pass",
                        f"pass:{s['storePassword']}", "--ks-key-alias", s["keyAlias"], "--key-pass",
                        f"pass:{s['keyPassword']}", "--out", str(dst), str(tmp / "aligned.apk")],
                       check=True, env=env())
    return dst


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    fw_sha = ensure_hidden_api_jar()
    app = build_app()
    rro = build_overlay()
    for apk in (app, rro):
        subprocess.run([str(BUILD_TOOLS / "apksigner"), "verify", str(apk)], check=True, env=env())
    info = {
        "source": (SRC / "SOURCE.txt").read_text().strip().splitlines(),
        "versions": VERSIONS,
        "compile_sdk": "android-37.2 + hidden AudioEffect from framework.jar sha256=" + fw_sha,
        "LunarisDolby.apk": {"sha256": sha256(app), "size": app.stat().st_size},
        "XiaomiDolbyResCommon.apk": {"sha256": sha256(rro), "size": rro.stat().st_size},
    }
    (OUT / "BUILD-INFO.json").write_text(json.dumps(info, indent=2) + "\n")
    print(json.dumps(info, indent=2))


if __name__ == "__main__":
    main()
