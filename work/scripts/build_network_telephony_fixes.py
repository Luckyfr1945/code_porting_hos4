#!/usr/bin/env python3
"""Build static RROs and sysconfig whitelist for munch network/telephony stability."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

WORK = Path("/home/kiki/port-rom/work")
ROM_PRODUCT = WORK / "port/ROM/product"
TOOLS = WORK / "tools/android-build"
JDK = TOOLS / "jdk21"
SDK = TOOLS / "sdk"
BUILD_TOOLS = SDK / ("build-tools/37.0.0" if (SDK / "build-tools/37.0.0/aapt2").exists() else "build-tools/36.0.0")
ANDROID_JAR = SDK / "platforms/android-37.2/android.jar"
KEYDIR = WORK / "keys/lunaris-dolby"

NS_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.projectki.networkstack.overlay"
    android:versionCode="1"
    android:versionName="1.0">
    <uses-sdk android:minSdkVersion="34" android:targetSdkVersion="36" />
    <overlay
        android:targetPackage="com.google.android.networkstack"
        android:targetName="NetworkStackConfig"
        android:isStatic="true"
        android:priority="1030" />
    <application android:hasCode="false" />
</manifest>
"""

NS_CONFIG_XML = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="config_captive_portal_http_url" translatable="false">http://connectivitycheck.gstatic.com/generate_204</string>
    <string name="config_captive_portal_https_url" translatable="false">https://connectivitycheck.gstatic.com/generate_204</string>
    <string-array name="config_captive_portal_http_urls" translatable="false">
        <item>http://connectivitycheck.gstatic.com/generate_204</item>
        <item>http://play.googleapis.com/generate_204</item>
    </string-array>
    <string-array name="config_captive_portal_https_urls" translatable="false">
        <item>https://connectivitycheck.gstatic.com/generate_204</item>
        <item>https://play.googleapis.com/generate_204</item>
        <item>https://www.google.com/generate_204</item>
    </string-array>
    <string-array name="config_captive_portal_fallback_urls" translatable="false">
        <item>http://play.googleapis.com/generate_204</item>
        <item>http://connectivitycheck.gstatic.com/generate_204</item>
    </string-array>
</resources>
"""

TEL_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.projectki.telephony.munch"
    android:versionCode="1"
    android:versionName="1.0">
    <uses-sdk android:minSdkVersion="34" android:targetSdkVersion="36" />
    <overlay
        android:targetPackage="com.miui.rom"
        android:isStatic="true"
        android:priority="1010" />
    <application android:hasCode="false" />
</manifest>
"""

MUNCH_DISABLED_BOOLS = (
    "config_is_dsda_supported",
    "config_is_dual_data_support",
    "config_is_license_dual_data_support",
    "config_is_txsdsda_nondds_vt_optimize_supported",
    "config_dual_nr_supported",
    "config_dual_sa_supported",
    "config_is_5ga_supported",
    "config_is_5ga_4cc_supported",
    "config_is_1024qam_supported",
    "config_is_nr_ca_supported",
    "config_5g_new_call_supported",
    "config_vonr_supported",
    "config_is_net_slicing_supported",
    "config_is_support_r16_5g",
    "config_is_r16_power_supported",
    "config_is_modemai_weak_signal_supported",
    "config_is_oos_reset_supported",
    "config_radio_stall_detect_enabled",
)

TEL_BOOLS_XML = (
    '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n'
    + "\n".join(f'    <bool name="{name}">false</bool>' for name in MUNCH_DISABLED_BOOLS)
    + "\n</resources>\n"
)

IWLAN_SYSCONFIG_XML = """<?xml version="1.0" encoding="utf-8"?>
<config>
    <allow-in-power-save package="vendor.qti.iwlan" />
</config>
"""


def load_signing_props() -> dict[str, str]:
    return dict(
        line.split("=", 1)
        for line in (KEYDIR / "signing.properties").read_text(encoding="utf-8").splitlines()
        if "=" in line
    )


def build_rro(
    name: str,
    manifest_xml: str,
    res_filename: str,
    res_xml: str,
    out_apk: Path,
    expected_resources: tuple[str, ...],
    env: dict[str, str],
    sign_props: dict[str, str],
) -> None:
    """Compile, link, zipalign, sign, and verify a resource-only static RRO APK."""
    with tempfile.TemporaryDirectory(prefix=f"ki-{name}-") as td:
        td_p = Path(td)
        res_dir = td_p / "res/values"
        res_dir.mkdir(parents=True)
        (res_dir / res_filename).write_text(res_xml, encoding="utf-8")
        manifest = td_p / "AndroidManifest.xml"
        manifest.write_text(manifest_xml, encoding="utf-8")

        res_zip = td_p / "res.zip"
        unsigned = td_p / "unsigned.apk"
        aligned = td_p / "aligned.apk"
        signed = td_p / "signed.apk"

        subprocess.run([str(BUILD_TOOLS / "aapt2"), "compile", "--dir", str(td_p / "res"), "-o", str(res_zip)], check=True, env=env)
        subprocess.run(
            [
                str(BUILD_TOOLS / "aapt2"),
                "link",
                "-o",
                str(unsigned),
                "-I",
                str(ANDROID_JAR),
                "--manifest",
                str(manifest),
                "--min-sdk-version",
                "34",
                "--target-sdk-version",
                "36",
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
                str(BUILD_TOOLS / "apksigner"),
                "sign",
                "--ks",
                sign_props["storeFile"],
                "--ks-pass",
                f"pass:{sign_props['storePassword']}",
                "--ks-key-alias",
                sign_props["keyAlias"],
                "--key-pass",
                f"pass:{sign_props['keyPassword']}",
                "--out",
                str(signed),
                str(aligned),
            ],
            check=True,
            env=env,
        )
        subprocess.run([str(BUILD_TOOLS / "apksigner"), "verify", str(signed)], check=True, env=env)
        dump = subprocess.check_output([str(BUILD_TOOLS / "aapt2"), "dump", "resources", str(signed)], text=True, env=env)
        for res_name in expected_resources:
            assert res_name in dump, f"Missing expected resource {res_name} in {out_apk}"

        out_apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(signed, out_apk)
        os.chmod(out_apk, 0o644)
        print(f"Installed RRO: {out_apk} ({out_apk.stat().st_size} bytes)")


def install_sysconfig(out_xml: Path) -> None:
    """Write and validate the IWlanService power-save whitelist sysconfig XML."""
    root = ET.fromstring(IWLAN_SYSCONFIG_XML)
    assert root.tag == "config"
    entries = root.findall("allow-in-power-save")
    assert len(entries) == 1 and entries[0].attrib.get("package") == "vendor.qti.iwlan"
    out_xml.parent.mkdir(parents=True, exist_ok=True)
    out_xml.write_text(IWLAN_SYSCONFIG_XML, encoding="utf-8")
    os.chmod(out_xml, 0o644)
    ET.fromstring(out_xml.read_text(encoding="utf-8"))
    print(f"Installed sysconfig: {out_xml} ({out_xml.stat().st_size} bytes)")


def main() -> None:
    env = os.environ.copy()
    env["JAVA_HOME"] = str(JDK)
    env["PATH"] = f"{JDK / 'bin'}:{env.get('PATH', '')}"
    sign_props = load_signing_props()

    build_rro(
        name="networkstack-rro",
        manifest_xml=NS_MANIFEST,
        res_filename="config.xml",
        res_xml=NS_CONFIG_XML,
        out_apk=ROM_PRODUCT / "overlay/KiNetworkStackOverlay.apk",
        expected_resources=(
            "config_captive_portal_http_url",
            "config_captive_portal_https_url",
            "config_captive_portal_http_urls",
            "config_captive_portal_https_urls",
            "config_captive_portal_fallback_urls",
        ),
        env=env,
        sign_props=sign_props,
    )
    build_rro(
        name="telephony-munch-rro",
        manifest_xml=TEL_MANIFEST,
        res_filename="bools.xml",
        res_xml=TEL_BOOLS_XML,
        out_apk=ROM_PRODUCT / "overlay/KiTelephonyMunchOverlay.apk",
        expected_resources=MUNCH_DISABLED_BOOLS,
        env=env,
        sign_props=sign_props,
    )
    install_sysconfig(ROM_PRODUCT / "etc/sysconfig/ki_telephony_powersave.xml")


if __name__ == "__main__":
    main()
