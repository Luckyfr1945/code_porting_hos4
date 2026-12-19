#!/usr/bin/env python3
"""Fix out-of-the-box VoLTE/ViLTE/VoWiFi CarrierConfig and CDMA MBN config for munch."""
from __future__ import annotations

import os
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

WORK = Path("/home/kiki/port-rom/work")
ROM = WORK / "port/ROM"
BACKUP = WORK / "backups/volte-munch-20261201"

VENDOR_DEVICE_XML = ROM / "mi_ext/product/etc/vendor_device.xml"
VENDOR_BUILD_PROP = ROM / "vendor/build.prop"

OLD_MBN_LINE = "persist.vendor.radio.mbn_cdma=/readonly/firmware/image/modem_pr/mcfg/configs/mcfg_sw/oem_sw_j11.txt"
NEW_MBN_LINE = "persist.vendor.radio.mbn_cdma=/readonly/firmware/image/modem_pr/mcfg/configs/mcfg_sw/oem_sw_l11r_global.txt"

VENDOR_DEVICE_CONTENT = (
    "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n"
    "<!-- Device CarrierConfig for munch (base HyperOS 4 CarrierStudioCarrierConfig omits munch) -->\n"
    "<carrier_config_list>\n"
    '<carrier_config include="globalization.xml" />\n'
    '<carrier_config include="default_v3.0.0.xml" />\n'
    "</carrier_config_list>\n"
)


def apply_vendor_device_xml() -> bool:
    ET.fromstring(VENDOR_DEVICE_CONTENT)
    assert (ROM / "mi_ext/product/etc/vendor_miui.xml").is_file(), "Missing mi_ext/product/etc/vendor_miui.xml"
    if VENDOR_DEVICE_XML.is_file() and VENDOR_DEVICE_XML.read_text(encoding="utf-8") == VENDOR_DEVICE_CONTENT:
        os.chmod(VENDOR_DEVICE_XML, 0o644)
        return False
    VENDOR_DEVICE_XML.parent.mkdir(parents=True, exist_ok=True)
    VENDOR_DEVICE_XML.write_text(VENDOR_DEVICE_CONTENT, encoding="utf-8")
    os.chmod(VENDOR_DEVICE_XML, 0o644)
    return True


def apply_vendor_mbn_prop() -> bool:
    assert VENDOR_BUILD_PROP.is_file(), f"Missing {VENDOR_BUILD_PROP}"
    raw = VENDOR_BUILD_PROP.read_text(encoding="utf-8")
    # Ensure persist.dbg.volte_avail_ovr stays commented out; enabling it triggers
    # MiuiPhoneUtils.isVolteRegionFeatureEnabled() and hides the VoLTE switch in region=ID.
    assert "\npersist.dbg.volte_avail_ovr=1" not in raw, "Unexpected uncommented persist.dbg.volte_avail_ovr=1"
    if NEW_MBN_LINE in raw and OLD_MBN_LINE not in raw:
        return False
    assert OLD_MBN_LINE in raw, f"Missing expected property line: {OLD_MBN_LINE}"
    bkp = BACKUP / "vendor/build.prop"
    if not bkp.exists():
        bkp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(VENDOR_BUILD_PROP, bkp)
    updated = raw.replace(OLD_MBN_LINE, NEW_MBN_LINE, 1)
    assert updated.count(NEW_MBN_LINE) == 1
    VENDOR_BUILD_PROP.write_text(updated, encoding="utf-8")
    return True


def main() -> None:
    BACKUP.mkdir(parents=True, exist_ok=True)
    c_xml = apply_vendor_device_xml()
    c_prop = apply_vendor_mbn_prop()
    print(f"[OK] vendor_device.xml changed={c_xml} path={VENDOR_DEVICE_XML}")
    print(f"[OK] vendor/build.prop mbn_cdma changed={c_prop} path={VENDOR_BUILD_PROP}")


if __name__ == "__main__":
    main()
