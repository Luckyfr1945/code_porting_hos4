#!/usr/bin/env python3
"""2026-11-23: Fix YouTube / Facebook / Instagram feed scroll lag in HyperOS 4 port.

Root causes identified:
1. product/etc/build.prop: ro.surface_flinger.use_content_detection_for_refresh_rate=true
   Causes SurfaceFlinger to drop/ping-pong 120Hz <-> 60Hz <-> 90Hz whenever inline
   videos/Reels auto-play during feed scrolling in YouTube, Instagram, and Facebook.
   Set to false so scrolling stays locked at the selected refresh rate without mode-switch jank.
2. product/etc/build.prop: ro.vendor.perf.scroll_opt=false -> true
   Enables scroll boost optimization.
3. system_ext/etc/perf_pkgconfig.xml: add com.instagram.android (missing alongside
   com.google.android.youtube and com.facebook.katana).
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

WORK = Path(__file__).resolve().parents[1]
ROM = WORK / "port/ROM"
PRODUCT_PROP = ROM / "product/etc/build.prop"
PERF_PKG = ROM / "system_ext/etc/perf_pkgconfig.xml"
BACKUP = WORK / "backups/scroll-smoothness-20261123"
REPORT = WORK / "reports/scroll-smoothness-20261123.json"


def update_prop(path: Path, updates: dict[str, str]) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    changes = []
    seen = set()
    out = []
    for line in lines:
        s = line.strip()
        if "=" in s and not s.startswith("#"):
            k = s.split("=", 1)[0].strip()
            if k in updates:
                new_line = f"{k}={updates[k]}"
                if line != new_line:
                    changes.append(f"{line} -> {new_line}")
                out.append(new_line)
                seen.add(k)
                continue
        out.append(line)
    for k, v in updates.items():
        if k not in seen:
            out.append(f"{k}={v}")
            changes.append(f"added {k}={v}")
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return changes


def main() -> None:
    BACKUP.mkdir(parents=True, exist_ok=True)
    for src, bname in ((PRODUCT_PROP, "product_build.prop"), (PERF_PKG, "perf_pkgconfig.xml")):
        dst = BACKUP / bname
        if not dst.exists():
            shutil.copy2(src, dst)

    prop_changes = update_prop(
        PRODUCT_PROP,
        {
            "ro.surface_flinger.use_content_detection_for_refresh_rate": "false",
            "ro.vendor.perf.scroll_opt": "true",
        },
    )

    xml = PERF_PKG.read_text(encoding="utf-8")
    xml_changes = []
    if "<app>com.instagram.android</app>" not in xml:
        anchor = "    <app>com.facebook.katana</app>\n"
        assert anchor in xml, "anchor not found in perf_pkgconfig.xml"
        xml = xml.replace(anchor, anchor + "    <app>com.instagram.android</app>\n", 1)
        PERF_PKG.write_text(xml, encoding="utf-8")
        xml_changes.append("added <app>com.instagram.android</app>")

    report = {
        "product_prop_changes": prop_changes,
        "perf_pkgconfig_changes": xml_changes,
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
