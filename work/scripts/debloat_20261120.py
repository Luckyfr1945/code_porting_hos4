#!/usr/bin/env python3
"""Move 4 requested apps (MIServiceGlobal, MiuiMmsGlobal, DownloadProviderUi, MIUINotes) into work/debloat-backup."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

ROOT = Path("/home/kiki/port-rom/work")
ROM = ROOT / "port" / "ROM"
BACKUP = ROOT / "debloat-backup"
REPORTS_JSON = ROOT / "reports" / "debloat-light.json"
PKG_JSON = ROOT / "recovery-package" / "DEBLOAT-LIGHT.json"

TARGETS = [
    ("product/priv-app/MIServiceGlobal", "Layanan dan masukan / Services & feedback (com.miui.miservice)"),
    ("mi_ext/product/priv-app/MiuiMmsGlobal", "Messages / Pesan UI (com.android.mms; MmsService inti tetap dipertahankan)"),
    ("product/priv-app/DownloadProviderUi", "Unduhan / Downloads UI (com.android.providers.downloads.ui; DownloadProvider inti tetap dipertahankan)"),
    ("mi_ext/product/data-app/MIUINotes", "Catatan / Notes (com.miui.notes)"),
]


def dir_size(path: Path) -> int:
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def main() -> None:
    data = json.loads(REPORTS_JSON.read_text(encoding="utf-8"))
    existing = {item["directory"] for item in data.get("removed", [])}

    for rel, desc in TARGETS:
        src = ROM / rel
        dst = BACKUP / rel
        if src.exists():
            if dst.exists():
                raise FileExistsError(f"Both ROM and backup exist for {rel}")
            size = dir_size(src)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
            print(f"Moved {rel} -> debloat-backup ({size} bytes)")
        elif dst.exists():
            size = dir_size(dst)
            print(f"Already backed up: {rel} ({size} bytes)")
        else:
            raise FileNotFoundError(f"Neither ROM nor backup contains {rel}")

        if rel not in existing:
            data["removed"].append({"directory": rel, "app": desc, "bytes": size})
            existing.add(rel)

    data["profile"] = (
        "light + 2026-11-20 slim (Gmail, Maps, Photos, YouTube, Link to Windows, Chrome, "
        "MIServiceGlobal, MiuiMmsGlobal, DownloadProviderUi, MIUINotes)"
    )
    data["uncompressed_bytes_removed"] = sum(int(item["bytes"]) for item in data["removed"])
    retained = [r for r in data.get("retained", []) if r != "Phone/SMS/IMS"]
    if "Phone/MmsService/IMS" not in retained:
        retained.insert(5 if len(retained) >= 5 else len(retained), "Phone/MmsService/IMS")
    if "DownloadProvider (core download manager)" not in retained:
        retained.append("DownloadProvider (core download manager)")
    data["retained"] = retained
    data["note"] = (
        "No browser, Mi Messages UI, Downloads UI, Services & feedback, or Mi Notes is preinstalled; "
        "core DownloadProvider and MmsService stay intact. Reinstall alternatives from Play Store or restore from work/debloat-backup."
    )

    encoded = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    REPORTS_JSON.write_text(encoded, encoding="utf-8")
    PKG_JSON.write_text(encoded, encoding="utf-8")
    print(f"Total uncompressed bytes removed: {data['uncompressed_bytes_removed']} ({len(data['removed'])} dirs)")


if __name__ == "__main__":
    main()
