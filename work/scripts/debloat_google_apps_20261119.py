#!/usr/bin/env python3
"""2026-11-19 slim ZIP: remove six Play-Store-installable preloads from the ROM tree.

Directories are moved (not deleted) to work/debloat-backup/<same path>, and the debloat report
(reports/debloat-light.json + recovery-package/DEBLOAT-LIGHT.json) is extended. Idempotent.
WebView/Trichrome stay (system dependency). Chrome was the only remaining browser.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

WORK = Path(__file__).resolve().parents[1]
ROM = WORK / "port" / "ROM"
BACKUP = WORK / "debloat-backup"
REPORTS = (WORK / "reports/debloat-light.json", WORK / "recovery-package/DEBLOAT-LIGHT.json")
REMOVE = {
    "product/app/Gmail2": "Gmail (bisa dipasang lagi dari Play Store)",
    "product/app/Maps": "Google Maps (bisa dipasang lagi dari Play Store)",
    "product/app/Photos": "Google Photos (bisa dipasang lagi dari Play Store)",
    "product/app/YouTube": "YouTube (bisa dipasang lagi dari Play Store)",
    "product/priv-app/LinkToWindows": "Link to Windows (bisa dipasang lagi dari Play Store)",
    "product/app/Chrome64": "Google Chrome (satu-satunya browser bawaan; pasang lagi dari Play Store)",
}


def tree_bytes(p: Path) -> int:
    return sum(f.stat().st_size for f in p.rglob("*") if f.is_file() and not f.is_symlink())


def main() -> None:
    report = json.loads(REPORTS[0].read_text(encoding="utf-8"))
    known = {e["directory"] for e in report["removed"]}
    for rel, label in REMOVE.items():
        src, dst = ROM / rel, BACKUP / rel
        if src.exists():
            assert not dst.exists(), f"backup already exists: {dst}"
            size = tree_bytes(src)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
            print(f"[OK] moved {rel} ({size / 1048576:.0f} MB)")
        else:
            assert dst.exists(), f"{rel} missing from both ROM and backup"
            size = tree_bytes(dst)
            print(f"[SKIP] {rel} already removed")
        if rel not in known:
            report["removed"].append({"directory": rel, "app": label, "bytes": size})
    report["uncompressed_bytes_removed"] = sum(e["bytes"] for e in report["removed"])
    report["retained"] = [r for r in report["retained"] if r != "Gmail/Maps/Photos/YouTube"]
    report["profile"] = "light + 2026-11-19 slim (Gmail, Maps, Photos, YouTube, Link to Windows, Chrome)"
    report["note"] = "No browser is preinstalled after removing Chrome; install one from Play Store."
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    for path in REPORTS:
        path.write_text(text, encoding="utf-8")
    print("removed total:", report["uncompressed_bytes_removed"], "bytes")


if __name__ == "__main__":
    main()
