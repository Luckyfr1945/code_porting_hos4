#!/usr/bin/env python3
"""Build a product.img for the owner's own POCO F4 only (never for the release ZIP).

The release tree is "slim" (Gmail, Maps, Photos, YouTube, LinkToWindows, Chrome64 moved to
work/debloat-backup/), but the owner uses those apps and their phone still has them in
/product. This copies port/ROM/product to phone-variant/ROM/product, puts the six app
directories back, and builds + round-trip-verifies phone-variant/output/product.img with
the regular build_images.py / verify_images.py (path overrides via KI_* env vars).
The release tree, output/ and reports/ are not touched.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

WORK = Path(__file__).resolve().parents[1]
ROM = WORK / "port/ROM"
BACKUP = WORK / "debloat-backup/product"
PHONE = WORK / "phone-variant"
APPS = ("app/Gmail2", "app/Maps", "app/Photos", "app/YouTube", "app/Chrome64", "priv-app/LinkToWindows")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(8 << 20):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    tree = PHONE / "ROM"
    (tree / "product").mkdir(parents=True, exist_ok=True)
    cfg_link = tree / "config"
    if not cfg_link.is_symlink():
        cfg_link.symlink_to(ROM / "config")
    subprocess.run(["rsync", "-a", "--delete", f"{ROM}/product/", f"{tree}/product/"], check=True)
    for rel in APPS:
        assert (BACKUP / rel).is_dir(), rel
        assert not (ROM / "product" / rel).exists(), f"{rel} is back in the release tree?"
        subprocess.run(["rsync", "-a", f"{BACKUP}/{rel}/", f"{tree}/product/{rel}/"], check=True)
    env = dict(os.environ, KI_ROM_DIR=str(tree), KI_OUT_DIR=str(PHONE / "output"), KI_CFG_DIR=str(PHONE / "build_config"),
               KI_REPORTS_DIR=str(PHONE / "reports"), KI_VERIFY_DIR=str(PHONE / "verify"))
    for script in ("build_images.py", "verify_images.py"):
        subprocess.run([sys.executable, str(WORK / "scripts" / script), "product"], env=env, check=True)
    img = PHONE / "output/product.img"
    camera = tree / "product/priv-app/MiuiCamera/MiuiCamera.apk"
    report = {
        "purpose": "owner's phone only: release product + the six apps they use (do not ship)",
        "image": str(img.relative_to(WORK)), "bytes": img.stat().st_size, "sha256": sha256(img),
        "restored_apps": list(APPS),
        "camera_apk_sha256": sha256(camera),
        "roundtrip": json.loads((PHONE / "reports/image-roundtrip-verification.json").read_text())["product"],
    }
    (PHONE / "reports/phone-product.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
