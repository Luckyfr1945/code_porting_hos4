#!/usr/bin/env python3
"""
Silence the Unisoc-only MCF/UFW fallback log spam (2026-11-22).

services.jar (com.android.server.am.psc.OomAdjuster.updateAndTrimProcessLSP) asks
UltraFrameworkServiceFactory.getAppResCtlPolicySvc() for the Unisoc AppResCtlPolicyService on every trim pass.
On Snapdragon munch (and the HyperOS 4 global base) com.android.server.UltraFrameworkServiceFactoryImpl does not
exist, so it falls back to the AOSP empty-process limits -- the correct behaviour here -- but logs
  W OomAdjuster: MCF config get fail or close, restore aosp strategy
  D UltraFrameworkServiceFactory: can not get AppResCtlPolicyService before AMS create
each time (measured on the phone with the screen off: 326 lines / 20 s; 0 with these properties).

liblog drops messages below log.tag.<TAG> at write time (Slog included):
  log.tag.UltraFrameworkServiceFactory=I  (this tag only prints the line above)
  log.tag.OomAdjuster=E                   (also hides OomAdjuster's two rare W lines about thread priority
                                           failures; re-enable with: adb shell setprop log.tag.OomAdjuster V)
"""
from __future__ import annotations

import shutil
from pathlib import Path

WORK = Path("/home/kiki/port-rom/work")
ROM = WORK / "port/ROM"
BACKUP = WORK / "backups/ufw-log-noise-20261122"
REL = "system_ext/etc/build.prop"
PROPS = {"log.tag.UltraFrameworkServiceFactory": "I", "log.tag.OomAdjuster": "E"}
BEGIN = "# begin ufw-log-noise (Unisoc MCF/UFW fallback spam, see scripts/apply_ufw_log_noise_20261122.py)"
END = "# end ufw-log-noise"


def main() -> None:
    src, bak = ROM / REL, BACKUP / REL
    if not bak.exists():
        bak.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, bak)
    original = bak.read_text(encoding="utf-8")
    for key in PROPS:
        assert f"\n{key}=" not in "\n" + original, f"{key} already set in {REL}"
    block = "\n".join([BEGIN, *(f"{k}={v}" for k, v in PROPS.items()), END])
    src.write_text(original.rstrip("\n") + "\n\n" + block + "\n", encoding="utf-8")
    print(block)


if __name__ == "__main__":
    main()
