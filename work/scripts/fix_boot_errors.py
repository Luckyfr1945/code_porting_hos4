#!/usr/bin/env python3
"""Apply runtime-discovered bugfixes permanently into the unpacked ROM tree:
1. Remove unsupported vsock relay prop causing traced crash loop on 4.19 kernel.
2. Disable millet props & loc_sys_service AIDL GNSS polling incompatible with 4.19/HIDL vendor.
3. Add verified SELinux CIL allow/dontaudit rules to system_ext_sepolicy.cil.
"""

from pathlib import Path

ROM = Path("/home/kiki/port-rom/work/port/ROM")

CIL_BLOCK_START = "; BEGIN_KIPROJECT_LIVE_FIXES"
CIL_BLOCK_END = "; END_KIPROJECT_LIVE_FIXES"

CIL_RULES = """
; BEGIN_KIPROJECT_LIVE_FIXES
(allow hal_camera_default default_prop (file (read open getattr map)))
(allow cameraserver vendor_perf_service (service_manager (find)))
(allow system_server vendor_sysfs_devfreq (file (read open getattr)))
(allow system_server vendor_sysfs_usb_supply (file (read open getattr)))
(allow system_suspend sysfs (file (read open getattr)))
(allow vendor_qcc_app hyperos_cust_feature_resolve_service (service_manager (find)))
(allow vendor_wlc_app hyperos_cust_feature_resolve_service (service_manager (find)))
(allow adservices hyperos_cust_feature_resolve_service (service_manager (find)))
(allow vendor_hal_perf_default system_server (dir (search read open getattr)))
(dontaudit system_server default_android_service (service_manager (find)))
(dontaudit platform_app default_android_service (service_manager (find)))
(dontaudit platform_app_36 default_android_service (service_manager (find)))
(dontaudit priv_app_36 default_android_service (service_manager (find)))
(dontaudit system_app default_android_service (service_manager (find)))
(dontaudit artd vendor_default_prop (file (read open getattr map)))
(dontaudit profman vendor_default_prop (file (read open getattr map)))
(dontaudit vold vendor_persist_block_device (blk_file (getattr)))
(dontaudit vold vendor_spunvm_file (dir (read)))
; END_KIPROJECT_LIVE_FIXES
""".strip()


def update_prop_file(path: Path, updates: dict[str, str | None]) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    out = []
    seen = set()
    for line in lines:
        if "=" in line and not line.lstrip().startswith("#"):
            k, _ = line.split("=", 1)
            key = k.strip()
            if key in updates:
                seen.add(key)
                val = updates[key]
                if val is None:
                    out.append(f"# removed unsupported prop: {line}")
                else:
                    out.append(f"{key}={val}")
                continue
        out.append(line)
    for k, val in updates.items():
        if k not in seen and val is not None:
            out.append(f"{k}={val}")
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def main() -> None:
    update_prop_file(
        ROM / "product" / "etc" / "build.prop",
        {
            "traced.relay_producer_port": None,
            "persist.sys.powmillet.enable": "false",
            "ro.gps.loc_sys_service.skip": "1",
            "persist.sys.power.default.powermode": "middle",
            "ro.config.miui_otamonitor_enable": "false",
            "persist.sys.stability.mi_ric": "false",
        },
    )
    update_prop_file(
        ROM / "vendor" / "build.prop",
        {
            "persist.sys.powmillet.enable": "false",
            "persist.sys.brightmillet.enable": "false",
            "persist.sys.millet.handshake": "false",
            "persist.sys.millet.cgroup1": "false",
            "persist.sys.millet.newversion": "false",
        },
    )

    cil_path = ROM / "system_ext" / "etc" / "selinux" / "system_ext_sepolicy.cil"
    cil_text = cil_path.read_text(encoding="utf-8")
    if CIL_BLOCK_START in cil_text:
        pre, _, rest = cil_text.partition(CIL_BLOCK_START)
        _, _, post = rest.partition(CIL_BLOCK_END)
        cil_text = (pre.rstrip() + "\n" + post.lstrip()).strip() + "\n"
    cil_path.write_text(cil_text.rstrip() + "\n\n" + CIL_RULES + "\n", encoding="utf-8")
    print("[OK] Updated product/etc/build.prop, vendor/build.prop, system_ext_sepolicy.cil")


if __name__ == "__main__":
    main()
