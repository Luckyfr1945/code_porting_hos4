#!/usr/bin/env python3
"""Generate vendor/etc/selinux/precompiled_sepolicy so init skips the ~8.6 s secilc run at boot.

init (Android 17, split policy) loads /vendor/etc/selinux/precompiled_sepolicy only when
  /system/etc/selinux/plat_sepolicy_and_mapping.sha256
  /system_ext/etc/selinux/system_ext_sepolicy_and_mapping.sha256
  /product/etc/selinux/product_sepolicy_and_mapping.sha256
equal (first line) the matching precompiled_sepolicy.<name>.sha256 files in /vendor/etc/selinux.
Otherwise it falls back to compiling the CIL files itself.

This script:
  * hashes every CIL input of each partition (policy + mapping + compat) and writes that hash to
    both the partition file and the vendor precompiled_sepolicy.*.sha256 file, so any later CIL
    change in system/system_ext/product makes init fall back to runtime compilation;
  * records a hash of ALL inputs (incl. vendor CIL, which init does not check) in
    precompiled_sepolicy.ki_inputs.sha256; scripts/check_policy.py refuses stale outputs;
  * compiles the policy ON THE PHONE with the ROM's own /system/bin/secilc and init's exact
    arguments/order (the inputs are pushed from the ROM tree), and cross-checks against a host
    libsepol build.

Usage: build_precompiled_sepolicy.py [--check]
"""
from __future__ import annotations

import ctypes as c
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

WORK = Path(__file__).resolve().parents[1]
ROM = WORK / "port" / "ROM"
SEL = {
    "plat": ROM / "system/system/etc/selinux",
    "system_ext": ROM / "system_ext/etc/selinux",
    "product": ROM / "product/etc/selinux",
    "vendor": ROM / "vendor/etc/selinux",
}
PART_SHA = {
    "plat": SEL["plat"] / "plat_sepolicy_and_mapping.sha256",
    "system_ext": SEL["system_ext"] / "system_ext_sepolicy_and_mapping.sha256",
    "product": SEL["product"] / "product_sepolicy_and_mapping.sha256",
}
PRECOMPILED = SEL["vendor"] / "precompiled_sepolicy"
INPUTS_SHA = SEL["vendor"] / "precompiled_sepolicy.ki_inputs.sha256"
BACKUP = WORK / "backups" / "boot-speed-20261119"
REPORT = WORK / "reports" / "precompiled-sepolicy.json"
DEVICE_DIR = "/data/local/tmp/kisepol"


def vendor_version() -> str:
    return (SEL["vendor"] / "plat_sepolicy_vers.txt").read_text().strip()


def inputs() -> dict[str, list[Path]]:
    """CIL inputs per partition, in the order init passes them to secilc."""
    v = vendor_version()
    groups = {
        "plat": [SEL["plat"] / "plat_sepolicy.cil", SEL["plat"] / f"mapping/{v}.cil",
                 SEL["plat"] / f"mapping/{v}.compat.cil"],
        "system_ext": [SEL["system_ext"] / "system_ext_sepolicy.cil", SEL["system_ext"] / f"mapping/{v}.cil",
                       SEL["system_ext"] / f"mapping/{v}.compat.cil"],
        "product": [SEL["product"] / "product_sepolicy.cil", SEL["product"] / f"mapping/{v}.cil"],
        "vendor": [SEL["vendor"] / "plat_pub_versioned.cil", SEL["vendor"] / "vendor_sepolicy.cil"],
    }
    groups = {k: [p for p in ps if p.exists()] for k, ps in groups.items()}
    assert groups["plat"][0].name == "plat_sepolicy.cil" and len(groups["plat"]) >= 2
    if (ROM / "odm/etc/selinux/odm_sepolicy.cil").exists():
        sys.exit("odm_sepolicy.cil present: extend inputs() before using precompiled policy")
    if (SEL["vendor"] / "genfs_labels_version.txt").exists():
        sys.exit("genfs_labels_version.txt present: init would add plat_sepolicy_genfs_*.cil")
    return groups


def digest(paths: list[Path]) -> str:
    h = hashlib.sha256()
    for p in paths:
        h.update(p.relative_to(ROM).as_posix().encode() + b"\0" + p.read_bytes())
    return h.hexdigest()


def expected_hashes() -> tuple[dict[str, str], str]:
    g = inputs()
    per = {k: digest(g[k]) for k in ("plat", "system_ext", "product")}
    allh = digest([p for k in ("plat", "system_ext", "product", "vendor") for p in g[k]])
    return per, allh


def first_line(p: Path) -> str:
    return p.read_text().splitlines()[0].strip() if p.exists() else ""


def check() -> list[str]:
    """Return a list of problems; empty when outputs are in sync (or no precompiled policy)."""
    if not PRECOMPILED.exists():
        return []
    per, allh = expected_hashes()
    errs = []
    for k, h in per.items():
        if first_line(PART_SHA[k]) != h:
            errs.append(f"{PART_SHA[k].relative_to(ROM)} != content hash")
        pre = SEL["vendor"] / f"precompiled_sepolicy.{PART_SHA[k].name}"
        if first_line(pre) != h:
            errs.append(f"{pre.relative_to(ROM)} != content hash")
    if first_line(INPUTS_SHA) != allh:
        errs.append("vendor CIL or other inputs changed since precompiled_sepolicy was built")
    return errs


def secilc_args(order: list[str], version: str, out: str, null: str) -> list[str]:
    # Mirrors init: plat, flags, -c, plat mapping, -o, -f, then the remaining files in order.
    return [order[0], "-m", "-M", "true", "-G", "-N", "-c", version, order[1], "-o", out, "-f", null, *order[2:]]


def compile_on_device(order: list[Path]) -> tuple[bytes, int]:
    version = subprocess.run(["adb", "shell", "cat", "/sys/fs/selinux/policyvers"], check=True,
                             capture_output=True, text=True).stdout.strip()
    assert version.isdigit(), version
    subprocess.run(["adb", "shell", f"su -c 'rm -rf {DEVICE_DIR}' && mkdir -p {DEVICE_DIR}"], check=True)
    remote = []
    for i, p in enumerate(order):
        r = f"{DEVICE_DIR}/{i:02d}_{p.name}"
        subprocess.run(["adb", "push", str(p), r], check=True, capture_output=True)
        remote.append(r)
    args = secilc_args(remote, version, f"{DEVICE_DIR}/out", "/dev/null")
    cmd = "/system/bin/secilc " + " ".join(args) + f" && chmod 0644 {DEVICE_DIR}/out"
    res = subprocess.run(["adb", "shell", f"su -c '{cmd}'"], capture_output=True, text=True)
    if res.returncode:
        sys.exit(f"device secilc failed:\n{res.stdout}\n{res.stderr}")
    with tempfile.TemporaryDirectory() as td:
        local = Path(td) / "out"
        subprocess.run(["adb", "pull", f"{DEVICE_DIR}/out", str(local)], check=True, capture_output=True)
        data = local.read_bytes()
    subprocess.run(["adb", "shell", f"su -c 'rm -rf {DEVICE_DIR}'"], check=True)
    return data, int(version)


def compile_on_host(order: list[Path], version: int) -> bytes:
    lib = c.CDLL("/usr/lib64/libsepol.so.2")
    ptr = c.c_void_p
    db, pdb = ptr(), ptr()
    lib.cil_db_init(c.byref(db))
    try:
        for name, val in [("cil_set_mls", 1), ("cil_set_multiple_decls", 1), ("cil_set_disable_neverallow", 1),
                          ("cil_set_policy_version", version), ("cil_set_attrs_expand_generated", 1)]:
            f = getattr(lib, name)
            f.argtypes = [ptr, c.c_int]
            f(db, val)
        lib.cil_add_file.argtypes = [ptr, c.c_char_p, c.c_char_p, c.c_size_t]
        for p in order:
            b = p.read_bytes()
            assert lib.cil_add_file(db, str(p).encode(), b, len(b)) == 0, p
        lib.cil_compile.argtypes = [ptr]
        assert lib.cil_compile(db) == 0
        lib.cil_build_policydb.argtypes = [ptr, c.POINTER(ptr)]
        assert lib.cil_build_policydb(db, c.byref(pdb)) == 0
        buf, size = c.c_void_p(), c.c_size_t()
        lib.sepol_policydb_to_image.argtypes = [ptr, ptr, c.POINTER(c.c_void_p), c.POINTER(c.c_size_t)]
        assert lib.sepol_policydb_to_image(None, pdb, c.byref(buf), c.byref(size)) == 0
        data = c.string_at(buf, size.value)
        c.CDLL(None).free(buf)
        return data
    finally:
        if pdb:
            lib.sepol_policydb_free.argtypes = [ptr]
            lib.sepol_policydb_free(pdb)
        lib.cil_db_destroy.argtypes = [c.POINTER(ptr)]
        lib.cil_db_destroy(c.byref(db))


def backup(p: Path) -> None:
    dst = BACKUP / p.relative_to(ROM)
    if p.exists() and not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dst)


def main() -> None:
    if "--check" in sys.argv:
        errs = check()
        print("precompiled_sepolicy in sync" if not errs else "\n".join(errs))
        sys.exit(1 if errs else 0)

    g = inputs()
    order = [p for k in ("plat", "system_ext", "product", "vendor") for p in g[k]]
    per, allh = expected_hashes()
    device_bin, version = compile_on_device(order)
    host_bin = compile_on_host(order, version)
    same = device_bin == host_bin

    for p in (*PART_SHA.values(), PRECOMPILED):
        backup(p)
    for k, h in per.items():
        PART_SHA[k].write_text(h + "\n")
        (SEL["vendor"] / f"precompiled_sepolicy.{PART_SHA[k].name}").write_text(h + "\n")
    PRECOMPILED.write_bytes(device_bin)
    INPUTS_SHA.write_text(allh + "\n")
    assert not check()

    report = {
        "policy_version": version,
        "inputs_in_init_order": [p.relative_to(ROM).as_posix() for p in order],
        "partition_hashes": per,
        "all_inputs_hash": allh,
        "precompiled_bytes": len(device_bin),
        "precompiled_sha256": hashlib.sha256(device_bin).hexdigest(),
        "compiled_with": "device /system/bin/secilc (init arguments)",
        "host_libsepol_byte_identical": same,
        "host_bytes": len(host_bin),
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
