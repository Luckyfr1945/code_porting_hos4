#!/usr/bin/env python3
"""
Backend patcher for Malicious Settings (Project Ki):
1. Adds exact property_contexts for persist.sys.ki.{nosec,photos,notimer,spoofbl}.
2. Injects ServerHooks (services.jar/classes5.dex) + hooks SettingsObserver & MediaProjection.
3. Patches MIUI FLAG_SECURE guards in miui-services.jar dynamically via isSecureLocked().
4. Injects KiHooks (framework.jar/classes7.dex) + hooks SurfaceControl, Instrumentation,
   ApplicationPackageManager, SystemProperties, Handler, CountDownTimer, and Build.
5. Cleans stale prebuilt ART boot/oat/prof/fs-verity files so odrefresh rebuilds cleanly.
"""
from __future__ import annotations

import shutil
import struct
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dex_mutator as dm  # noqa: E402

ROM = Path("/home/kiki/port-rom/work/port/ROM")
BACKUP_DIR = Path("/home/kiki/port-rom/work/port/backups/malicious_pre")

FRAMEWORK_JAR = ROM / "system/system/framework/framework.jar"
SERVICES_JAR = ROM / "system/system/framework/services.jar"
MIUI_SERVICES_JAR = ROM / "system_ext/framework/miui-services.jar"
PROP_CONTEXTS = ROM / "product/etc/selinux/product_property_contexts"

KI_PROPS = [
    ("persist.sys.ki.nosec", "u:object_r:exported_system_prop:s0 exact string"),
    ("persist.sys.ki.photos", "u:object_r:exported_system_prop:s0 exact string"),
    ("persist.sys.ki.notimer", "u:object_r:exported_system_prop:s0 exact string"),
    ("persist.sys.ki.spoofbl", "u:object_r:exported_system_prop:s0 exact string"),
    ("persist.sys.ki.hidedev", "u:object_r:exported_system_prop:s0 exact string"),
    ("persist.sys.ki.callrec", "u:object_r:exported_system_prop:s0 exact string"),
    ("persist.sys.ki.volsteps", "u:object_r:exported_system_prop:s0 exact string"),
]
# Fine Volume Steps (#7): ro.config.*_vol_steps forced when enabled. Edit values freely.
VOL_STEPS = [
    ("ro.config.media_vol_steps", "200"),
    ("ro.config.system_vol_steps", "30"),
    ("ro.config.alarm_vol_steps", "30"),
    ("ro.config.vc_call_vol_steps", "20"),
]


def ensure_backups() -> None:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    for src, name in [
        (FRAMEWORK_JAR, "framework.jar"),
        (SERVICES_JAR, "services.jar"),
        (MIUI_SERVICES_JAR, "miui-services.jar"),
        (PROP_CONTEXTS, "product_property_contexts"),
    ]:
        dst = BACKUP_DIR / name
        if not dst.exists():
            shutil.copy2(src, dst)


def rewrite_jar(src_jar: Path, dst_jar: Path, dex_overrides: dict[str, bytes]) -> None:
    """Copy src_jar -> dst_jar replacing/adding DEX files as ZIP_STORED."""
    tmp = dst_jar.with_suffix(".jar.tmp")
    written = set()
    with zipfile.ZipFile(src_jar, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for info in zin.infolist():
            if info.filename in dex_overrides:
                zinfo = zipfile.ZipInfo(info.filename, date_time=(2009, 1, 1, 0, 0, 0))
                zinfo.compress_type = zipfile.ZIP_STORED
                zinfo.external_attr = info.external_attr
                zout.writestr(zinfo, dex_overrides[info.filename], compress_type=zipfile.ZIP_STORED)
                written.add(info.filename)
            else:
                zout.writestr(info, zin.read(info.filename), compress_type=info.compress_type)
        for name, data in dex_overrides.items():
            if name not in written:
                zinfo = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
                zinfo.compress_type = zipfile.ZIP_STORED
                zout.writestr(zinfo, data, compress_type=zipfile.ZIP_STORED)
    tmp.replace(dst_jar)


# ---------------------------------------------------------------------------
# 1. SELinux property_contexts
# ---------------------------------------------------------------------------

def patch_property_contexts(from_backup: bool = True) -> None:
    src = (BACKUP_DIR / "product_property_contexts") if from_backup else PROP_CONTEXTS
    lines = src.read_text().splitlines()
    wanted = {k for k, _ in KI_PROPS}
    kept = [
        line for line in lines
        if not (line.strip() and not line.lstrip().startswith("#")
                and line.split()[0].startswith("persist.sys.ki.")
                and line.split()[0] not in wanted)
    ]
    existing = {line.split()[0] for line in kept if line.strip() and not line.lstrip().startswith("#")}
    added = []
    for k, ctx in KI_PROPS:
        if k not in existing:
            added.append(f"{k:<44}{ctx}")
    text = "\n".join(kept).rstrip("\n") + "\n" + ("\n".join(added) + "\n" if added else "")
    PROP_CONTEXTS.write_text(text)
    print(f"Updated {PROP_CONTEXTS.name}: {len(KI_PROPS)} KI_PROPS rules ({len(added)} added)")


# ---------------------------------------------------------------------------
# 2. Build classes5.dex (Lcom/projectki/ServerHooks;) & patch services.jar
# ---------------------------------------------------------------------------

def build_server_hooks_dex() -> bytes:
    db = dm.DexBuilder()
    cls = "Lcom/projectki/ServerHooks;"
    methods = []

    # <init>()V
    a_init = dm.Asm(db)
    a_init.invoke_direct([0], "Ljava/lang/Object;", "<init>", "V", ())
    a_init.return_void()
    methods.append({"name": "<init>", "ret": "V", "params": (), "acc": 0x10001, "static": False, "regs": 1, "outs": 1, "emit": a_init.assemble})

    # syncOne(Z, ContentResolver, String sKey, String pKey)V -> regs=8, ins=4 (v4=Z, v5=cr, v6=sKey, v7=pKey), outs=4
    a1 = dm.Asm(db)
    a1.const_4(0, 0)
    a1.label("try_s")
    a1.if_eqz(4, "try_global")
    a1.const_4(1, 0)
    a1.const_4(2, 0)
    a1.invoke_static([5, 6, 1, 2], "Landroid/provider/Settings$Secure;", "getIntForUser", "I", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I", "I"))
    a1.move_result(0)
    a1.goto("try_e")
    a1.label("try_global")
    a1.const_4(1, 0)
    a1.invoke_static([5, 6, 1], "Landroid/provider/Settings$Global;", "getInt", "I", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I"))
    a1.move_result(0)
    a1.label("try_e")
    a1.goto("after_catch")
    a1.label("catch_all")
    a1.move_exception(1)
    a1.label("after_catch")
    a1.if_eqz(0, "is_zero")
    a1.const_str(0, "1")
    a1.goto("got_tgt")
    a1.label("is_zero")
    a1.const_str(0, "0")
    a1.label("got_tgt")
    a1.const_str(1, "0")
    a1.invoke_static([7, 1], "Landroid/os/SystemProperties;", "get", "Ljava/lang/String;", ("Ljava/lang/String;", "Ljava/lang/String;"))
    a1.move_result_obj(1)
    a1.invoke_virtual([0, 1], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
    a1.move_result(1)
    a1.if_nez(1, "done")
    a1.invoke_static([7, 0], "Landroid/os/SystemProperties;", "set", "V", ("Ljava/lang/String;", "Ljava/lang/String;"))
    a1.label("done")
    a1.return_void()
    a1.try_catch("try_s", "try_e", catch_all="catch_all")
    methods.append({"name": "syncOne", "ret": "V", "params": ("Z", "Landroid/content/ContentResolver;", "Ljava/lang/String;", "Ljava/lang/String;"), "acc": 0xA, "static": True, "regs": 8, "outs": 4, "emit": a1.assemble})

    # syncAll(Context)V -> regs=5, ins=1 (v4=ctx), outs=4
    a2 = dm.Asm(db)
    a2.if_eqz(4, "done")
    a2.invoke_virtual([4], "Landroid/content/Context;", "getContentResolver", "Landroid/content/ContentResolver;", ())
    a2.move_result_obj(0)
    a2.if_eqz(0, "done")
    for is_sec, sk, pk in [
        (1, "disable_secure_windowx", "persist.sys.ki.nosec"),
        (0, "ki_photos_spoof", "persist.sys.ki.photos"),
        (0, "ki_bypass_risk_timer", "persist.sys.ki.notimer"),
        (0, "ki_spoof_bootloader", "persist.sys.ki.spoofbl"),
        (0, "ki_hide_dev", "persist.sys.ki.hidedev"),
        (0, "ki_call_rec", "persist.sys.ki.callrec"),
        (0, "ki_vol_steps", "persist.sys.ki.volsteps"),
    ]:
        a2.const_4(1, is_sec)
        a2.const_str(2, sk)
        a2.const_str(3, pk)
        a2.invoke_static([1, 0, 2, 3], cls, "syncOne", "V", ("Z", "Landroid/content/ContentResolver;", "Ljava/lang/String;", "Ljava/lang/String;"))
    a2.label("done")
    a2.return_void()
    methods.append({"name": "syncAll", "ret": "V", "params": ("Landroid/content/Context;",), "acc": 0x9, "static": True, "regs": 5, "outs": 4, "emit": a2.assemble})

    # onInitObserver(Context, ContentObserver)V -> regs=6, ins=2 (v4=ctx, v5=obs), outs=5
    a3 = dm.Asm(db)
    a3.if_eqz(4, "done")
    a3.if_eqz(5, "done")
    a3.invoke_virtual([4], "Landroid/content/Context;", "getContentResolver", "Landroid/content/ContentResolver;", ())
    a3.move_result_obj(0)
    a3.if_eqz(0, "done")
    a3.label("try_s")
    a3.const_4(2, 0)
    a3.const_4(3, -1)
    for sk in ("ki_photos_spoof", "ki_bypass_risk_timer", "ki_spoof_bootloader",
               "ki_hide_dev", "ki_call_rec", "ki_vol_steps"):
        a3.const_str(1, sk)
        a3.invoke_static([1], "Landroid/provider/Settings$Global;", "getUriFor", "Landroid/net/Uri;", ("Ljava/lang/String;",))
        a3.move_result_obj(1)
        a3.invoke_virtual([0, 1, 2, 5, 3], "Landroid/content/ContentResolver;", "registerContentObserver", "V", ("Landroid/net/Uri;", "Z", "Landroid/database/ContentObserver;", "I"))
    a3.label("try_e")
    a3.goto("done")
    a3.label("catch_all")
    a3.move_exception(0)
    a3.label("done")
    a3.return_void()
    a3.try_catch("try_s", "try_e", catch_all="catch_all")
    methods.append({"name": "onInitObserver", "ret": "V", "params": ("Landroid/content/Context;", "Landroid/database/ContentObserver;"), "acc": 0x9, "static": True, "regs": 6, "outs": 5, "emit": a3.assemble})

    # onChange(Context, Uri)V -> regs=5, ins=2 (v3=ctx, v4=uri), outs=2
    a4 = dm.Asm(db)
    a4.if_eqz(3, "done")
    a4.if_eqz(4, "done")
    a4.invoke_virtual([4], "Landroid/net/Uri;", "getLastPathSegment", "Ljava/lang/String;", ())
    a4.move_result_obj(0)
    a4.if_eqz(0, "done")
    for sk in ("disable_secure_windowx", "ki_photos_spoof", "ki_bypass_risk_timer", "ki_spoof_bootloader",
               "ki_hide_dev", "ki_call_rec", "ki_vol_steps"):
        a4.const_str(1, sk)
        a4.invoke_virtual([1, 0], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
        a4.move_result(1)
        a4.if_nez(1, "match")
    a4.goto("done")
    a4.label("match")
    a4.invoke_static([3], cls, "syncAll", "V", ("Landroid/content/Context;",))
    a4.label("done")
    a4.return_void()
    methods.append({"name": "onChange", "ret": "V", "params": ("Landroid/content/Context;", "Landroid/net/Uri;"), "acc": 0x9, "static": True, "regs": 5, "outs": 2, "emit": a4.assemble})

    # isNoSec()Z -> regs=2, ins=0, outs=2
    a5 = dm.Asm(db)
    a5.const_str(0, "persist.sys.ki.nosec")
    a5.const_str(1, "0")
    a5.invoke_static([0, 1], "Landroid/os/SystemProperties;", "get", "Ljava/lang/String;", ("Ljava/lang/String;", "Ljava/lang/String;"))
    a5.move_result_obj(0)
    a5.const_str(1, "1")
    a5.invoke_virtual([1, 0], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
    a5.move_result(0)
    a5.return_val(0)
    methods.append({"name": "isNoSec", "ret": "Z", "params": (), "acc": 0x9, "static": True, "regs": 2, "outs": 2, "emit": a5.assemble})

    db.add_class(
        cls,
        "Ljava/lang/Object;",
        0x11,
        direct_methods=methods,
    )
    raw = db.build()
    dm.verify_dex_strict(raw)
    return raw


def patch_services_jar() -> None:
    src = BACKUP_DIR / "services.jar"
    with zipfile.ZipFile(src, "r") as zf:
        c2_raw = zf.read("classes2.dex")
        c3_raw = zf.read("classes3.dex")
        c4_raw = zf.read("classes4.dex")

    # classes2.dex: MediaProjection.canProjectSecureVideo()Z -> ServerHooks.isNoSec()Z
    m2 = dm.DexMutator(c2_raw)
    p_mp = dm.Asm(m2)
    p_mp.invoke_static([], "Lcom/projectki/ServerHooks;", "isNoSec", "Z", ())
    p_mp.move_result(0)
    p_mp.return_val(0)
    m2.patch_method_at(
        "Lcom/android/server/media/projection/MediaProjectionManagerService$MediaProjection;",
        "canProjectSecureVideo",
        "Z",
        (),
        p_mp.units(),
        at_u=0,
        replace_units=2,
    )
    c2_new = m2.build()
    dm.verify_dex_strict(c2_new)

    c3_new = c3_raw

    # classes4.dex: WindowManagerService$SettingsObserver (<init>, loadSettings, onChange)
    m4 = dm.DexMutator(c4_raw)
    so_cls = "Lcom/android/server/wm/WindowManagerService$SettingsObserver;"
    wms_cls = "Lcom/android/server/wm/WindowManagerService;"

    # 1) <init>(WindowManagerService)V at_u=331 (before return-void): v4=this, v5=wms
    p_init = dm.Asm(m4)
    p_init.iget_obj(0, 5, wms_cls, "mContext", "Landroid/content/Context;")
    p_init.invoke_static([0, 4], "Lcom/projectki/ServerHooks;", "onInitObserver", "V", ("Landroid/content/Context;", "Landroid/database/ContentObserver;"))
    m4.patch_method_at(so_cls, "<init>", "V", (wms_cls,), p_init.units(), at_u=331)

    # 2) loadSettings()V at_u=21 (before return-void): v0=this
    p_load = dm.Asm(m4)
    p_load.iget_obj(0, 0, so_cls, "this$0", wms_cls)
    p_load.iget_obj(0, 0, wms_cls, "mContext", "Landroid/content/Context;")
    p_load.invoke_static([0], "Lcom/projectki/ServerHooks;", "syncAll", "V", ("Landroid/content/Context;",))
    m4.patch_method_at(so_cls, "loadSettings", "V", (), p_load.units(), at_u=21)

    # 3) onChange(Z, Uri)V at_u=3 (after if-nez v6 check): v4=this, v6=uri, v0=free scratch
    p_chg = dm.Asm(m4)
    p_chg.iget_obj(0, 4, so_cls, "this$0", wms_cls)
    p_chg.iget_obj(0, 0, wms_cls, "mContext", "Landroid/content/Context;")
    p_chg.invoke_static([0, 6], "Lcom/projectki/ServerHooks;", "onChange", "V", ("Landroid/content/Context;", "Landroid/net/Uri;"))
    m4.patch_method_at(so_cls, "onChange", "V", ("Z", "Landroid/net/Uri;"), p_chg.units(), at_u=3)

    c4_new = m4.build()
    dm.verify_dex_strict(c4_new)

    c5_new = build_server_hooks_dex()
    rewrite_jar(src, SERVICES_JAR, {
        "classes2.dex": c2_new,
        "classes3.dex": c3_new,
        "classes4.dex": c4_new,
        "classes5.dex": c5_new,
    })
    print(f"Patched services.jar (classes2={len(c2_new)}, classes3={len(c3_new)}, classes4={len(c4_new)}, classes5={len(c5_new)})")


# ---------------------------------------------------------------------------
# 3. Patch miui-services.jar in-place (dynamic isSecureLocked(), keeps fingerprint patch)
# ---------------------------------------------------------------------------

def patch_miui_services_jar() -> None:
    src = BACKUP_DIR / "miui-services.jar"
    with zipfile.ZipFile(src, "r") as zf:
        raw = bytearray(zf.read("classes.dex"))

    # Find method_id of WindowState->isSecureLocked()Z dynamically
    import hashlib, zlib
    n_str, off_str, n_typ, off_typ, n_pro, off_pro, _, _, n_mth, off_mth = struct.unpack_from("<10I", raw, 56)

    def get_str(si: int) -> str:
        soff = struct.unpack_from("<I", raw, off_str + si * 4)[0]
        _, p = dm.dec_uleb128(raw, soff)
        end = raw.index(0, p)
        return raw[p:end].decode("utf-8", "replace")

    def get_type(ti: int) -> str:
        return get_str(struct.unpack_from("<I", raw, off_typ + ti * 4)[0])

    is_secure_mid = None
    for mi in range(n_mth):
        ci, pi, ni = struct.unpack_from("<HHI", raw, off_mth + mi * 8)
        if get_str(ni) == "isSecureLocked" and get_type(ci) == "Lcom/android/server/wm/WindowState;":
            _, rt, poff = struct.unpack_from("<III", raw, off_pro + pi * 12)
            if poff == 0 and get_type(rt) == "Z":
                is_secure_mid = mi
                break
    assert is_secure_mid is not None, "WindowState.isSecureLocked()Z not found in miui-services.jar"

    # A) WindowManagerServiceImpl.lambda$notAllowCaptureDisplay$14: 0x650444 (0x00d5, 0x2000) -> const/4 v0, #0 + nop
    assert struct.unpack_from("<HH", raw, 0x650444) == (0x00D5, 0x2000), "Unexpected words at notAllowCaptureDisplay"
    struct.pack_into("<HH", raw, 0x650444, 0x0012, 0x0000)

    # B) PreStartingManager 6-unit flags&8192 blocks -> invoke-virtual {wReg}, isSecureLocked()Z; move-result dstReg; nop; nop
    sites = [
        (0x618A40, (0x1354, 0x9629, 0x3352, 0x027F, 0x33D5, 0x2000), 1, 3),  # canCaptureActivity: v1=WindowState, v3=dst
        (0x61B178, (0x9454, 0x9629, 0x4452, 0x027F, 0x44D5, 0x2000), 9, 4),  # captureSplashLayer: v9=WindowState, v4=dst
        (0x618884, (0x1454, 0x9629, 0x4452, 0x027F, 0x44D5, 0x2000), 1, 4),  # getBuffer: v1=WindowState, v4=dst
        (0x6197B2, (0x2354, 0x9629, 0x3352, 0x027F, 0x33D5, 0x2000), 2, 3),  # skipCaptureLayer: v2=WindowState, v3=dst
    ]
    for off, expected_words, wreg, dreg in sites:
        actual = struct.unpack_from("<6H", raw, off)
        assert actual == expected_words, f"Mismatch at {hex(off)}: {[hex(x) for x in actual]}"
        patched = struct.pack(
            "<HHHHHH",
            0x106E,
            is_secure_mid,
            wreg,
            0x000A | (dreg << 8),
            0x0000,
            0x0000,
        )
        raw[off : off + 12] = patched

    raw[12:32] = hashlib.sha1(raw[32:]).digest()
    struct.pack_into("<I", raw, 8, zlib.adler32(raw[12:]) & 0xFFFFFFFF)
    out_bytes = bytes(raw)
    dm.verify_dex_strict(out_bytes)
    rewrite_jar(src, MIUI_SERVICES_JAR, {"classes.dex": out_bytes})
    print(f"Patched miui-services.jar (isSecureLocked={is_secure_mid}, 5 capture guards updated)")


# ---------------------------------------------------------------------------
# 4. Build classes7.dex (Lcom/projectki/KiHooks;) & patch framework.jar
# ---------------------------------------------------------------------------

def build_ki_hooks_dex() -> bytes:
    db = dm.DexBuilder()
    cls = "Lcom/projectki/KiHooks;"
    methods = []

    # <init>()V
    a_init = dm.Asm(db)
    a_init.invoke_direct([0], "Ljava/lang/Object;", "<init>", "V", ())
    a_init.return_void()
    methods.append({"name": "<init>", "ret": "V", "params": (), "acc": 0x10001, "static": False, "regs": 1, "outs": 1, "emit": a_init.assemble})

    # private static propTrue(String key)Z -> regs=3, ins=1 (v2=key), outs=2
    ap = dm.Asm(db)
    ap.const_str(0, "0")
    ap.invoke_static([2, 0], "Landroid/os/SystemProperties;", "native_get", "Ljava/lang/String;", ("Ljava/lang/String;", "Ljava/lang/String;"))
    ap.move_result_obj(0)
    ap.const_str(1, "1")
    ap.invoke_virtual([1, 0], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
    ap.move_result(0)
    ap.return_val(0)
    methods.append({"name": "propTrue", "ret": "Z", "params": ("Ljava/lang/String;",), "acc": 0xA, "static": True, "regs": 3, "outs": 2, "emit": ap.assemble})

    # private static isPhotos()Z -> regs=2, ins=0, outs=1
    aip = dm.Asm(db)
    aip.invoke_static([], "Landroid/app/ActivityThread;", "currentPackageName", "Ljava/lang/String;", ())
    aip.move_result_obj(0)
    aip.const_str(1, "com.google.android.apps.photos")
    aip.invoke_virtual([1, 0], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
    aip.move_result(0)
    aip.if_eqz(0, "ret_false")
    aip.const_str(0, "persist.sys.ki.photos")
    aip.invoke_static([0], cls, "propTrue", "Z", ("Ljava/lang/String;",))
    aip.move_result(0)
    aip.return_val(0)
    aip.label("ret_false")
    aip.const_4(0, 0)
    aip.return_val(0)
    methods.append({"name": "isPhotos", "ret": "Z", "params": (), "acc": 0xA, "static": True, "regs": 2, "outs": 2, "emit": aip.assemble})

    # public static filterSecure(Z)Z -> regs=2, ins=1 (v1=secure), outs=1
    afs = dm.Asm(db)
    afs.if_eqz(1, "orig")
    afs.const_str(0, "persist.sys.ki.nosec")
    afs.invoke_static([0], cls, "propTrue", "Z", ("Ljava/lang/String;",))
    afs.move_result(0)
    afs.if_eqz(0, "orig")
    afs.const_4(0, 0)
    afs.return_val(0)
    afs.label("orig")
    afs.return_val(1)
    methods.append({"name": "filterSecure", "ret": "Z", "params": ("Z",), "acc": 0x9, "static": True, "regs": 2, "outs": 1, "emit": afs.assemble})

    # public static onNewApplication(Context)V -> regs=3 (v2=ctx), outs=2
    # Photos -> spoof Pixel XL
    ana = dm.Asm(db)
    ana.if_eqz(2, "done")
    ana.invoke_virtual([2], "Landroid/content/Context;", "getPackageName", "Ljava/lang/String;", ())
    ana.move_result_obj(0)                       # v0 = pkg
    ana.if_eqz(0, "done")
    ana.const_str(1, "com.google.android.apps.photos")
    ana.invoke_virtual([0, 1], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
    ana.move_result(1)
    ana.if_eqz(1, "done")
    ana.const_str(0, "persist.sys.ki.photos")
    ana.invoke_static([0], cls, "propTrue", "Z", ("Ljava/lang/String;",))
    ana.move_result(0)
    ana.if_eqz(0, "done")
    ana.label("try_s_p")
    for fn, val in [
        ("BRAND", "google"),
        ("MANUFACTURER", "Google"),
        ("DEVICE", "marlin"),
        ("PRODUCT", "marlin"),
        ("MODEL", "Pixel XL"),
        ("HARDWARE", "marlin"),
        ("ID", "QP1A.191005.007.A3"),
        ("FINGERPRINT", "google/marlin/marlin:10/QP1A.191005.007.A3/5972272:user/release-keys"),
    ]:
        ana.const_str(0, val)
        ana.sput_obj(0, "Landroid/os/Build;", fn, "Ljava/lang/String;")
    ana.label("try_e_p")
    ana.goto("done")
    ana.label("catch_p")
    ana.move_exception(0)
    ana.label("done")
    ana.return_void()
    ana.try_catch("try_s_p", "try_e_p", catch_all="catch_p")
    methods.append({"name": "onNewApplication", "ret": "V", "params": ("Landroid/content/Context;",), "acc": 0x9, "static": True, "regs": 3, "outs": 2, "emit": ana.assemble})

    # public static overrideSystemFeature(String)Boolean -> regs=3, ins=1 (v2=name), outs=2
    aos = dm.Asm(db)
    aos.if_eqz(2, "ret_null")
    aos.const_str(0, "com.google.android.feature.PIXEL_")
    aos.invoke_virtual([2, 0], "Ljava/lang/String;", "startsWith", "Z", ("Ljava/lang/String;",))
    aos.move_result(0)
    aos.if_nez(0, "check_photos")
    aos.const_str(0, "com.google.android.apps.photos.")
    aos.invoke_virtual([2, 0], "Ljava/lang/String;", "startsWith", "Z", ("Ljava/lang/String;",))
    aos.move_result(0)
    aos.if_eqz(0, "ret_null")
    aos.label("check_photos")
    aos.invoke_static([], cls, "isPhotos", "Z", ())
    aos.move_result(0)
    aos.if_eqz(0, "ret_null")
    true_feats = (
        "com.google.android.apps.photos.NEXUS_PRELOAD",
        "com.google.android.apps.photos.nexus_preload",
        "com.google.android.feature.PIXEL_EXPERIENCE",
        "com.google.android.feature.PIXEL_PRELOAD",
    )
    false_feats = (
        "com.google.android.feature.PIXEL_2017_PRELOAD",
        "com.google.android.feature.PIXEL_2017_EXPERIENCE",
        "com.google.android.feature.PIXEL_2018_PRELOAD",
        "com.google.android.feature.PIXEL_2018_EXPERIENCE",
        "com.google.android.feature.PIXEL_2019_MIDYEAR_PRELOAD",
        "com.google.android.feature.PIXEL_2019_PRELOAD",
        "com.google.android.feature.PIXEL_2019_EXPERIENCE",
        "com.google.android.feature.PIXEL_2019_MIDYEAR_EXPERIENCE",
        "com.google.android.feature.PIXEL_2020_EXPERIENCE",
        "com.google.android.feature.PIXEL_2020_MIDYEAR_EXPERIENCE",
        "com.google.android.feature.PIXEL_2021_EXPERIENCE",
        "com.google.android.feature.PIXEL_2021_MIDYEAR_EXPERIENCE",
        "com.google.android.feature.PIXEL_2022_EXPERIENCE",
        "com.google.android.feature.PIXEL_2022_MIDYEAR_EXPERIENCE",
        "com.google.android.feature.PIXEL_2023_EXPERIENCE",
        "com.google.android.feature.PIXEL_2023_MIDYEAR_EXPERIENCE",
        "com.google.android.feature.PIXEL_2024_EXPERIENCE",
        "com.google.android.feature.PIXEL_2024_MIDYEAR_EXPERIENCE",
        "com.google.android.feature.PIXEL_2025_EXPERIENCE",
    )
    for feat in true_feats:
        aos.const_str(0, feat)
        aos.invoke_virtual([2, 0], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
        aos.move_result(0)
        aos.if_nez(0, "ret_true")
    for feat in false_feats:
        aos.const_str(0, feat)
        aos.invoke_virtual([2, 0], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
        aos.move_result(0)
        aos.if_nez(0, "ret_false")
    aos.label("ret_null")
    aos.const_4(0, 0)
    aos.return_obj(0)
    aos.label("ret_true")
    aos.sget_obj(0, "Ljava/lang/Boolean;", "TRUE", "Ljava/lang/Boolean;")
    aos.return_obj(0)
    aos.label("ret_false")
    aos.sget_obj(0, "Ljava/lang/Boolean;", "FALSE", "Ljava/lang/Boolean;")
    aos.return_obj(0)
    methods.append({"name": "overrideSystemFeature", "ret": "Ljava/lang/Boolean;", "params": ("Ljava/lang/String;",), "acc": 0x9, "static": True, "regs": 3, "outs": 2, "emit": aos.assemble})

    # public static filterHandlerDelay(Handler, J)J -> regs=7, ins=3 (v4=handler, v5..6=delay), outs=2
    afh = dm.Asm(db)
    afh.if_eqz(4, "orig")
    afh.const_wide_16(0, 500)
    afh.cmp_long(2, 5, 0)
    afh.if_ltz(2, "orig")
    afh.invoke_virtual([4], "Ljava/lang/Object;", "getClass", "Ljava/lang/Class;", ())
    afh.move_result_obj(0)
    afh.invoke_virtual([0], "Ljava/lang/Class;", "getName", "Ljava/lang/String;", ())
    afh.move_result_obj(0)
    for cname in (
        "com.miui.permcenter.privacymanager.InterceptBaseFragment$b",
        "com.miui.permcenter.install.AdbInputApplyActivity$a",
        "com.miui.permcenter.root.RootApplyActivity$a",
    ):
        afh.const_str(1, cname)
        afh.invoke_virtual([1, 0], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
        afh.move_result(1)
        afh.if_nez(1, "matched")
    afh.goto("orig")
    afh.label("matched")
    afh.const_str(0, "persist.sys.ki.notimer")
    afh.invoke_static([0], cls, "propTrue", "Z", ("Ljava/lang/String;",))
    afh.move_result(0)
    afh.if_eqz(0, "orig")
    afh.const_wide_16(0, 0)
    afh.return_wide(0)
    afh.label("orig")
    afh.return_wide(5)
    methods.append({"name": "filterHandlerDelay", "ret": "J", "params": ("Landroid/os/Handler;", "J"), "acc": 0x9, "static": True, "regs": 7, "outs": 2, "emit": afh.assemble})

    # public static filterCountdownMillis(CountDownTimer, J)J -> regs=7, ins=3 (v4=timer, v5..6=millis), outs=2
    afc = dm.Asm(db)
    afc.if_eqz(4, "orig")
    afc.const_wide_16(0, 0)
    afc.cmp_long(2, 5, 0)
    afc.if_lez(2, "orig")
    afc.invoke_virtual([4], "Ljava/lang/Object;", "getClass", "Ljava/lang/Class;", ())
    afc.move_result_obj(0)
    afc.invoke_virtual([0], "Ljava/lang/Class;", "getName", "Ljava/lang/String;", ())
    afc.move_result_obj(0)
    for cname in (
        "com.android.settings.privacy.PrivacyRevocationSettings$InnerCountDownTimer",
        "com.android.settings.development.Enable16kPagesWarningDialog$1",
        "com.miui.powercenter.PowerSettingsFragment$i",
        "com.miui.powercenter.unofficalbattery.UnofficalBatteryDialogActivity$d",
        "com.miui.securityscan.ui.settings.SettingsPrivacyActivity$SettingsPrivacyFragment$d",
    ):
        afc.const_str(1, cname)
        afc.invoke_virtual([1, 0], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
        afc.move_result(1)
        afc.if_nez(1, "matched")
    afc.goto("orig")
    afc.label("matched")
    afc.const_str(0, "persist.sys.ki.notimer")
    afc.invoke_static([0], cls, "propTrue", "Z", ("Ljava/lang/String;",))
    afc.move_result(0)
    afc.if_eqz(0, "orig")
    afc.const_wide_16(0, 0)
    afc.return_wide(0)
    afc.label("orig")
    afc.return_wide(5)
    methods.append({"name": "filterCountdownMillis", "ret": "J", "params": ("Landroid/os/CountDownTimer;", "J"), "acc": 0x9, "static": True, "regs": 7, "outs": 2, "emit": afc.assemble})

    # public static spoofProp(String)String -> regs=4, ins=1 (v3=key), outs=2
    asp = dm.Asm(db)
    asp.if_eqz(3, "ret_null")
    bl_props = [
        ("ro.boot.flash.locked", "1"),
        ("ro.boot.verifiedbootstate", "green"),
        ("vendor.boot.verifiedbootstate", "green"),
        ("ro.boot.vbmeta.device_state", "locked"),
        ("ro.secureboot.lockstate", "locked"),
        ("ro.boot.warranty_bit", "0"),
        ("ro.warranty_bit", "0"),
        ("sys.oem_unlock_allowed", "0"),
        ("ro.boot.veritymode", "enforcing"),
    ]
    for i, (pk, pv) in enumerate(bl_props):
        asp.const_str(0, pk)
        asp.invoke_virtual([0, 3], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
        asp.move_result(0)
        asp.if_eqz(0, f"bl_next_{i}")
        asp.const_str(1, "persist.sys.ki.spoofbl")
        asp.invoke_static([1], cls, "propTrue", "Z", ("Ljava/lang/String;",))
        asp.move_result(1)
        asp.if_eqz(1, "ret_null")
        asp.const_str(0, pv)
        asp.return_obj(0)
        asp.label(f"bl_next_{i}")

    photos_props = [
        ("ro.product.model", "Pixel XL"),
        ("ro.product.system.model", "Pixel XL"),
        ("ro.product.brand", "google"),
        ("ro.product.system.brand", "google"),
        ("ro.product.manufacturer", "Google"),
        ("ro.product.system.manufacturer", "Google"),
        ("ro.product.device", "marlin"),
        ("ro.product.system.device", "marlin"),
        ("ro.product.name", "marlin"),
        ("ro.product.system.name", "marlin"),
        ("ro.build.fingerprint", "google/marlin/marlin:10/QP1A.191005.007.A3/5972272:user/release-keys"),
        ("ro.system.build.fingerprint", "google/marlin/marlin:10/QP1A.191005.007.A3/5972272:user/release-keys"),
    ]
    for i, (pk, pv) in enumerate(photos_props):
        asp.const_str(0, pk)
        asp.invoke_virtual([0, 3], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
        asp.move_result(0)
        asp.if_eqz(0, f"ph_next_{i}")
        asp.invoke_static([], cls, "isPhotos", "Z", ())
        asp.move_result(1)
        asp.if_eqz(1, f"ph_next_{i}")
        asp.const_str(0, pv)
        asp.return_obj(0)
        asp.label(f"ph_next_{i}")

    # Fine Volume Steps (#7): ro.config.*_vol_steps when persist.sys.ki.volsteps on
    for i, (pk, pv) in enumerate(VOL_STEPS):
        asp.const_str(0, pk)
        asp.invoke_virtual([0, 3], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
        asp.move_result(0)
        asp.if_eqz(0, f"vol_next_{i}")
        asp.const_str(1, "persist.sys.ki.volsteps")
        asp.invoke_static([1], cls, "propTrue", "Z", ("Ljava/lang/String;",))
        asp.move_result(1)
        asp.if_eqz(1, "ret_null")
        asp.const_str(0, pv)
        asp.return_obj(0)
        asp.label(f"vol_next_{i}")

    asp.label("ret_null")
    asp.const_4(0, 0)
    asp.return_obj(0)
    methods.append({"name": "spoofProp", "ret": "Ljava/lang/String;", "params": ("Ljava/lang/String;",), "acc": 0x9, "static": True, "regs": 4, "outs": 2, "emit": asp.assemble})

    # public static spoofPropBool(String)Boolean -> regs=3, ins=1 (v2=key), outs=2
    aspb = dm.Asm(db)
    aspb.invoke_static([2], cls, "spoofProp", "Ljava/lang/String;", ("Ljava/lang/String;",))
    aspb.move_result_obj(0)
    aspb.if_eqz(0, "ret_null")
    for lit in ("1", "true"):
        aspb.const_str(1, lit)
        aspb.invoke_virtual([1, 0], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
        aspb.move_result(1)
        aspb.if_eqz(1, f"nf_{lit}")
        aspb.sget_obj(0, "Ljava/lang/Boolean;", "TRUE", "Ljava/lang/Boolean;")
        aspb.return_obj(0)
        aspb.label(f"nf_{lit}")
    for lit in ("0", "false"):
        aspb.const_str(1, lit)
        aspb.invoke_virtual([1, 0], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
        aspb.move_result(1)
        aspb.if_eqz(1, f"nt_{lit}")
        aspb.sget_obj(0, "Ljava/lang/Boolean;", "FALSE", "Ljava/lang/Boolean;")
        aspb.return_obj(0)
        aspb.label(f"nt_{lit}")
    aspb.label("ret_null")
    aspb.const_4(0, 0)
    aspb.return_obj(0)
    methods.append({"name": "spoofPropBool", "ret": "Ljava/lang/Boolean;", "params": ("Ljava/lang/String;",), "acc": 0x9, "static": True, "regs": 3, "outs": 2, "emit": aspb.assemble})

    # public static spoofPropInt(String)Integer -> regs=3, ins=1 (v2=key), outs=1
    aspi = dm.Asm(db)
    aspi.invoke_static([2], cls, "spoofProp", "Ljava/lang/String;", ("Ljava/lang/String;",))
    aspi.move_result_obj(0)
    aspi.if_eqz(0, "ret_null")
    aspi.label("try_s")
    aspi.invoke_static([0], "Ljava/lang/Integer;", "parseInt", "I", ("Ljava/lang/String;",))
    aspi.move_result(0)
    aspi.invoke_static([0], "Ljava/lang/Integer;", "valueOf", "Ljava/lang/Integer;", ("I",))
    aspi.move_result_obj(0)
    aspi.label("try_e")
    aspi.return_obj(0)
    aspi.label("catch_all")
    aspi.move_exception(0)
    aspi.label("ret_null")
    aspi.const_4(0, 0)
    aspi.return_obj(0)
    aspi.try_catch("try_s", "try_e", catch_all="catch_all")
    methods.append({"name": "spoofPropInt", "ret": "Ljava/lang/Integer;", "params": ("Ljava/lang/String;",), "acc": 0x9, "static": True, "regs": 3, "outs": 1, "emit": aspi.assemble})

    # public static spoofPropLong(String)Long -> regs=4, ins=1 (v3=key), outs=2
    aspl = dm.Asm(db)
    aspl.invoke_static([3], cls, "spoofProp", "Ljava/lang/String;", ("Ljava/lang/String;",))
    aspl.move_result_obj(0)
    aspl.if_eqz(0, "ret_null")
    aspl.label("try_s")
    aspl.invoke_static([0], "Ljava/lang/Long;", "parseLong", "J", ("Ljava/lang/String;",))
    aspl.move_result_wide(0)
    aspl.invoke_static([0, 1], "Ljava/lang/Long;", "valueOf", "Ljava/lang/Long;", ("J",))
    aspl.move_result_obj(0)
    aspl.label("try_e")
    aspl.return_obj(0)
    aspl.label("catch_all")
    aspl.move_exception(0)
    aspl.label("ret_null")
    aspl.const_4(0, 0)
    aspl.return_obj(0)
    aspl.try_catch("try_s", "try_e", catch_all="catch_all")
    methods.append({"name": "spoofPropLong", "ret": "Ljava/lang/Long;", "params": ("Ljava/lang/String;",), "acc": 0x9, "static": True, "regs": 4, "outs": 2, "emit": aspl.assemble})

    # Classify by UID and system-app flags, not a package-name prefix. System
    # services/Settings keep the real values; user-installed wallets are covered.
    atp = dm.Asm(db)
    atp.invoke_static([], "Landroid/os/Process;", "myUid", "I", ())
    atp.move_result(0)
    atp.invoke_static([0], "Landroid/os/UserHandle;", "isApp", "Z", ("I",))
    atp.move_result(0)
    atp.if_eqz(0, "ret_false")
    atp.invoke_static([], "Landroid/app/ActivityThread;", "currentApplication", "Landroid/app/Application;", ())
    atp.move_result_obj(0)
    atp.if_eqz(0, "ret_false")
    atp.invoke_virtual([0], "Landroid/content/Context;", "getApplicationInfo", "Landroid/content/pm/ApplicationInfo;", ())
    atp.move_result_obj(0)
    atp.if_eqz(0, "ret_false")
    atp._f22(0x52, 0, 0, "Landroid/content/pm/ApplicationInfo;", "flags", "I")
    atp._emit(2, "u2", 0x00D5, 0x0081)  # flags & (SYSTEM|UPDATED_SYSTEM_APP)
    atp.if_nez(0, "ret_false")
    atp.const_4(0, 1)
    atp.return_val(0)
    atp.label("ret_false")
    atp.const_4(0, 0)
    atp.return_val(0)
    methods.append({"name": "isThirdParty", "ret": "Z", "params": (), "acc": 0xA, "static": True, "regs": 3, "outs": 2, "emit": atp.assemble})

    # public static hideDevSetting(String name)String -> "0" to hide adb/dev from third-party apps (#1)
    ahd = dm.Asm(db)
    ahd.if_eqz(3, "ret_null")
    for nm in ("adb_enabled", "development_settings_enabled", "adb_wifi_enabled"):
        ahd.const_str(0, nm)
        ahd.invoke_virtual([3, 0], "Ljava/lang/String;", "equals", "Z", ("Ljava/lang/Object;",))
        ahd.move_result(0)
        ahd.if_nez(0, "matched")
    ahd.goto("ret_null")
    ahd.label("matched")
    ahd.const_str(0, "persist.sys.ki.hidedev")
    ahd.invoke_static([0], cls, "propTrue", "Z", ("Ljava/lang/String;",))
    ahd.move_result(0)
    ahd.if_eqz(0, "ret_null")
    ahd.invoke_static([], cls, "isThirdParty", "Z", ())
    ahd.move_result(0)
    ahd.if_eqz(0, "ret_null")
    ahd.const_str(0, "0")
    ahd.return_obj(0)
    ahd.label("ret_null")
    ahd.const_4(0, 0)
    ahd.return_obj(0)
    methods.append({"name": "hideDevSetting", "ret": "Ljava/lang/String;", "params": ("Ljava/lang/String;",), "acc": 0x9, "static": True, "regs": 4, "outs": 2, "emit": ahd.assemble})

    # public static fixCallRec(PersistableBundle)V -> force support_call_record_feature_bool true (#4)
    afr = dm.Asm(db)
    afr.if_eqz(2, "done")
    afr.const_str(0, "persist.sys.ki.callrec")
    afr.invoke_static([0], cls, "propTrue", "Z", ("Ljava/lang/String;",))
    afr.move_result(0)
    afr.if_eqz(0, "done")
    afr.const_str(0, "support_call_record_feature_bool")
    afr.const_4(1, 1)
    afr.invoke_virtual([2, 0, 1], "Landroid/os/PersistableBundle;", "putBoolean", "V", ("Ljava/lang/String;", "Z"))
    afr.label("done")
    afr.return_void()
    methods.append({"name": "fixCallRec", "ret": "V", "params": ("Landroid/os/PersistableBundle;",), "acc": 0x9, "static": True, "regs": 3, "outs": 3, "emit": afr.assemble})

    db.add_class(cls, "Ljava/lang/Object;", 0x11, direct_methods=methods)
    raw = db.build()
    dm.verify_dex_strict(raw)
    return raw


def patch_framework_jar() -> None:
    src = BACKUP_DIR / "framework.jar"
    with zipfile.ZipFile(src, "r") as zf:
        c0_raw = zf.read("classes.dex")
        c3_raw = zf.read("classes3.dex")
        c4_raw = zf.read("classes4.dex")

    ki = "Lcom/projectki/KiHooks;"

    # ---- classes.dex ----
    m0 = dm.DexMutator(c0_raw)
    # 1) Instrumentation.newApplication(Class, Context)Application (v2=ctx)
    a_na1 = dm.Asm(m0)
    a_na1.invoke_static([2], ki, "onNewApplication", "V", ("Landroid/content/Context;",))
    m0.patch_method_at(
        "Landroid/app/Instrumentation;", "newApplication", "Landroid/app/Application;",
        ("Ljava/lang/Class;", "Landroid/content/Context;"), a_na1.units(), at_u=0
    )
    # 2) Instrumentation.newApplication(ClassLoader, String, Context)Application (v4=ctx)
    a_na2 = dm.Asm(m0)
    a_na2.invoke_static([4], ki, "onNewApplication", "V", ("Landroid/content/Context;",))
    m0.patch_method_at(
        "Landroid/app/Instrumentation;", "newApplication", "Landroid/app/Application;",
        ("Ljava/lang/ClassLoader;", "Ljava/lang/String;", "Landroid/content/Context;"), a_na2.units(), at_u=0
    )
    # 3) ApplicationPackageManager.hasSystemFeature(String, int)Z (v5=name, v0..v1=locals)
    a_hsf = dm.Asm(m0)
    a_hsf.invoke_static([5], ki, "overrideSystemFeature", "Ljava/lang/Boolean;", ("Ljava/lang/String;",))
    a_hsf.move_result_obj(0)
    a_hsf.if_eqz(0, "orig")
    a_hsf.invoke_virtual([0], "Ljava/lang/Boolean;", "booleanValue", "Z", ())
    a_hsf.move_result(1)
    a_hsf.return_val(1)
    a_hsf.label("orig")
    m0.patch_method_at(
        "Landroid/app/ApplicationPackageManager;", "hasSystemFeature", "Z",
        ("Ljava/lang/String;", "I"), a_hsf.units(), at_u=0
    )
    c0_new = m0.build()
    dm.verify_dex_strict(c0_new)

    # ---- classes3.dex ----
    m3 = dm.DexMutator(c3_raw)
    # Clear ACC_FINAL on Build static fields
    for fn in ("BRAND", "MANUFACTURER", "DEVICE", "PRODUCT", "MODEL", "HARDWARE", "ID", "FINGERPRINT"):
        m3.clear_field_final("Landroid/os/Build;", fn)
    # Expose SystemProperties.native_get(String, String) as public static native (0x109)
    m3.set_method_access(
        "Landroid/os/SystemProperties;", "native_get", "Ljava/lang/String;",
        ("Ljava/lang/String;", "Ljava/lang/String;"), 0x109
    )

    # SystemProperties.get(String) & get(String, String) (v1=key, v0=local)
    for params in (("Ljava/lang/String;",), ("Ljava/lang/String;", "Ljava/lang/String;")):
        a_sp = dm.Asm(m3)
        a_sp.invoke_static([1], ki, "spoofProp", "Ljava/lang/String;", ("Ljava/lang/String;",))
        a_sp.move_result_obj(0)
        a_sp.if_eqz(0, "orig")
        a_sp.return_obj(0)
        a_sp.label("orig")
        m3.patch_method_at("Landroid/os/SystemProperties;", "get", "Ljava/lang/String;", params, a_sp.units(), at_u=0)

    # getBoolean(String, Z)Z (v1=key, v0=local)
    a_spb = dm.Asm(m3)
    a_spb.invoke_static([1], ki, "spoofPropBool", "Ljava/lang/Boolean;", ("Ljava/lang/String;",))
    a_spb.move_result_obj(0)
    a_spb.if_eqz(0, "orig")
    a_spb.invoke_virtual([0], "Ljava/lang/Boolean;", "booleanValue", "Z", ())
    a_spb.move_result(0)
    a_spb.return_val(0)
    a_spb.label("orig")
    m3.patch_method_at("Landroid/os/SystemProperties;", "getBoolean", "Z", ("Ljava/lang/String;", "Z"), a_spb.units(), at_u=0)

    # getInt(String, I)I (v1=key, v0=local)
    a_spi = dm.Asm(m3)
    a_spi.invoke_static([1], ki, "spoofPropInt", "Ljava/lang/Integer;", ("Ljava/lang/String;",))
    a_spi.move_result_obj(0)
    a_spi.if_eqz(0, "orig")
    aspi_m = ("Ljava/lang/Integer;", "intValue", "I", ())
    a_spi.invoke_virtual([0], *aspi_m)
    a_spi.move_result(0)
    a_spi.return_val(0)
    a_spi.label("orig")
    m3.patch_method_at("Landroid/os/SystemProperties;", "getInt", "I", ("Ljava/lang/String;", "I"), a_spi.units(), at_u=0)

    # getLong(String, J)J (v2=key, v0..v1=locals)
    a_spl = dm.Asm(m3)
    a_spl.invoke_static([2], ki, "spoofPropLong", "Ljava/lang/Long;", ("Ljava/lang/String;",))
    a_spl.move_result_obj(0)
    a_spl.if_eqz(0, "orig")
    a_spl.invoke_virtual([0], "Ljava/lang/Long;", "longValue", "J", ())
    a_spl.move_result_wide(0)
    a_spl.return_wide(0)
    a_spl.label("orig")
    m3.patch_method_at("Landroid/os/SystemProperties;", "getLong", "J", ("Ljava/lang/String;", "J"), a_spl.units(), at_u=0)

    # Handler.sendMessageDelayed(Message, J)Z (v2=this, v4..v5=delayMillis)
    a_h = dm.Asm(m3)
    a_h.invoke_static([2, 4, 5], ki, "filterHandlerDelay", "J", ("Landroid/os/Handler;", "J"))
    a_h.move_result_wide(4)
    m3.patch_method_at("Landroid/os/Handler;", "sendMessageDelayed", "Z", ("Landroid/os/Message;", "J"), a_h.units(), at_u=0)

    # CountDownTimer.start()CountDownTimer (v4=this, v0..v1=locals, outs 2 -> 3)
    a_c = dm.Asm(m3)
    a_c.iget_wide(0, 4, "Landroid/os/CountDownTimer;", "mMillisInFuture", "J")
    a_c.invoke_static([4, 0, 1], ki, "filterCountdownMillis", "J", ("Landroid/os/CountDownTimer;", "J"))
    a_c.move_result_wide(0)
    a_c.iput_wide(0, 4, "Landroid/os/CountDownTimer;", "mMillisInFuture", "J")
    m3.patch_method_at("Landroid/os/CountDownTimer;", "start", "Landroid/os/CountDownTimer;", (), a_c.units(), at_u=0, new_outs=3)

    # Hide Developer Options / USB debugging from third-party apps (#1)
    # getString() -> getInt() all route through getStringForUser(); hook that sink.
    for scls, name_reg in (
        ("Landroid/provider/Settings$Global;", 4),   # regs=6 ins=3: v3=cr v4=name v5=user
        ("Landroid/provider/Settings$Secure;", 6),   # regs=8 ins=3: v5=cr v6=name v7=user
    ):
        a_hd = dm.Asm(m3)
        a_hd.invoke_static([name_reg], ki, "hideDevSetting", "Ljava/lang/String;", ("Ljava/lang/String;",))
        a_hd.move_result_obj(0)
        a_hd.if_eqz(0, "orig")
        a_hd.return_obj(0)
        a_hd.label("orig")
        m3.patch_method_at(
            scls, "getStringForUser", "Ljava/lang/String;",
            ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I"),
            a_hd.units(), at_u=0,
        )

    c3_new = m3.build()
    dm.verify_dex_strict(c3_new)

    # ---- classes4.dex ----
    m4 = dm.DexMutator(c4_raw)
    # SurfaceControl$Transaction.setSecure(SurfaceControl, Z)Transaction (v11=secure)
    a_sct = dm.Asm(m4)
    a_sct.invoke_static([11], ki, "filterSecure", "Z", ("Z",))
    a_sct.move_result(11)
    m4.patch_method_at(
        "Landroid/view/SurfaceControl$Transaction;", "setSecure", "Landroid/view/SurfaceControl$Transaction;",
        ("Landroid/view/SurfaceControl;", "Z"), a_sct.units(), at_u=0
    )
    # SurfaceControl$Builder.setSecure(Z)Builder (v2=secure, replace @0 nop, outs 0 -> 1)
    a_scb = dm.Asm(m4)
    a_scb.invoke_static([2], ki, "filterSecure", "Z", ("Z",))
    a_scb.move_result(2)
    m4.patch_method_at(
        "Landroid/view/SurfaceControl$Builder;", "setSecure", "Landroid/view/SurfaceControl$Builder;",
        ("Z",), a_scb.units(), at_u=0, replace_units=1, new_outs=1
    )
    # Unlock Call Recording: force support bool true in default carrier config (#4)
    # at_u=7 is right before `return-object v0`; v0 holds the PersistableBundle.
    for ccm in ("Landroid/telephony/CarrierConfigManager;", "Landroid/telephony/UniCarrierConfigManager;", "Landroid/telephony/UniCarrierConfigManagerExt;"):
        a_cr = dm.Asm(m4)
        a_cr.invoke_static([0], ki, "fixCallRec", "V", ("Landroid/os/PersistableBundle;",))
        m4.patch_method_at(
            ccm, "getDefaultConfig", "Landroid/os/PersistableBundle;", (),
            a_cr.units(), at_u=7,
        )
    c4_new = m4.build()
    dm.verify_dex_strict(c4_new)

    c7_new = build_ki_hooks_dex()
    rewrite_jar(src, FRAMEWORK_JAR, {
        "classes.dex": c0_new,
        "classes3.dex": c3_new,
        "classes4.dex": c4_new,
        "classes7.dex": c7_new,
    })
    print(f"Patched framework.jar (classes={len(c0_new)}, classes3={len(c3_new)}, classes4={len(c4_new)}, classes7={len(c7_new)})")


# ---------------------------------------------------------------------------
# 5. Clean stale prebuilt ART / oat / prof / fsv_meta artifacts
# ---------------------------------------------------------------------------

def clean_stale_art() -> None:
    removed = []
    targets = [
        ROM / "system/system/framework/framework.jar.fsv_meta",
        ROM / "system/system/framework/services.jar.fsv_meta",
        ROM / "system/system/framework/services.jar.prof",
        ROM / "system/system/framework/services.jar.prof.fsv_meta",
        ROM / "system_ext/framework/miui-services.jar.fsv_meta",
        ROM / "system_ext/framework/miui-services.jar.prof",
        ROM / "system_ext/framework/miui-services.jar.prof.fsv_meta",
    ]
    for d in [ROM / "system/system/framework", ROM / "system/system/framework/arm64"]:
        if d.exists():
            targets.extend(d.glob("boot*"))
    for d in [ROM / "system/system/framework/oat/arm64", ROM / "system_ext/framework/oat/arm64"]:
        if d.exists():
            targets.extend(d.glob("services.*"))
            targets.extend(d.glob("miui-services.*"))
    for p in targets:
        if p.exists() or p.is_symlink():
            p.unlink()
            removed.append(str(p.relative_to(ROM)))
    print(f"Cleaned {len(removed)} stale ART/fsv_meta/prof artifacts")


def update_hooks_only() -> None:
    """Update standalone hook dexes (classes5.dex, classes7.dex) and property_contexts cleanly in-place
    without re-patching classes..classes4.dex or miui-services.jar."""
    patch_property_contexts(from_backup=False)
    c5_new = build_server_hooks_dex()
    dm.verify_dex_strict(c5_new)
    rewrite_jar(SERVICES_JAR, SERVICES_JAR, {"classes5.dex": c5_new})
    c7_new = build_ki_hooks_dex()
    dm.verify_dex_strict(c7_new)
    rewrite_jar(FRAMEWORK_JAR, FRAMEWORK_JAR, {"classes7.dex": c7_new})
    clean_stale_art()
    print(f"Updated hooks in-place (services classes5={len(c5_new)}, framework classes7={len(c7_new)})")


def main() -> None:
    if "--update-hooks" in sys.argv[1:]:
        update_hooks_only()
        return
    ensure_backups()
    patch_property_contexts()
    patch_services_jar()
    patch_miui_services_jar()
    patch_framework_jar()
    # These patches were applied after malicious_pre was captured. Reapply
    # their idempotent transformations whenever the backend rebuilds its jars.
    import fix_brightness_and_otp as brightness
    import fix_ime_insets as ime
    brightness.patch_manufacturer_props()
    brightness.patch_brightness_jars()
    ime.patch_miui_services()
    ime.patch_miui_framework()
    ime.sync_gesture_line_overlay()
    clean_stale_art()
    print("ALL BACKEND PATCHES COMPLETED AND STRICTLY VERIFIED!")


if __name__ == "__main__":
    main()
