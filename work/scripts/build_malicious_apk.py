"""Build MaliciousSettings.apk (com.projectki.malicious) + privapp-permissions XML."""
from pathlib import Path
import hashlib
import struct
import sys
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_branding_overlay import (
    encode_string_pool,
    RES_XML_TYPE,
    RES_XML_START_NAMESPACE_TYPE,
    RES_XML_END_NAMESPACE_TYPE,
    RES_XML_START_ELEMENT_TYPE,
    RES_XML_END_ELEMENT_TYPE,
    RES_XML_RESOURCE_MAP_TYPE,
)
from patch_miuikamera import sign_apk_v2
import dex_mutator as dm

OUT_APK = Path("/home/kiki/port-rom/work/port/ROM/product/priv-app/MaliciousSettings/MaliciousSettings.apk")
OUT_PERM = Path("/home/kiki/port-rom/work/port/ROM/product/etc/permissions/privapp-permissions-malicious.xml")
SCRATCH = Path("/tmp/malicious_apk")


def uleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def align4(buf: bytearray) -> None:
    while len(buf) % 4:
        buf.append(0)


def build_manifest_axml(package_name="com.projectki.malicious") -> bytes:
    ns_uri = "http://schemas.android.com/apk/res/android"
    ns_prefix = "android"
    attr_names = [
        ("theme", 0x01010000),
        ("label", 0x01010001),
        ("name", 0x01010003),
        ("exported", 0x01010010),
        ("versionCode", 0x0101021B),
        ("versionName", 0x0101021C),
        ("minSdkVersion", 0x0101020C),
        ("targetSdkVersion", 0x01010270),
    ]
    other = [
        ns_prefix,
        ns_uri,
        "manifest",
        "package",
        "com.projectki.malicious",
        "1.0",
        "uses-sdk",
        "uses-permission",
        "android.permission.WRITE_SECURE_SETTINGS",
        "android.permission.REBOOT",
        "application",
        "Malicious",
        "activity",
        "com.projectki.malicious.MaliciousActivity",
        "intent-filter",
        "action",
        "com.projectki.malicious.SETTINGS",
        "category",
        "android.intent.category.DEFAULT",
    ]
    pool = [n for n, _ in attr_names] + other
    idx = {s: i for i, s in enumerate(pool)}
    manifest_pool = [package_name if s == "com.projectki.malicious" else s for s in pool]
    str_pool = encode_string_pool(manifest_pool, utf8=False)
    res_map = struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8, 8 + 4 * len(attr_names)) + struct.pack(
        f"<{len(attr_names)}I", *[rid for _, rid in attr_names]
    )
    chunks = [
        str_pool,
        res_map,
        struct.pack("<HHIIIII", RES_XML_START_NAMESPACE_TYPE, 16, 24, 1, 0xFFFFFFFF, idx[ns_prefix], idx[ns_uri]),
    ]

    def start_elem(line: int, name: str, attrs: list[tuple[int, int, int, int, int]]) -> bytes:
        body = struct.pack(
            "<HHIIIIIHHHHHH",
            RES_XML_START_ELEMENT_TYPE,
            16,
            36 + len(attrs) * 20,
            line,
            0xFFFFFFFF,
            0xFFFFFFFF,
            idx[name],
            0x0014,
            20,
            len(attrs),
            0,
            0,
            0,
        )
        for a_ns, a_name, a_raw, a_type, a_data in attrs:
            body += struct.pack("<IIIHBBI", a_ns, a_name, a_raw, 8, 0, a_type, a_data)
        return body

    def end_elem(line: int, name: str) -> bytes:
        return struct.pack("<HHIIIII", RES_XML_END_ELEMENT_TYPE, 16, 24, line, 0xFFFFFFFF, 0xFFFFFFFF, idx[name])

    T_STR, T_DEC, T_BOOL, T_REF = 0x03, 0x10, 0x12, 0x01
    u = idx[ns_uri]
    chunks.append(start_elem(2, "manifest", [
        (0xFFFFFFFF, idx["package"], idx["com.projectki.malicious"], T_STR, idx["com.projectki.malicious"]),
        (u, idx["versionCode"], 0xFFFFFFFF, T_DEC, 1),
        (u, idx["versionName"], idx["1.0"], T_STR, idx["1.0"]),
    ]))
    chunks.append(start_elem(3, "uses-sdk", [
        (u, idx["minSdkVersion"], 0xFFFFFFFF, T_DEC, 33),
        (u, idx["targetSdkVersion"], 0xFFFFFFFF, T_DEC, 35),
    ]))
    chunks.append(end_elem(3, "uses-sdk"))
    chunks.append(start_elem(4, "uses-permission", [
        (u, idx["name"], idx["android.permission.WRITE_SECURE_SETTINGS"], T_STR, idx["android.permission.WRITE_SECURE_SETTINGS"]),
    ]))
    chunks.append(end_elem(4, "uses-permission"))
    chunks.append(start_elem(4, "uses-permission", [
        (u, idx["name"], idx["android.permission.REBOOT"], T_STR, idx["android.permission.REBOOT"]),
    ]))
    chunks.append(end_elem(4, "uses-permission"))
    chunks.append(start_elem(5, "application", [
        (u, idx["label"], idx["Malicious"], T_STR, idx["Malicious"]),
        (u, idx["theme"], 0xFFFFFFFF, T_REF, 0x0103012B),  # Theme.DeviceDefault.Settings
    ]))
    chunks.append(start_elem(6, "activity", [
        (u, idx["name"], idx["com.projectki.malicious.MaliciousActivity"], T_STR, idx["com.projectki.malicious.MaliciousActivity"]),
        (u, idx["label"], idx["Malicious"], T_STR, idx["Malicious"]),
        (u, idx["exported"], 0xFFFFFFFF, T_BOOL, 0xFFFFFFFF),
    ]))
    chunks.append(start_elem(7, "intent-filter", []))
    chunks.append(start_elem(8, "action", [
        (u, idx["name"], idx["com.projectki.malicious.SETTINGS"], T_STR, idx["com.projectki.malicious.SETTINGS"]),
    ]))
    chunks.append(end_elem(8, "action"))
    chunks.append(start_elem(9, "category", [
        (u, idx["name"], idx["android.intent.category.DEFAULT"], T_STR, idx["android.intent.category.DEFAULT"]),
    ]))
    chunks.append(end_elem(9, "category"))
    chunks.append(end_elem(10, "intent-filter"))
    chunks.append(end_elem(11, "activity"))
    chunks.append(end_elem(12, "application"))
    chunks.append(end_elem(13, "manifest"))
    chunks.append(struct.pack("<HHIIIII", RES_XML_END_NAMESPACE_TYPE, 16, 24, 14, 0xFFFFFFFF, idx[ns_prefix], idx[ns_uri]))
    body = b"".join(chunks)
    return struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(body)) + body


def build_classes_dex() -> bytes:
    """Assemble a valid DEX file with MaliciousActivity."""
    strings = sorted([
        "<init>",
        "Bypass HyperOS Wait Timer",
        "Disable FLAG_SECURE",
        "I",
        "Izinkan screenshot & rekam layar di app terproteksi",
        "Landroid/content/ContentResolver;",
        "Landroid/content/Context;",
        "Landroid/os/Bundle;",
        "Landroid/preference/Preference$OnPreferenceChangeListener;",
        "Landroid/preference/Preference;",
        "Landroid/preference/PreferenceActivity;",
        "Landroid/preference/PreferenceGroup;",
        "Landroid/preference/PreferenceManager;",
        "Landroid/preference/PreferenceScreen;",
        "Landroid/preference/SwitchPreference;",
        "Landroid/preference/TwoStatePreference;",
        "Landroid/provider/Settings$Global;",
        "Landroid/provider/Settings$Secure;",
        "Lcom/projectki/malicious/MaliciousActivity;",
        "Ljava/lang/Boolean;",
        "Ljava/lang/CharSequence;",
        "Ljava/lang/Object;",
        "Ljava/lang/String;",
        "MaliciousActivity.java",
        "Sembunyikan status bootloader unlocked (Java/API)",
        "Skip countdown 10 detik pada prompt izin/ADB",
        "Spoof Bootloader",
        "Spoof Pixel XL khusus Google Photos (butuh reboot/force stop)",
        "Unlimited Google Photos Backup",
        "V",
        "Z",
        "addPreference",
        "booleanValue",
        "bypass_risk_timer",
        "createPreferenceScreen",
        "disable_flag_secure",
        "disable_secure_windowx",
        "equals",
        "getContentResolver",
        "getInt",
        "getKey",
        "getPreferenceManager",
        "ki_bypass_risk_timer",
        "ki_photos_spoof",
        "ki_spoof_bootloader",
        "onCreate",
        "onPreferenceChange",
        "photos_spoof",
        "putInt",
        "setChecked",
        "setKey",
        "setOnPreferenceChangeListener",
        "setPreferenceScreen",
        "setSummary",
        "setTitle",
        "spoof_bootloader",
    ])
    def shorty(ret: str, params: tuple[str, ...]) -> str:
        def ch(t: str) -> str:
            return "L" if t.startswith("L") else t
        return ch(ret) + "".join(ch(p) for p in params)

    proto_defs = [
        ("I", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I")),
        ("Landroid/content/ContentResolver;", ()),
        ("Landroid/preference/PreferenceManager;", ()),
        ("Landroid/preference/PreferenceScreen;", ("Landroid/content/Context;",)),
        ("Ljava/lang/String;", ()),
        ("V", ()),
        ("V", ("Landroid/content/Context;",)),
        ("V", ("Landroid/os/Bundle;",)),
        ("V", ("Landroid/preference/Preference$OnPreferenceChangeListener;",)),
        ("V", ("Landroid/preference/PreferenceScreen;",)),
        ("V", ("Ljava/lang/CharSequence;",)),
        ("V", ("Ljava/lang/String;",)),
        ("V", ("Z",)),
        ("Z", ()),
        ("Z", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I")),
        ("Z", ("Landroid/preference/Preference;",)),
        ("Z", ("Landroid/preference/Preference;", "Ljava/lang/Object;")),
        ("Z", ("Ljava/lang/Object;",)),
    ]
    strings = sorted(set(strings) | {shorty(*p) for p in proto_defs})
    s_idx = {s: i for i, s in enumerate(strings)}
    types = [s for s in strings if (s.startswith("L") and s.endswith(";")) or s in ("I", "V", "Z")]
    t_idx = {t: i for i, t in enumerate(types)}
    protos = sorted(proto_defs, key=lambda p: (t_idx[p[0]], tuple(t_idx[x] for x in p[1])))
    p_idx = {p: i for i, p in enumerate(protos)}

    method_defs = [
        ("Landroid/preference/Preference;", "getKey", ("Ljava/lang/String;", ())),
        ("Landroid/preference/Preference;", "setKey", ("V", ("Ljava/lang/String;",))),
        ("Landroid/preference/Preference;", "setOnPreferenceChangeListener", ("V", ("Landroid/preference/Preference$OnPreferenceChangeListener;",))),
        ("Landroid/preference/Preference;", "setSummary", ("V", ("Ljava/lang/CharSequence;",))),
        ("Landroid/preference/Preference;", "setTitle", ("V", ("Ljava/lang/CharSequence;",))),
        ("Landroid/preference/PreferenceActivity;", "<init>", ("V", ())),
        ("Landroid/preference/PreferenceActivity;", "getContentResolver", ("Landroid/content/ContentResolver;", ())),
        ("Landroid/preference/PreferenceActivity;", "getPreferenceManager", ("Landroid/preference/PreferenceManager;", ())),
        ("Landroid/preference/PreferenceActivity;", "onCreate", ("V", ("Landroid/os/Bundle;",))),
        ("Landroid/preference/PreferenceActivity;", "setPreferenceScreen", ("V", ("Landroid/preference/PreferenceScreen;",))),
        ("Landroid/preference/PreferenceGroup;", "addPreference", ("Z", ("Landroid/preference/Preference;",))),
        ("Landroid/preference/PreferenceManager;", "createPreferenceScreen", ("Landroid/preference/PreferenceScreen;", ("Landroid/content/Context;",))),
        ("Landroid/preference/SwitchPreference;", "<init>", ("V", ("Landroid/content/Context;",))),
        ("Landroid/preference/TwoStatePreference;", "setChecked", ("V", ("Z",))),
        ("Landroid/provider/Settings$Global;", "getInt", ("I", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I"))),
        ("Landroid/provider/Settings$Global;", "putInt", ("Z", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I"))),
        ("Landroid/provider/Settings$Secure;", "getInt", ("I", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I"))),
        ("Landroid/provider/Settings$Secure;", "putInt", ("Z", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I"))),
        ("Lcom/projectki/malicious/MaliciousActivity;", "<init>", ("V", ())),
        ("Lcom/projectki/malicious/MaliciousActivity;", "onCreate", ("V", ("Landroid/os/Bundle;",))),
        ("Lcom/projectki/malicious/MaliciousActivity;", "onPreferenceChange", ("Z", ("Landroid/preference/Preference;", "Ljava/lang/Object;"))),
        ("Ljava/lang/Boolean;", "booleanValue", ("Z", ())),
        ("Ljava/lang/String;", "equals", ("Z", ("Ljava/lang/Object;",))),
    ]
    methods = sorted(method_defs, key=lambda m: (t_idx[m[0]], s_idx[m[1]], p_idx[m[2]]))
    m_idx = {m: i for i, m in enumerate(methods)}

    # --- Build Dalvik code for the 3 methods ---
    def insn_10x(op: int) -> bytes:
        return struct.pack("<H", op)

    def insn_11n(op: int, vA: int, lit: int) -> bytes:
        return struct.pack("<BB", op, (vA & 0xF) | ((lit & 0xF) << 4))

    def insn_11x(op: int, vAA: int) -> bytes:
        return struct.pack("<BB", op, vAA)

    def insn_12x(op: int, vA: int, vB: int) -> bytes:
        return struct.pack("<BB", op, (vA & 0xF) | ((vB & 0xF) << 4))

    def insn_21c(op: int, vAA: int, idx_val: int) -> bytes:
        return struct.pack("<BBH", op, vAA, idx_val)

    def insn_22c(op: int, vA: int, vB: int, idx_val: int) -> bytes:
        return struct.pack("<BBH", op, (vA & 0xF) | ((vB & 0xF) << 4), idx_val)

    def insn_21t(op: int, vAA: int, offset16: int) -> bytes:
        return struct.pack("<BBh", op, vAA, offset16)

    def insn_22t(op: int, vA: int, vB: int, offset16: int) -> bytes:
        return struct.pack("<BBh", op, (vA & 0xF) | ((vB & 0xF) << 4), offset16)

    def insn_35c(op: int, method_i: int, regs: list[int]) -> bytes:
        c = len(regs)
        r = regs + [0] * (5 - c)
        return struct.pack("<BBHH", op, (c << 4) | (r[4] & 0xF), method_i,
                           (r[0] & 0xF) | ((r[1] & 0xF) << 4) | ((r[2] & 0xF) << 8) | ((r[3] & 0xF) << 12))

    # Method 1: <init>()V -> regs=1, ins=1, outs=1
    code_init = b"".join([
        insn_35c(0x70, m_idx[("Landroid/preference/PreferenceActivity;", "<init>", ("V", ()))], [0]),
        insn_10x(0x0E),  # return-void
    ])

    # Method 2: onCreate(Bundle)V -> regs=7 (v0..v4 local, v5=this, v6=bundle), ins=2, outs=3
    def add_switch(key: str, title: str, summary: str, setting_cls: str, setting_key: str) -> bytes:
        c = bytearray()
        c += insn_21c(0x22, 2, t_idx["Landroid/preference/SwitchPreference;"])  # new-instance v2
        c += insn_35c(0x70, m_idx[("Landroid/preference/SwitchPreference;", "<init>", ("V", ("Landroid/content/Context;",)))], [2, 5])
        c += insn_21c(0x1A, 3, s_idx[key])
        c += insn_35c(0x6E, m_idx[("Landroid/preference/Preference;", "setKey", ("V", ("Ljava/lang/String;",)))], [2, 3])
        c += insn_21c(0x1A, 3, s_idx[title])
        c += insn_35c(0x6E, m_idx[("Landroid/preference/Preference;", "setTitle", ("V", ("Ljava/lang/CharSequence;",)))], [2, 3])
        c += insn_21c(0x1A, 3, s_idx[summary])
        c += insn_35c(0x6E, m_idx[("Landroid/preference/Preference;", "setSummary", ("V", ("Ljava/lang/CharSequence;",)))], [2, 3])
        c += insn_21c(0x1A, 3, s_idx[setting_key])
        c += insn_11n(0x12, 4, 0)  # const/4 v4, 0
        c += insn_35c(0x71, m_idx[(setting_cls, "getInt", ("I", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I")))], [1, 3, 4])
        c += insn_11x(0x0A, 3)  # move-result v3
        c += insn_21t(0x38, 3, 4)  # if-eqz v3, +4 (skip const/4 v4,1 + goto +1 -> wait: 38:2units, 12:1unit, 28:1unit => +4)
        c += insn_11n(0x12, 4, 1)  # const/4 v4, 1 (v4 is already 0 if skipped)
        c += insn_35c(0x6E, m_idx[("Landroid/preference/TwoStatePreference;", "setChecked", ("V", ("Z",)))], [2, 4])
        c += insn_35c(0x6E, m_idx[("Landroid/preference/Preference;", "setOnPreferenceChangeListener", ("V", ("Landroid/preference/Preference$OnPreferenceChangeListener;",)))], [2, 5])
        c += insn_35c(0x6E, m_idx[("Landroid/preference/PreferenceGroup;", "addPreference", ("Z", ("Landroid/preference/Preference;",)))], [0, 2])
        return bytes(c)

    # Check if-eqz offset: insn_21t (2 units) + insn_11n (1 unit) = 3 units! So offset16 = 3!
    def add_switch_fixed(key: str, title: str, summary: str, setting_cls: str, setting_key: str) -> bytes:
        c = bytearray()
        c += insn_21c(0x22, 2, t_idx["Landroid/preference/SwitchPreference;"])
        c += insn_35c(0x70, m_idx[("Landroid/preference/SwitchPreference;", "<init>", ("V", ("Landroid/content/Context;",)))], [2, 5])
        c += insn_21c(0x1A, 3, s_idx[key])
        c += insn_35c(0x6E, m_idx[("Landroid/preference/Preference;", "setKey", ("V", ("Ljava/lang/String;",)))], [2, 3])
        c += insn_21c(0x1A, 3, s_idx[title])
        c += insn_35c(0x6E, m_idx[("Landroid/preference/Preference;", "setTitle", ("V", ("Ljava/lang/CharSequence;",)))], [2, 3])
        c += insn_21c(0x1A, 3, s_idx[summary])
        c += insn_35c(0x6E, m_idx[("Landroid/preference/Preference;", "setSummary", ("V", ("Ljava/lang/CharSequence;",)))], [2, 3])
        c += insn_21c(0x1A, 3, s_idx[setting_key])
        c += insn_11n(0x12, 4, 0)
        c += insn_35c(0x71, m_idx[(setting_cls, "getInt", ("I", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I")))], [1, 3, 4])
        c += insn_11x(0x0A, 3)
        c += insn_21t(0x38, 3, 3)  # if-eqz v3, +3 (2+1 units -> lands on setChecked)
        c += insn_11n(0x12, 4, 1)
        c += insn_35c(0x6E, m_idx[("Landroid/preference/TwoStatePreference;", "setChecked", ("V", ("Z",)))], [2, 4])
        c += insn_35c(0x6E, m_idx[("Landroid/preference/Preference;", "setOnPreferenceChangeListener", ("V", ("Landroid/preference/Preference$OnPreferenceChangeListener;",)))], [2, 5])
        c += insn_35c(0x6E, m_idx[("Landroid/preference/PreferenceGroup;", "addPreference", ("Z", ("Landroid/preference/Preference;",)))], [0, 2])
        return bytes(c)

    code_oncreate = bytearray()
    code_oncreate += insn_35c(0x6F, m_idx[("Landroid/preference/PreferenceActivity;", "onCreate", ("V", ("Landroid/os/Bundle;",)))], [5, 6])
    code_oncreate += insn_35c(0x6E, m_idx[("Landroid/preference/PreferenceActivity;", "getPreferenceManager", ("Landroid/preference/PreferenceManager;", ()))], [5])
    code_oncreate += insn_11x(0x0C, 0)  # v0 = pm
    code_oncreate += insn_35c(0x6E, m_idx[("Landroid/preference/PreferenceManager;", "createPreferenceScreen", ("Landroid/preference/PreferenceScreen;", ("Landroid/content/Context;",)))], [0, 5])
    code_oncreate += insn_11x(0x0C, 0)  # v0 = screen
    code_oncreate += insn_35c(0x6E, m_idx[("Landroid/preference/PreferenceActivity;", "getContentResolver", ("Landroid/content/ContentResolver;", ()))], [5])
    code_oncreate += insn_11x(0x0C, 1)  # v1 = cr
    code_oncreate += add_switch_fixed("disable_flag_secure", "Disable FLAG_SECURE", "Izinkan screenshot & rekam layar di app terproteksi", "Landroid/provider/Settings$Secure;", "disable_secure_windowx")
    code_oncreate += add_switch_fixed("photos_spoof", "Unlimited Google Photos Backup", "Spoof Pixel XL khusus Google Photos (butuh reboot/force stop)", "Landroid/provider/Settings$Global;", "ki_photos_spoof")
    code_oncreate += add_switch_fixed("bypass_risk_timer", "Bypass HyperOS Wait Timer", "Skip countdown 10 detik pada prompt izin/ADB", "Landroid/provider/Settings$Global;", "ki_bypass_risk_timer")
    code_oncreate += add_switch_fixed("spoof_bootloader", "Spoof Bootloader", "Sembunyikan status bootloader unlocked (Java/API)", "Landroid/provider/Settings$Global;", "ki_spoof_bootloader")
    code_oncreate += insn_35c(0x6E, m_idx[("Landroid/preference/PreferenceActivity;", "setPreferenceScreen", ("V", ("Landroid/preference/PreferenceScreen;",)))], [5, 0])
    code_oncreate += insn_10x(0x0E)  # return-void

    # Method 3: onPreferenceChange(Preference, Object)Z -> regs=7 (v0..v3 local, v4=this, v5=pref, v6=newVal), ins=3, outs=3
    code_onpref = bytearray()
    code_onpref += insn_22c(0x1F, 6, 6, t_idx["Ljava/lang/Boolean;"])  # check-cast v6, Boolean? Wait: 1F is check-cast vAA, type@BBBB -> insn_21c!
    # Fix: check-cast is 21c (op=0x1F, vAA=6, type_idx)!
    code_onpref = bytearray()
    code_onpref += insn_21c(0x1F, 6, t_idx["Ljava/lang/Boolean;"])
    code_onpref += insn_35c(0x6E, m_idx[("Ljava/lang/Boolean;", "booleanValue", ("Z", ()))], [6])
    code_onpref += insn_11x(0x0A, 0)  # v0 = int (0 or 1)
    code_onpref += insn_35c(0x6E, m_idx[("Landroid/preference/Preference;", "getKey", ("Ljava/lang/String;", ()))], [5])
    code_onpref += insn_11x(0x0C, 1)  # v1 = key
    code_onpref += insn_35c(0x6E, m_idx[("Landroid/preference/PreferenceActivity;", "getContentResolver", ("Landroid/content/ContentResolver;", ()))], [4])
    code_onpref += insn_11x(0x0C, 2)  # v2 = cr

    # branch 1: disable_flag_secure
    b1 = bytearray()
    b1 += insn_21c(0x1A, 3, s_idx["disable_secure_windowx"])
    b1 += insn_35c(0x71, m_idx[("Landroid/provider/Settings$Secure;", "putInt", ("Z", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I")))], [2, 3, 0])
    b1 += insn_11n(0x12, 0, 1)
    b1 += insn_11x(0x0F, 0)  # return v0

    code_onpref += insn_21c(0x1A, 3, s_idx["disable_flag_secure"])
    code_onpref += insn_35c(0x6E, m_idx[("Ljava/lang/String;", "equals", ("Z", ("Ljava/lang/Object;",)))], [1, 3])
    code_onpref += insn_11x(0x0A, 3)
    code_onpref += insn_21t(0x38, 3, 2 + len(b1) // 2)  # if-eqz v3, skip b1
    code_onpref += b1

    # branch 2: photos_spoof
    b2 = bytearray()
    b2 += insn_21c(0x1A, 3, s_idx["ki_photos_spoof"])
    b2 += insn_35c(0x71, m_idx[("Landroid/provider/Settings$Global;", "putInt", ("Z", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I")))], [2, 3, 0])
    b2 += insn_11n(0x12, 0, 1)
    b2 += insn_11x(0x0F, 0)

    code_onpref += insn_21c(0x1A, 3, s_idx["photos_spoof"])
    code_onpref += insn_35c(0x6E, m_idx[("Ljava/lang/String;", "equals", ("Z", ("Ljava/lang/Object;",)))], [1, 3])
    code_onpref += insn_11x(0x0A, 3)
    code_onpref += insn_21t(0x38, 3, 2 + len(b2) // 2)
    code_onpref += b2

    # branch 3: bypass_risk_timer
    b3 = bytearray()
    b3 += insn_21c(0x1A, 3, s_idx["ki_bypass_risk_timer"])
    b3 += insn_35c(0x71, m_idx[("Landroid/provider/Settings$Global;", "putInt", ("Z", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I")))], [2, 3, 0])
    b3 += insn_11n(0x12, 0, 1)
    b3 += insn_11x(0x0F, 0)

    code_onpref += insn_21c(0x1A, 3, s_idx["bypass_risk_timer"])
    code_onpref += insn_35c(0x6E, m_idx[("Ljava/lang/String;", "equals", ("Z", ("Ljava/lang/Object;",)))], [1, 3])
    code_onpref += insn_11x(0x0A, 3)
    code_onpref += insn_21t(0x38, 3, 2 + len(b3) // 2)
    code_onpref += b3

    # branch 4 (else): spoof_bootloader
    code_onpref += insn_21c(0x1A, 3, s_idx["ki_spoof_bootloader"])
    code_onpref += insn_35c(0x71, m_idx[("Landroid/provider/Settings$Global;", "putInt", ("Z", ("Landroid/content/ContentResolver;", "Ljava/lang/String;", "I")))], [2, 3, 0])
    code_onpref += insn_11n(0x12, 0, 1)
    code_onpref += insn_11x(0x0F, 0)

    # --- Serialize DEX ---
    out = bytearray(0x70)  # header placeholder
    string_ids_off = len(out)
    out += bytearray(4 * len(strings))
    type_ids_off = len(out)
    out += bytearray(4 * len(types))
    proto_ids_off = len(out)
    out += bytearray(12 * len(protos))
    method_ids_off = len(out)
    out += bytearray(8 * len(methods))
    class_defs_off = len(out)
    out += bytearray(32)  # 1 class

    data_off = len(out)

    # type_lists for protos with params and interfaces
    type_list_off = {}
    for p in protos:
        if p[1] and p[1] not in type_list_off:
            align4(out)
            type_list_off[p[1]] = len(out)
            out += struct.pack("<I", len(p[1])) + struct.pack(f"<{len(p[1])}H", *[t_idx[x] for x in p[1]])

    iface_tuple = ("Landroid/preference/Preference$OnPreferenceChangeListener;",)
    if iface_tuple not in type_list_off:
        align4(out)
        type_list_off[iface_tuple] = len(out)
        out += struct.pack("<IH", 1, t_idx[iface_tuple[0]])

    # string_data_items
    str_data_offs = []
    for s in strings:
        str_data_offs.append(len(out))
        b = s.encode("utf-8")
        out += uleb128(len(s)) + b + b"\x00"

    # code_items
    def write_code(regs: int, ins: int, outs: int, code_bytes: bytes) -> int:
        align4(out)
        off = len(out)
        out.extend(struct.pack("<HHHHII", regs, ins, outs, 0, 0, len(code_bytes) // 2))
        out.extend(code_bytes)
        return off

    off_init = write_code(1, 1, 1, code_init)
    off_oncreate = write_code(7, 2, 3, bytes(code_oncreate))
    off_onpref = write_code(7, 3, 3, bytes(code_onpref))

    # class_data_item (0 static, 0 instance fields, 1 direct method, 2 virtual methods)
    class_data_off = len(out)
    out += uleb128(0) + uleb128(0) + uleb128(1) + uleb128(2)
    # direct: <init>
    m_init = m_idx[("Lcom/projectki/malicious/MaliciousActivity;", "<init>", ("V", ()))]
    out += uleb128(m_init) + uleb128(0x10001) + uleb128(off_init)
    # virtual: onCreate, onPreferenceChange
    m_oc = m_idx[("Lcom/projectki/malicious/MaliciousActivity;", "onCreate", ("V", ("Landroid/os/Bundle;",)))]
    m_op = m_idx[("Lcom/projectki/malicious/MaliciousActivity;", "onPreferenceChange", ("Z", ("Landroid/preference/Preference;", "Ljava/lang/Object;")))]
    out += uleb128(m_oc) + uleb128(0x0004) + uleb128(off_oncreate)
    out += uleb128(m_op - m_oc) + uleb128(0x0001) + uleb128(off_onpref)

    # map_list
    align4(out)
    map_off = len(out)
    map_items = sorted([
        (0x0000, 1, 0),
        (0x0001, len(strings), string_ids_off),
        (0x0002, len(types), type_ids_off),
        (0x0003, len(protos), proto_ids_off),
        (0x0005, len(methods), method_ids_off),
        (0x0006, 1, class_defs_off),
        (0x1000, 1, map_off),
        (0x1001, len(type_list_off), min(type_list_off.values())),
        (0x2000, 1, class_data_off),
        (0x2001, 3, off_init),
        (0x2002, len(strings), str_data_offs[0]),
    ], key=lambda x: x[2])
    out += struct.pack("<I", len(map_items))
    for mt, mc, mo in map_items:
        out += struct.pack("<HHII", mt, 0, mc, mo)

    file_size = len(out)
    # Patch tables
    for i, so in enumerate(str_data_offs):
        struct.pack_into("<I", out, string_ids_off + i * 4, so)
    for i, t in enumerate(types):
        struct.pack_into("<I", out, type_ids_off + i * 4, s_idx[t])
    for i, p in enumerate(protos):
        struct.pack_into("<III", out, proto_ids_off + i * 12, s_idx[shorty(*p)], t_idx[p[0]], type_list_off.get(p[1], 0))
    for i, (cls, name, proto) in enumerate(methods):
        struct.pack_into("<HHI", out, method_ids_off + i * 8, t_idx[cls], p_idx[proto], s_idx[name])
    struct.pack_into(
        "<IIIIIIII",
        out,
        class_defs_off,
        t_idx["Lcom/projectki/malicious/MaliciousActivity;"],
        0x0001,  # PUBLIC
        t_idx["Landroid/preference/PreferenceActivity;"],
        type_list_off[iface_tuple],
        s_idx["MaliciousActivity.java"],
        0,  # annotations
        class_data_off,
        0,  # static_values
    )

    # Header
    struct.pack_into(
        "<8sI20s20I",
        out,
        0,
        b"dex\n035\x00",
        0,
        b"\x00" * 20,
        file_size,
        0x70,
        0x12345678,
        0,
        0,
        map_off,
        len(strings),
        string_ids_off,
        len(types),
        type_ids_off,
        len(protos),
        proto_ids_off,
        0,
        0,
        len(methods),
        method_ids_off,
        1,
        class_defs_off,
        file_size - data_off,
        data_off,
    )
    out[12:32] = hashlib.sha1(out[32:]).digest()
    struct.pack_into("<I", out, 8, zlib.adler32(out[12:]) & 0xFFFFFFFF)
    return bytes(out)


ACT = "Lcom/projectki/malicious/MaliciousActivity;"
PREF_ACT = "Landroid/preference/PreferenceActivity;"
PREF = "Landroid/preference/Preference;"
TWO_STATE = "Landroid/preference/TwoStatePreference;"
SWITCH = "Landroid/preference/SwitchPreference;"
PREF_GROUP = "Landroid/preference/PreferenceGroup;"
PREF_MGR = "Landroid/preference/PreferenceManager;"
PREF_SCREEN = "Landroid/preference/PreferenceScreen;"
CTX = "Landroid/content/Context;"
CR = "Landroid/content/ContentResolver;"
CS = "Ljava/lang/CharSequence;"
STR = "Ljava/lang/String;"
OBJ = "Ljava/lang/Object;"
BOOL = "Ljava/lang/Boolean;"
BUILDER = "Landroid/app/AlertDialog$Builder;"
OCL = "Landroid/content/DialogInterface$OnClickListener;"
DIALOG = "Landroid/content/DialogInterface;"
PM = "Landroid/os/PowerManager;"
GLOBAL = "Landroid/provider/Settings$Global;"
SECURE = "Landroid/provider/Settings$Secure;"
OPCL = "Landroid/preference/Preference$OnPreferenceChangeListener;"

# pref_key, title, summary, setting_cls, setting_key, action
#   action: None | ("reboot", msg) | ("forcestop", msg)
FEATURES = [
    ("disable_flag_secure", "Disable FLAG_SECURE",
     "Izinkan screenshot & rekam layar di app terproteksi",
     SECURE, "disable_secure_windowx", None),
    ("photos_spoof", "Unlimited Google Photos Backup",
     "Spoof Pixel XL khusus Google Photos (butuh reboot/force stop)",
     GLOBAL, "ki_photos_spoof", None),
    ("bypass_risk_timer", "Bypass HyperOS Wait Timer",
     "Skip countdown 10 detik pada prompt izin/ADB",
     GLOBAL, "ki_bypass_risk_timer", None),
    ("spoof_bootloader", "Spoof Bootloader",
     "Sembunyikan status bootloader unlocked (Java/API)",
     GLOBAL, "ki_spoof_bootloader", None),
    ("ki_hide_dev", "Hide Developer Options & USB Debugging",
     "Sembunyikan status USB debugging & Dev Options dari aplikasi (bank/e-wallet)",
     GLOBAL, "ki_hide_dev", None),
    ("ki_call_rec", "Unlock Call Recording",
     "Aktifkan perekaman panggilan yang terkunci region",
     GLOBAL, "ki_call_rec", ("reboot", "Call recording needs a reboot to take effect.")),
    ("ki_vol_steps", "Fine Volume Steps",
     "Volume media 200 step; system/alarm 30 dan panggilan 20",
     GLOBAL, "ki_vol_steps", ("reboot", "Fine volume steps need a reboot to take effect.")),
]


def build_classes_dex_v2() -> bytes:
    """Assemble MaliciousActivity via DexBuilder (switches + reboot dialog)."""
    db = dm.DexBuilder()

    # <init>()V : super PreferenceActivity.<init>
    a_init = dm.Asm(db)
    a_init.invoke_direct([0], PREF_ACT, "<init>", "V", ())
    a_init.return_void()

    # onCreate(Bundle)V : regs=8 (v6=this, v7=bundle), outs=3
    oc = dm.Asm(db)
    oc.invoke_super([6, 7], PREF_ACT, "onCreate", "V", ("Landroid/os/Bundle;",))
    oc.invoke_virtual([6], PREF_ACT, "getPreferenceManager", PREF_MGR, ())
    oc.move_result_obj(0)
    oc.invoke_virtual([0, 6], PREF_MGR, "createPreferenceScreen", PREF_SCREEN, (CTX,))
    oc.move_result_obj(0)                    # v0 = screen
    oc.invoke_virtual([6], PREF_ACT, "getContentResolver", CR, ())
    oc.move_result_obj(1)                    # v1 = cr
    for i, (pkey, title, summary, scls, skey, _act) in enumerate(FEATURES):
        oc.new_instance(2, SWITCH)
        oc.invoke_direct([2, 6], SWITCH, "<init>", "V", (CTX,))
        oc.const_str(3, pkey)
        oc.invoke_virtual([2, 3], PREF, "setKey", "V", (STR,))
        oc.const_str(3, title)
        oc.invoke_virtual([2, 3], PREF, "setTitle", "V", (CS,))
        oc.const_str(3, summary)
        oc.invoke_virtual([2, 3], PREF, "setSummary", "V", (CS,))
        oc.const_str(3, skey)
        oc.const_4(4, 0)
        oc.invoke_static([1, 3, 4], scls, "getInt", "I", (CR, STR, "I"))
        oc.move_result(3)                    # v3 = current value
        oc.const_4(4, 0)
        oc.if_eqz(3, f"off_{i}")
        oc.const_4(4, 1)
        oc.label(f"off_{i}")
        oc.invoke_virtual([2, 4], TWO_STATE, "setChecked", "V", ("Z",))
        oc.invoke_virtual([2, 6], PREF, "setOnPreferenceChangeListener", "V", (OPCL,))
        oc.invoke_virtual([0, 2], PREF_GROUP, "addPreference", "Z", (PREF,))
    oc.invoke_virtual([6, 0], PREF_ACT, "setPreferenceScreen", "V", (PREF_SCREEN,))
    oc.return_void()

    # onPreferenceChange(Preference, Object)Z : regs=10 (v7=this, v8=pref, v9=obj), outs=3
    op = dm.Asm(db)
    op.check_cast(9, BOOL)
    op.invoke_virtual([9], BOOL, "booleanValue", "Z", ())
    op.move_result(0)                        # v0 = int (0/1)
    op.invoke_virtual([8], PREF, "getKey", STR, ())
    op.move_result_obj(1)                    # v1 = key
    op.invoke_virtual([7], PREF_ACT, "getContentResolver", CR, ())
    op.move_result_obj(2)                    # v2 = cr
    for i, (pkey, _title, _summary, scls, skey, act) in enumerate(FEATURES):
        op.const_str(3, pkey)
        op.invoke_virtual([1, 3], STR, "equals", "Z", (OBJ,))
        op.move_result(3)
        op.if_eqz(3, f"next_{i}")
        op.const_str(3, skey)
        op.invoke_static([2, 3, 0], scls, "putInt", "Z", (CR, STR, "I"))
        if act is not None:
            kind, msg = act
            op.const_str(3, msg)
            meth = "showRebootDialog" if kind == "reboot" else "showForceStopDialog"
            op.invoke_direct([7, 3], ACT, meth, "V", (STR,))
        op.const_4(3, 1)
        op.return_val(3)
        op.label(f"next_{i}")
    op.const_4(0, 0)
    op.return_val(0)

    # showRebootDialog(String)V : regs=6 (v4=this, v5=msg), outs=3
    srd = dm.Asm(db)
    srd.new_instance(0, BUILDER)
    srd.invoke_direct([0, 4], BUILDER, "<init>", "V", (CTX,))
    srd.const_str(1, "Reboot required")
    srd.invoke_virtual([0, 1], BUILDER, "setTitle", BUILDER, (CS,))
    srd.move_result_obj(0)
    srd.invoke_virtual([0, 5], BUILDER, "setMessage", BUILDER, (CS,))
    srd.move_result_obj(0)
    srd.const_str(1, "Reboot now")
    srd.invoke_virtual([0, 1, 4], BUILDER, "setPositiveButton", BUILDER, (CS, OCL))
    srd.move_result_obj(0)
    srd.const_str(1, "Later")
    srd.const_4(2, 0)
    srd.invoke_virtual([0, 1, 2], BUILDER, "setNegativeButton", BUILDER, (CS, OCL))
    srd.move_result_obj(0)
    srd.invoke_virtual([0], BUILDER, "show", "Landroid/app/AlertDialog;", ())
    srd.return_void()

    # showForceStopDialog(String)V : regs=6 (v4=this, v5=msg), outs=3
    sfd = dm.Asm(db)
    sfd.new_instance(0, BUILDER)
    sfd.invoke_direct([0, 4], BUILDER, "<init>", "V", (CTX,))
    sfd.const_str(1, "Restart required")
    sfd.invoke_virtual([0, 1], BUILDER, "setTitle", BUILDER, (CS,))
    sfd.move_result_obj(0)
    sfd.invoke_virtual([0, 5], BUILDER, "setMessage", BUILDER, (CS,))
    sfd.move_result_obj(0)
    sfd.const_str(1, "OK")
    sfd.const_4(2, 0)
    sfd.invoke_virtual([0, 1, 2], BUILDER, "setPositiveButton", BUILDER, (CS, OCL))
    sfd.move_result_obj(0)
    sfd.invoke_virtual([0], BUILDER, "show", "Landroid/app/AlertDialog;", ())
    sfd.return_void()

    # onClick(DialogInterface, int)V : regs=5 (v2=this, v3=dialog, v4=which), outs=2
    ock = dm.Asm(db)
    ock.const_str(0, "power")
    ock.invoke_virtual([2, 0], CTX, "getSystemService", OBJ, (STR,))
    ock.move_result_obj(0)
    ock.check_cast(0, PM)
    ock.const_4(1, 0)
    ock.invoke_virtual([0, 1], PM, "reboot", "V", (STR,))
    ock.return_void()

    direct = [
        {"name": "<init>", "ret": "V", "params": (), "acc": 0x10001, "static": False, "regs": 1, "outs": 1, "emit": a_init.assemble},
        {"name": "showRebootDialog", "ret": "V", "params": (STR,), "acc": 0x2, "static": False, "regs": 6, "outs": 3, "emit": srd.assemble},
        {"name": "showForceStopDialog", "ret": "V", "params": (STR,), "acc": 0x2, "static": False, "regs": 6, "outs": 3, "emit": sfd.assemble},
    ]
    virtual = [
        {"name": "onCreate", "ret": "V", "params": ("Landroid/os/Bundle;",), "acc": 0x1, "static": False, "regs": 8, "outs": 3, "emit": oc.assemble},
        {"name": "onPreferenceChange", "ret": "Z", "params": (PREF, OBJ), "acc": 0x1, "static": False, "regs": 10, "outs": 3, "emit": op.assemble},
        {"name": "onClick", "ret": "V", "params": (DIALOG, "I"), "acc": 0x1, "static": False, "regs": 5, "outs": 2, "emit": ock.assemble},
    ]
    db.add_class(ACT, PREF_ACT, 0x1, direct_methods=direct, virtual_methods=virtual,
                 interfaces=[OPCL, OCL])
    raw = db.build()
    dm.verify_dex_strict(raw)
    return raw


def main() -> None:
    SCRATCH.mkdir(parents=True, exist_ok=True)
    dex_bytes = build_classes_dex_v2()
    (SCRATCH / "classes.dex").write_bytes(dex_bytes)
    manifest_bytes = build_manifest_axml()
    unsigned_apk = SCRATCH / "unsigned.apk"
    with zipfile.ZipFile(unsigned_apk, "w") as z:
        for name, data, comp in [
            ("AndroidManifest.xml", manifest_bytes, zipfile.ZIP_DEFLATED),
            ("classes.dex", dex_bytes, zipfile.ZIP_STORED),
        ]:
            zi = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
            zi.compress_type = comp
            z.writestr(zi, data)

    OUT_APK.parent.mkdir(parents=True, exist_ok=True)
    import subprocess
    # OUT_APK is under work/port/ROM/product/priv-app; keep signing material
    # outside the ROM tree so it is never copied into an image or ZIP.
    keys = Path(__file__).resolve().parents[1] / "keys/malicious"
    keys.mkdir(parents=True, exist_ok=True, mode=0o700)
    key, cert = keys / "signing-key.pem", keys / "signing-cert.der"
    if not key.exists() and not cert.exists():
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(key), "-out", str(cert), "-outform", "DER",
                        "-days", "10000", "-subj", "/CN=Project Ki Malicious Settings"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        key.chmod(0o600)
    assert key.exists() and cert.exists(), "Signing key/cert pair incomplete"
    sign_apk_v2(unsigned_apk, OUT_APK, signing_key=key, signing_cert=cert)

    OUT_PERM.parent.mkdir(parents=True, exist_ok=True)
    OUT_PERM.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<permissions>\n'
        '    <privapp-permissions package="com.projectki.malicious">\n'
        '        <permission name="android.permission.WRITE_SECURE_SETTINGS"/>\n'
        '        <permission name="android.permission.REBOOT"/>\n'
        '    </privapp-permissions>\n'
        '</permissions>\n'
    )
    print("Built:", OUT_APK, OUT_APK.stat().st_size, "bytes")
    print("Wrote:", OUT_PERM)


if __name__ == "__main__":
    main()
