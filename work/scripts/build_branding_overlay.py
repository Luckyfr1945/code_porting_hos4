"""Build a static RRO overlay APK for com.android.settings to brand Xiaomi HyperOS as Project Ki."""
from pathlib import Path
import struct
import subprocess
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from patch_miuikamera import sign_apk_v2

OUT_APK = Path("/home/kiki/port-rom/work/port/ROM/product/overlay/ProjectKiSettingsOverlay.apk")
TITLE_FONT = Path("/home/kiki/port-rom/work/port/ROM/system/system/fonts/SourceSansPro-Bold.ttf")
SUB_FONT = Path("/home/kiki/port-rom/work/port/ROM/system/system/fonts/SourceSansPro-SemiBold.ttf")
SCRATCH = Path("/tmp/projectki_overlay")

DRAWABLE_NAMES = [
    "xiaomi_os_logo",
    "xiaomi_os_logo_new",
    "xiaomi_os_logo_new_lite",
    "miui_version_logo",
]

# ResTable / AXML chunk types
RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_TYPE = 0x0002
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_TABLE_PACKAGE_TYPE = 0x0200
RES_TABLE_TYPE_TYPE = 0x0201
RES_TABLE_TYPE_SPEC_TYPE = 0x0202


def encode_string_pool(strings: list[str], utf8: bool = True) -> bytes:
    """Encode an Android ResStringPool chunk."""
    flags = 0x100 if utf8 else 0x000
    encoded = []
    offsets = []
    cur = 0
    for s in strings:
        offsets.append(cur)
        if utf8:
            b = s.encode("utf-8")
            u16_len = len(s.encode("utf-16-le")) // 2
            u8_len = len(b)
            # length encoding (assume < 128 for our short strings)
            hdr = bytes([u16_len, u8_len]) if (u16_len < 128 and u8_len < 128) else (
                (bytes([0x80 | (u16_len >> 8), u16_len & 0xFF]) if u16_len >= 128 else bytes([u16_len]))
                + (bytes([0x80 | (u8_len >> 8), u8_len & 0xFF]) if u8_len >= 128 else bytes([u8_len]))
            )
            item = hdr + b + b"\x00"
        else:
            b = s.encode("utf-16-le")
            u16_len = len(b) // 2
            item = struct.pack("<H", u16_len) + b + b"\x00\x00"
        encoded.append(item)
        cur += len(item)

    raw_strings = b"".join(encoded)
    while len(raw_strings) % 4 != 0:
        raw_strings += b"\x00"

    header_size = 28
    strings_start = header_size + 4 * len(strings)
    chunk_size = strings_start + len(raw_strings)
    header = struct.pack(
        "<HHIIIIII",
        RES_STRING_POOL_TYPE,
        header_size,
        chunk_size,
        len(strings),
        0,  # styleCount
        flags,
        strings_start,
        0,  # stylesStart
    )
    return header + struct.pack(f"<{len(strings)}I", *offsets) + raw_strings


def build_manifest_axml(
    package: str = "com.projectki.settings.overlay",
    target: str = "com.android.settings",
    is_static: bool = True,
    priority: int = 999,
) -> bytes:
    """Build compiled binary AndroidManifest.xml for static or dynamic RRO."""
    ns_uri = "http://schemas.android.com/apk/res/android"
    ns_prefix = "android"
    # Attributes with Android resource IDs must appear first in string pool,
    # sorted ascending by resource ID so ParsingPackageUtils.parseOverlay() matches them!
    attr_names = [
        ("hasCode", 0x0101000C),
        ("priority", 0x0101001C),
        ("targetPackage", 0x01010021),
        ("versionCode", 0x0101021B),
        ("versionName", 0x0101021C),
        ("isStatic", 0x0101055A),
    ]
    other_strings = [
        ns_prefix,
        ns_uri,
        "manifest",
        "package",
        package,
        "1.0",
        "overlay",
        target,
        "application",
    ]
    pool_strings = [name for name, _ in attr_names] + other_strings
    idx = {s: i for i, s in enumerate(pool_strings)}

    str_pool = encode_string_pool(pool_strings, utf8=False)
    res_map_ids = [rid for _, rid in attr_names]
    res_map = struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8, 8 + 4 * len(res_map_ids)) + struct.pack(
        f"<{len(res_map_ids)}I", *res_map_ids
    )

    chunks = [str_pool, res_map]

    # StartNamespace
    chunks.append(
        struct.pack(
            "<HHIIIII",
            RES_XML_START_NAMESPACE_TYPE,
            16,
            24,
            1,
            0xFFFFFFFF,
            idx[ns_prefix],
            idx[ns_uri],
        )
    )

    def start_elem(line: int, name: str, attrs: list[tuple[int, int, int, int, int]]) -> bytes:
        # attrs: list of (ns_idx, name_idx, raw_val_idx, res_type, data)
        header_size = 16
        attr_size = 20
        chunk_size = 36 + len(attrs) * attr_size
        body = struct.pack(
            "<HHIIIIIHHHHHH",
            RES_XML_START_ELEMENT_TYPE,
            header_size,
            chunk_size,
            line,
            0xFFFFFFFF,
            0xFFFFFFFF,  # ns
            idx[name],
            0x0014,  # attributeStart
            attr_size,
            len(attrs),
            0,  # idIndex
            0,  # classIndex
            0,  # styleIndex
        )
        for a_ns, a_name, a_raw, a_type, a_data in attrs:
            body += struct.pack("<IIIHBBI", a_ns, a_name, a_raw, 8, 0, a_type, a_data)
        return body

    def end_elem(line: int, name: str) -> bytes:
        return struct.pack(
            "<HHIIIII",
            RES_XML_END_ELEMENT_TYPE,
            16,
            24,
            line,
            0xFFFFFFFF,
            0xFFFFFFFF,
            idx[name],
        )

    TYPE_STRING = 0x03
    TYPE_INT_DEC = 0x10
    TYPE_INT_BOOLEAN = 0x12

    # <manifest android:versionCode="1" android:versionName="1.0" package="...">
    chunks.append(
        start_elem(
            2,
            "manifest",
            [
                (idx[ns_uri], idx["versionCode"], 0xFFFFFFFF, TYPE_INT_DEC, 1),
                (idx[ns_uri], idx["versionName"], idx["1.0"], TYPE_STRING, idx["1.0"]),
                (0xFFFFFFFF, idx["package"], idx[package], TYPE_STRING, idx[package]),
            ],
        )
    )
    # <overlay android:priority="..." android:targetPackage="..." android:isStatic="..."/>
    chunks.append(
        start_elem(
            3,
            "overlay",
            [
                (idx[ns_uri], idx["priority"], 0xFFFFFFFF, TYPE_INT_DEC, priority),
                (idx[ns_uri], idx["targetPackage"], idx[target], TYPE_STRING, idx[target]),
                (idx[ns_uri], idx["isStatic"], 0xFFFFFFFF, TYPE_INT_BOOLEAN, 0xFFFFFFFF if is_static else 0),
            ],
        )
    )
    chunks.append(end_elem(3, "overlay"))
    # <application android:hasCode="false"/>
    chunks.append(
        start_elem(
            4,
            "application",
            [
                (idx[ns_uri], idx["hasCode"], 0xFFFFFFFF, TYPE_INT_BOOLEAN, 0),
            ],
        )
    )
    chunks.append(end_elem(4, "application"))
    chunks.append(end_elem(5, "manifest"))
    # EndNamespace
    chunks.append(
        struct.pack(
            "<HHIIIII",
            RES_XML_END_NAMESPACE_TYPE,
            16,
            24,
            5,
            0xFFFFFFFF,
            idx[ns_prefix],
            idx[ns_uri],
        )
    )

    body = b"".join(chunks)
    return struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(body)) + body


def make_config(density: int, ui_mode: int) -> bytes:
    """Build a 64-byte ResTable_config struct."""
    cfg = bytearray(64)
    struct.pack_into("<I", cfg, 0, 64)  # size
    struct.pack_into("<H", cfg, 14, density)  # density
    struct.pack_into("<H", cfg, 24, 8 if ui_mode else 0)  # sdkVersion
    struct.pack_into("<B", cfg, 29, ui_mode)  # uiMode (0x00 or 0x20 NIGHT_YES)
    return bytes(cfg)


def _resolve_settings_strings(settings_apk: Path) -> dict[bytes, dict[int, str]]:
    """Read Settings strings by Android's packed language and region."""
    with zipfile.ZipFile(settings_apk) as z:
        arsc = z.read("resources.arsc")

    def parse_pool(buf: bytes, off: int) -> tuple[list[str], int]:
        _, hs, cs, sc, _, flags, ss, _ = struct.unpack_from("<HHIIIIII", buf, off)
        offs = struct.unpack_from(f"<{sc}I", buf, off + hs)
        utf8 = bool(flags & 0x100)
        res = []
        for o in offs:
            p = off + ss + o
            if utf8:
                u16 = buf[p]; p += 1
                if u16 & 0x80: p += 1
                u8 = buf[p]; p += 1
                if u8 & 0x80:
                    u8 = ((u8 & 0x7F) << 8) | buf[p]; p += 1
                res.append(buf[p:p + u8].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", buf, p)[0]
                res.append(buf[p + 2:p + 2 + n * 2].decode("utf-16-le", "replace"))
        return res, off + cs

    g_strs, pos = parse_pool(arsc, 12)
    _, pkg_hs, pkg_cs, _ = struct.unpack_from("<HHII", arsc, pos)
    p = pos + pkg_hs
    _, p = parse_pool(arsc, p)  # typeStrings
    _, p = parse_pool(arsc, p)  # keyStrings
    end_pkg = pos + pkg_cs

    translations: dict[bytes, dict[int, str]] = {}
    while p < end_pkg:
        ct, chs, ccs = struct.unpack_from("<HHI", arsc, p)
        if ct == 0x0201 and arsc[p + 8] == 0x15:
            tflags = arsc[p + 9]
            ec, estart = struct.unpack_from("<II", arsc, p + 12)
            locale = arsc[p + 28:p + 32]
            cfg = arsc[p + 20:p + chs]
            if not any(cfg[4:8] + cfg[12:]):
                strings = translations.setdefault(locale, {})
                if tflags & 0x01:
                    pairs = struct.unpack_from(f"<{ec * 2}H", arsc, p + chs)
                    items = [(pairs[2 * k], pairs[2 * k + 1] * 4) for k in range(ec)]
                elif tflags & 0x02:
                    eoffs = struct.unpack_from(f"<{ec}H", arsc, p + chs)
                    items = [(i, eo * 4) for i, eo in enumerate(eoffs) if eo != 0xFFFF]
                else:
                    eoffs = struct.unpack_from(f"<{ec}I", arsc, p + chs)
                    items = [(i, eo) for i, eo in enumerate(eoffs) if eo != 0xFFFFFFFF]
                for i, eo in items:
                    ep = p + estart + eo
                    k_or_sz, eflags, vdata = struct.unpack_from("<HHI", arsc, ep)
                    if eflags & 0x08:  # FLAG_COMPACT
                        vtype = (eflags >> 8) & 0xFF
                    elif eflags & 0x01:  # complex
                        continue
                    else:
                        _, _, vtype, vdata = struct.unpack_from("<HBBI", arsc, ep + 8)
                    if vtype == 3 and vdata < len(g_strs):
                        rid = 0x7F150000 | i
                        strings[rid] = g_strs[vdata]
        p += ccs
    return translations


def build_other_personal_settings_xml(str_map: dict[int, str]) -> bytes:
    """Clone Settings.apk's other_personal_settings.xml, inline string refs, and append Malicious."""
    settings_apk = Path("/home/kiki/port-rom/work/port/ROM/system_ext/priv-app/Settings/Settings.apk")
    with zipfile.ZipFile(settings_apk) as z:
        data = z.read("res/xml/other_personal_settings.xml")

    off = 8
    _, hs, cs, sc, _, flags, ss, _ = struct.unpack_from("<HHIIIIII", data, off)
    offs = struct.unpack_from(f"<{sc}I", data, off + hs)
    is_utf8 = bool(flags & 0x100)
    strs = []
    for o in offs:
        p = off + ss + o
        if is_utf8:
            u16 = data[p]; p += 1
            if u16 & 0x80: p += 1
            u8 = data[p]; p += 1
            if u8 & 0x80:
                u8 = ((u8 & 0x7F) << 8) | data[p]; p += 1
            strs.append(data[p:p + u8].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", data, p)[0]
            strs.append(data[p + 2:p + 2 + n * 2].decode("utf-16-le", "replace"))

    # Shift existing strings at index >= 6 by +1 so we can insert ("layout", 0x010100F2) at index 6
    INSERT_AT = 6
    SHIFT_STRS = strs[:INSERT_AT] + ["layout"] + strs[INSERT_AT:]

    def shift_idx(i: int) -> int:
        return i if i == 0xFFFFFFFF or i < INSERT_AT else i + 1

    new_strs = list(SHIFT_STRS)
    idx = {s: i for i, s in enumerate(new_strs)}

    def intern(s: str) -> int:
        if s not in idx:
            idx[s] = len(new_strs)
            new_strs.append(s)
        return idx[s]

    for s in [
        "Malicious",
        "Ki Project Tweaks",
        "malicious_settings",
        "com.android.settings.KiMaliciousFragment",
    ]:
        intern(s)

    # Non-stock / duplicate entries on munch (only XML-controller items unused by Java;
    # keep mi_wallet_settings, ai_service_settings, extension_function_settings, and glove_mode_settings
    # because Java accesses them directly — glove_mode_settings is collapsed via @layout/ki_empty_pref).
    REMOVE_KEYS = {
        "circle_to_search_switch",
        "back_strap",
        "game_booster",
        "beauty_fc_assistant",
        "conversation_assistant",
        "securitycenter_sidebar_box",
        "taplus_settings",
        "smart_clipboard_settings",
        "miui_desktop_mode_settings",
        "parental_control",
        "kid_space_settings",
        "edge_settings",
        "speaker_settings",
        "easy_mode_pref",
        "led_settings",
        "video_tool_box",
        "quick_reply",
        "color_lamp_settings",
        "slider_display",
        "color_led_settings",
        "color_game_led_settings",
        "health_global",
        "shoulder_key_settings",
        "miui_voip_assistant_screen",
        "ai_caption",
    }

    ns_android = idx["http://schemas.android.com/apk/res/android"]
    layout_attr_idx = idx["layout"]

    # Rewrite ResourceMap (insert 0x010100F2 at slot 6), shift >=6 string indices, inline 0x7f15 refs,
    # drop dead REMOVE_KEYS subtrees cleanly, and collapse glove_mode_settings via @layout/ki_empty_pref.
    rest_in = data[off + cs:]
    out_chunks = bytearray()
    pos = 0
    depth = 0
    skip_depth: int | None = None
    while pos < len(rest_in):
        ct, chs, ccs = struct.unpack_from("<HHI", rest_in, pos)
        chunk = bytearray(rest_in[pos:pos + ccs])
        if ct == RES_XML_RESOURCE_MAP_TYPE:
            rids = list(struct.unpack_from(f"<{(ccs - 8) // 4}I", chunk, 8))
            rids.insert(INSERT_AT, 0x010100F2)  # android:layout
            out_chunks.extend(struct.pack("<HHI", ct, chs, 8 + 4 * len(rids)))
            out_chunks.extend(struct.pack(f"<{len(rids)}I", *rids))
        elif ct in (RES_XML_START_NAMESPACE_TYPE, RES_XML_END_NAMESPACE_TYPE):
            line, cmt, pfx_i, uri_i = struct.unpack_from("<IIII", chunk, 8)
            struct.pack_into("<IIII", chunk, 8, line, cmt, shift_idx(pfx_i), shift_idx(uri_i))
            out_chunks.extend(chunk)
        elif ct == RES_XML_END_ELEMENT_TYPE:
            line, cmt, ns_i, name_i = struct.unpack_from("<IIII", chunk, 8)
            if skip_depth is not None:
                if depth == skip_depth:
                    skip_depth = None
                depth -= 1
            else:
                depth -= 1
                struct.pack_into("<IIII", chunk, 8, line, cmt, shift_idx(ns_i), shift_idx(name_i))
                out_chunks.extend(chunk)
        elif ct == RES_XML_START_ELEMENT_TYPE:
            line, cmt, ns_i, name_i, atStart, atSize, atCount, idI, clI, stI = struct.unpack_from(
                "<IIIIHHHHHH", chunk, 8
            )
            depth += 1
            if skip_depth is not None:
                pos += ccs
                continue
            elem_key = None
            has_layout = False
            attrs = []
            for i in range(atCount):
                ap = 8 + 28 + i * 20
                ans, aname, araw, asz, az, atype, adata = struct.unpack_from("<IIIHBBI", chunk, ap)
                ans = shift_idx(ans)
                aname = shift_idx(aname)
                araw = shift_idx(araw)
                if atype == 0x03:
                    adata = shift_idx(adata)
                    if new_strs[aname] == "key":
                        elem_key = new_strs[adata]
                elif atype == 0x01 and adata in str_map:
                    s_i = intern(str_map[adata])
                    araw, atype, adata = s_i, 0x03, s_i
                if aname == layout_attr_idx:
                    has_layout = True
                attrs.append((ans, aname, araw, asz, az, atype, adata))
            if elem_key in REMOVE_KEYS:
                skip_depth = depth
                pos += ccs
                continue
            if elem_key == "glove_mode_settings" and not has_layout:
                # Collapse unused Glove Mode pref with 0dp gone layout while keeping Java ref alive
                ins_pos = next((k for k, a in enumerate(attrs) if a[1] > layout_attr_idx), len(attrs))
                attrs.insert(ins_pos, (ns_android, layout_attr_idx, 0xFFFFFFFF, 8, 0, 0x01, 0x7F040000))
            new_ccs = 36 + len(attrs) * 20
            out_chunks.extend(struct.pack(
                "<HHIIIIIHHHHHH", ct, chs, new_ccs, line, cmt, shift_idx(ns_i), shift_idx(name_i),
                atStart, atSize, len(attrs), idI, clI, stI,
            ))
            for attr in attrs:
                out_chunks.extend(struct.pack("<IIIHBBI", *attr))
        else:
            out_chunks.extend(chunk)
        pos += ccs

    rest = bytes(out_chunks)
    pos = 0
    pref_end_pos = None
    while pos < len(rest):
        ct, _, ccs = struct.unpack_from("<HHI", rest, pos)
        if ct == RES_XML_END_ELEMENT_TYPE:
            _, _, _, name_idx = struct.unpack_from("<IIII", rest, pos + 8)
            if new_strs[name_idx] == "PreferenceScreen":
                pref_end_pos = pos
        pos += ccs
    assert pref_end_pos is not None, "Could not find </PreferenceScreen>"

    new_pool = encode_string_pool(new_strs, utf8=is_utf8)

    pref_cls = "com.android.settingslib.miuisettings.preference.Preference"

    def start_elem(line: int, name: str, attrs: list[tuple[int, int, int, int, int]]) -> bytes:
        # attrs must be sorted by resource ID if any, here all have android resIds via Settings pool
        body = struct.pack(
            "<HHIIIIIHHHHHH",
            RES_XML_START_ELEMENT_TYPE, 16, 36 + len(attrs) * 20, line, 0xFFFFFFFF, 0xFFFFFFFF,
            idx[name], 0x0014, 20, len(attrs), 0, 0, 0,
        )
        for a_ns, a_name, a_raw, a_type, a_data in attrs:
            body += struct.pack("<IIIHBBI", a_ns, a_name, a_raw, 8, 0, a_type, a_data)
        return body

    def end_elem(line: int, name: str) -> bytes:
        return struct.pack("<HHIIIII", RES_XML_END_ELEMENT_TYPE, 16, 24, line, 0xFFFFFFFF, 0xFFFFFFFF, idx[name])

    T_STR = 0x03
    inject = (
        start_elem(990, pref_cls, [
            (ns_android, idx["title"], idx["Malicious"], T_STR, idx["Malicious"]),
            (ns_android, idx["key"], idx["malicious_settings"], T_STR, idx["malicious_settings"]),
            (ns_android, idx["summary"], idx["Ki Project Tweaks"], T_STR, idx["Ki Project Tweaks"]),
            (ns_android, idx["fragment"], idx["com.android.settings.KiMaliciousFragment"], T_STR, idx["com.android.settings.KiMaliciousFragment"]),
        ])
        + end_elem(992, pref_cls)
    )

    body = new_pool + bytes(rest[:pref_end_pos]) + inject + bytes(rest[pref_end_pos:])
    return struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(body)) + body


def build_empty_layout_axml() -> bytes:
    """Build compiled binary res/layout/ki_empty_pref.xml (0dp View.GONE placeholder)."""
    ns_uri = "http://schemas.android.com/apk/res/android"
    ns_prefix = "android"
    attr_names = [
        ("visibility", 0x010100DC),
        ("layout_width", 0x010100F4),
        ("layout_height", 0x010100F5),
    ]
    pool_strings = [name for name, _ in attr_names] + [ns_prefix, ns_uri, "FrameLayout"]
    idx = {s: i for i, s in enumerate(pool_strings)}

    str_pool = encode_string_pool(pool_strings, utf8=True)
    res_map_ids = [rid for _, rid in attr_names]
    res_map = struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8, 8 + 4 * len(res_map_ids)) + struct.pack(
        f"<{len(res_map_ids)}I", *res_map_ids
    )
    start_ns = struct.pack("<HHIIIII", RES_XML_START_NAMESPACE_TYPE, 16, 24, 1, 0xFFFFFFFF, idx[ns_prefix], idx[ns_uri])
    end_ns = struct.pack("<HHIIIII", RES_XML_END_NAMESPACE_TYPE, 16, 24, 1, 0xFFFFFFFF, idx[ns_prefix], idx[ns_uri])
    # <FrameLayout android:visibility="gone"(2) android:layout_width="0dp" android:layout_height="0dp"/>
    attrs = [
        (idx[ns_uri], idx["visibility"], 0xFFFFFFFF, 8, 0, 0x10, 2),
        (idx[ns_uri], idx["layout_width"], 0xFFFFFFFF, 8, 0, 0x05, 0x01),
        (idx[ns_uri], idx["layout_height"], 0xFFFFFFFF, 8, 0, 0x05, 0x01),
    ]
    start_fl = struct.pack(
        "<HHIIIIIHHHHHH",
        RES_XML_START_ELEMENT_TYPE, 16, 36 + len(attrs) * 20, 1, 0xFFFFFFFF, 0xFFFFFFFF,
        idx["FrameLayout"], 0x0014, 20, len(attrs), 0, 0, 0,
    ) + b"".join(struct.pack("<IIIHBBI", *a) for a in attrs)
    end_fl = struct.pack("<HHIIIII", RES_XML_END_ELEMENT_TYPE, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, idx["FrameLayout"])
    body = str_pool + res_map + start_ns + start_fl + end_fl + end_ns
    return struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(body)) + body


def build_resources_arsc(localized_xml_paths: dict[bytes, str]) -> bytes:
    """Build resources.arsc with drawable, xml, dimen, and layout resources."""
    light_paths = [f"res/drawable/{name}.png" for name in DRAWABLE_NAMES]
    night_paths = [f"res/drawable-night-v8/{name}.png" for name in DRAWABLE_NAMES]
    xml_path = "res/xml/other_personal_settings.xml"
    layout_path = "res/layout/ki_empty_pref.xml"
    global_strings = light_paths + night_paths + [xml_path, layout_path]
    global_strings.extend(localized_xml_paths.values())
    g_pool = encode_string_pool(global_strings, utf8=True)

    type_pool = encode_string_pool(["drawable", "xml", "dimen", "layout"], utf8=True)
    dim_names = [
        "my_device_os_logo_height",
        "my_device_os_logo_width",
        "my_device_os_logo_margin_top",
    ]
    key_pool = encode_string_pool(
        DRAWABLE_NAMES + ["other_personal_settings"] + dim_names + ["ki_empty_pref"], utf8=True
    )

    n = len(DRAWABLE_NAMES)
    # ResTable_typeSpec (type id = 1: drawable)
    spec_hdr_size = 16
    spec_flags = struct.pack(f"<{n}I", *([0x40000200] * n))  # SPEC_PUBLIC | CONFIG_UI_MODE
    type_spec = struct.pack(
        "<HHIBBHI",
        RES_TABLE_TYPE_SPEC_TYPE,
        spec_hdr_size,
        spec_hdr_size + len(spec_flags),
        1,  # id
        0,  # res0
        0,  # res1
        n,  # entryCount
    ) + spec_flags

    def build_type_chunk(density: int, ui_mode: int, path_offset: int) -> bytes:
        cfg = make_config(density, ui_mode)
        hdr_size = 20 + len(cfg)  # 84 bytes
        offsets = struct.pack(f"<{n}I", *[i * 16 for i in range(n)])
        entries = bytearray()
        for i in range(n):
            entries += struct.pack("<HHI", 8, 0, i)
            entries += struct.pack("<HBB I", 8, 0, 0x03, path_offset + i)
        entries_start = hdr_size + len(offsets)
        total_size = entries_start + len(entries)
        hdr = struct.pack(
            "<HHIBBHII",
            RES_TABLE_TYPE_TYPE,
            hdr_size,
            total_size,
            1, 0, 0, n, entries_start,
        )
        return hdr + cfg + offsets + bytes(entries)

    type_light = build_type_chunk(0, 0x00, 0)
    type_night = build_type_chunk(0, 0x20, n)

    # ResTable_typeSpec + ResTable_type (type id = 2: xml)
    xml_spec = struct.pack("<HHIBBHI", RES_TABLE_TYPE_SPEC_TYPE, 16, 20, 2, 0, 0, 1) + struct.pack("<I", 0x40000004)

    def xml_config(locale: bytes, path: str) -> bytes:
        cfg = bytearray(make_config(0, 0))
        cfg[8:12] = locale
        header_size = 20 + len(cfg)
        entries_start = header_size + 4
        entry = struct.pack("<HHI", 8, 0, n)
        entry += struct.pack("<HBBI", 8, 0, 3, global_strings.index(path))
        return struct.pack(
            "<HHIBBHII", RES_TABLE_TYPE_TYPE, header_size, entries_start + len(entry),
            2, 0, 0, 1, entries_start,
        ) + bytes(cfg) + struct.pack("<I", 0) + entry

    xml_type = xml_config(bytes(4), xml_path) + b"".join(
        xml_config(locale, path) for locale, path in localized_xml_paths.items()
    )

    # ResTable_typeSpec + ResTable_type (type id = 3: dimen)
    dn = len(dim_names)
    dim_spec = struct.pack("<HHIBBHI", RES_TABLE_TYPE_SPEC_TYPE, 16, 16 + 4 * dn, 3, 0, 0, dn) + struct.pack(
        f"<{dn}I", *([0x40000000] * dn)
    )
    dim_cfg = make_config(0, 0x00)
    dim_hdr_size = 20 + len(dim_cfg)
    dim_entries_start = dim_hdr_size + 4 * dn
    dim_vals = [
        (88 << 8) | 0x01,   # my_device_os_logo_height = 88dp
        (340 << 8) | 0x01,  # my_device_os_logo_width = 340dp
        (104 << 8) | 0x01,  # my_device_os_logo_margin_top = 104dp
    ]
    dim_entries = bytearray()
    for i, dv in enumerate(dim_vals):
        dim_entries += struct.pack("<HHI", 8, 0, n + 1 + i)
        dim_entries += struct.pack("<HBBI", 8, 0, 0x05, dv)  # TYPE_DIMENSION
    dim_type = struct.pack(
        "<HHIBBHII", RES_TABLE_TYPE_TYPE, dim_hdr_size, dim_entries_start + len(dim_entries),
        3, 0, 0, dn, dim_entries_start,
    ) + dim_cfg + struct.pack(f"<{dn}I", *[i * 16 for i in range(dn)]) + bytes(dim_entries)

    # ResTable_typeSpec + ResTable_type (type id = 4: layout -> 0x7F040000)
    layout_spec = struct.pack("<HHIBBHI", RES_TABLE_TYPE_SPEC_TYPE, 16, 20, 4, 0, 0, 1) + struct.pack("<I", 0x40000000)
    layout_cfg = make_config(0, 0x00)
    layout_hdr_size = 20 + len(layout_cfg)
    layout_entries_start = layout_hdr_size + 4
    layout_entry = struct.pack("<HHI", 8, 0, n + 1 + dn) + struct.pack("<HBB I", 8, 0, 0x03, 2 * n + 1)
    layout_type = struct.pack(
        "<HHIBBHII", RES_TABLE_TYPE_TYPE, layout_hdr_size, layout_entries_start + len(layout_entry),
        4, 0, 0, 1, layout_entries_start,
    ) + layout_cfg + struct.pack("<I", 0) + layout_entry

    pkg_name = "com.projectki.settings.overlay".encode("utf-16-le").ljust(256, b"\x00")
    pkg_hdr_size = 288
    type_strings_off = pkg_hdr_size
    key_strings_off = type_strings_off + len(type_pool)
    pkg_body = (
        type_pool + key_pool + type_spec + type_light + type_night
        + xml_spec + xml_type + dim_spec + dim_type + layout_spec + layout_type
    )
    pkg_chunk = (
        struct.pack(
            "<HHII",
            RES_TABLE_PACKAGE_TYPE,
            pkg_hdr_size,
            pkg_hdr_size + len(pkg_body),
            0x7F,  # package id
        )
        + pkg_name
        + struct.pack(
            "<IIIII",
            type_strings_off,
            4,  # lastPublicType
            key_strings_off,
            n + 1 + dn + 1,  # lastPublicKey
            0,  # typeIdOffset
        )
        + pkg_body
    )

    tbl_body = g_pool + pkg_chunk
    return struct.pack("<HHII", RES_TABLE_TYPE, 12, 12 + len(tbl_body), 1) + tbl_body


def render_pngs() -> tuple[bytes, bytes]:
    """Render light and night 770x110 RGBA 'Ki Project / By Lukzy' PNGs matching miui_logo_view."""
    SCRATCH.mkdir(parents=True, exist_ok=True)
    light_png = SCRATCH / "light.png"
    night_png = SCRATCH / "night.png"
    for out_path, fg, sub_fg in [
        (light_png, "#1A1A1A", "#1A1A1ADD"),
        (night_png, "#FFFFFF", "#FFFFFFDD"),
    ]:
        subprocess.run(
            [
                "magick",
                "-size",
                "935x242",
                "xc:none",
                "-font",
                str(TITLE_FONT),
                "-pointsize",
                "144",
                "-fill",
                fg,
                "-gravity",
                "north",
                "-annotate",
                "+0+4",
                "Ki Project",
                "-font",
                str(SUB_FONT),
                "-pointsize",
                "44",
                "-fill",
                sub_fg,
                "-gravity",
                "south",
                "-annotate",
                "+0+4",
                "By Lukzy",
                f"PNG32:{out_path}",
            ],
            check=True,
        )
    return light_png.read_bytes(), night_png.read_bytes()


def main() -> None:
    light_bytes, night_bytes = render_pngs()
    manifest_bytes = build_manifest_axml()
    settings_apk = OUT_APK.parents[2] / "system_ext/priv-app/Settings/Settings.apk"
    translations = _resolve_settings_strings(settings_apk)
    default_strings = translations.pop(bytes(4))
    other_xml_bytes = build_other_personal_settings_xml(default_strings)
    localized_paths = {
        locale: f"res/xml/other_personal_settings_{locale.hex()}.xml"
        for locale in sorted(translations)
    }
    arsc_bytes = build_resources_arsc(localized_paths)
    empty_layout_bytes = build_empty_layout_axml()

    unsigned_apk = SCRATCH / "unsigned.apk"
    with zipfile.ZipFile(unsigned_apk, "w") as z:
        for name, data, comp in [
            ("AndroidManifest.xml", manifest_bytes, zipfile.ZIP_DEFLATED),
            ("resources.arsc", arsc_bytes, zipfile.ZIP_STORED),
            ("res/xml/other_personal_settings.xml", other_xml_bytes, zipfile.ZIP_DEFLATED),
            ("res/layout/ki_empty_pref.xml", empty_layout_bytes, zipfile.ZIP_DEFLATED),
        ]:
            zi = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
            zi.compress_type = comp
            z.writestr(zi, data)
        for locale, path in localized_paths.items():
            language_only = locale[:2] + bytes(2)
            strings = default_strings | translations.get(language_only, {}) | translations[locale]
            z.writestr(path, build_other_personal_settings_xml(strings), compress_type=zipfile.ZIP_DEFLATED)
        for dname in DRAWABLE_NAMES:
            for folder, data in [
                ("res/drawable", light_bytes),
                ("res/drawable-night-v8", night_bytes),
            ]:
                zi = zipfile.ZipInfo(f"{folder}/{dname}.png", date_time=(2009, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED
                z.writestr(zi, data)

    OUT_APK.parent.mkdir(parents=True, exist_ok=True)
    sign_apk_v2(unsigned_apk, OUT_APK)
    print("Built overlay APK:", OUT_APK, OUT_APK.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
