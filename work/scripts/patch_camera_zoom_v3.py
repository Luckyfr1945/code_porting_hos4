"""Apply zoom to each MiuiCamera still capture request after shot setup."""
from pathlib import Path
import sys, zipfile, struct, hashlib, subprocess, json, zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dex_mutator import DexMutator, Asm, _decode_insns, decode_mutf8_item
from patch_miuikamera import sign_apk_v2

root = Path(__file__).resolve().parents[1]
fix = root / 'fixes/camera-zoom-20261117'
source = root / 'port/ROM/product/priv-app/MiuiCamera/MiuiCamera.apk'
candidate = fix / 'MiuiCamera-zoom-candidate-v3.apk'

def bypass_final_dynamic_crop(dex_data, cls, method, args):
    d = DexMutator(dex_data)
    entry = d._find_method_entry(cls, method, 'V', args)
    ci = d.code_by_off[entry[2]]
    matches = []
    for pos, kind, words in _decode_insns(ci.units):
        if kind != 'm16':
            continue
        callee_cls, _, callee_name = d.methods[words[1]]
        if (decode_mutf8_item(d.strings[d.types[callee_cls]]) == 'Ln9/f;' and
                decode_mutf8_item(d.strings[callee_name]) == 'D0'):
            matches.append(pos)
    assert len(matches) == 1
    pos = matches[0]
    assert ci.units[pos] & 0xff == 0x6e
    assert ci.units[pos + 3] & 0xff == 0x0a
    assert ci.units[pos + 4] & 0xff == 0x38
    target = pos + 4 + ci.units[pos + 5]
    assert target == len(ci.units) - 1 and ci.units[target] == 0x000e
    patched = bytearray(dex_data)
    offset = entry[2] + 16 + pos * 2
    struct.pack_into('<4H', patched, offset, 0x0029, target-pos, 0, 0)
    patched[12:32] = hashlib.sha1(patched[32:]).digest()
    struct.pack_into('<I', patched, 8, zlib.adler32(patched[12:]) & 0xffffffff)
    return bytes(patched), {'method': f'{cls}->{method}', 'dex_code_offset': entry[2],
        'instruction_offset': pos, 'return_target': target}

def remap_register_12_to_14(units):
    """Move n()'s incoming this register to the new last parameter slot."""
    for pos, kind, raw in _decode_insns(units):
        op = raw[0] & 0xff
        def replace_nibble(word, shift):
            value = (word >> shift) & 0xf
            return (word & ~(0xf << shift)) | (14 << shift) if value == 12 else word
        def replace_byte(word, shift):
            value = (word >> shift) & 0xff
            return (word & ~(0xff << shift)) | (14 << shift) if value == 12 else word
        if op in (0x01,0x04,0x07,0x21,0x7b,0x7c,0x7d,0x7e,0x7f,0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xcb,0xcc,0xcd,0xce,0xcf):
            units[pos] = replace_nibble(replace_nibble(units[pos], 8), 12)
        elif op in (0x0a,0x0b,0x0c,0x0d,0x0f,0x10,0x11,0x1d,0x1e,0x27,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x12):
            units[pos] = replace_nibble(units[pos], 8) if op == 0x12 else replace_byte(units[pos], 8)
        elif op in (0x02,0x05,0x08):
            units[pos] = replace_byte(units[pos], 8)
            units[pos+1] = 14 if units[pos+1] == 12 else units[pos+1]
        elif op in (0x03,0x06,0x09):
            units[pos+1] = 14 if units[pos+1] == 12 else units[pos+1]
            units[pos+2] = 14 if units[pos+2] == 12 else units[pos+2]
        elif op in (0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1f,0x22,0x26,0x2b,0x2c,0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0x6c,0x6d):
            units[pos] = replace_byte(units[pos], 8)
        elif op in (0x20,0x23,0x32,0x33,0x34,0x35,0x36,0x37,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,0xd0,0xd1,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,0xdb,0xdc,0xdd,0xde,0xdf,0xe0,0xe1,0xe2):
            units[pos] = replace_nibble(replace_nibble(units[pos], 8), 12)
        elif op in tuple(range(0x2d,0x32)) + tuple(range(0x44,0x52)) + tuple(range(0x90,0xb0)):
            units[pos] = replace_byte(units[pos], 8)
            units[pos+1] = replace_byte(replace_byte(units[pos+1], 0), 8)
        elif 0x6e <= op <= 0x72:
            count = (units[pos] >> 12) & 0xf
            if count == 5:
                units[pos] = replace_nibble(units[pos], 8)
            for shift in (0,4,8,12):
                units[pos+2] = replace_nibble(units[pos+2], shift)
        elif 0x74 <= op <= 0x78:
            # This method must not have invoke/range instructions spanning v12.
            start, count = units[pos+2], (units[pos] >> 8) & 0xff
            assert not (start <= 12 < start + count), (pos, start, count)
        elif op == 0x24:
            count = (units[pos] >> 12) & 0xf
            if count == 5:
                units[pos] = replace_nibble(units[pos], 8)
            for shift in (0,4,8,12):
                units[pos+2] = replace_nibble(units[pos+2], shift)
        elif op == 0x25:
            start, count = units[pos+2], (units[pos] >> 8) & 0xff
            assert not (start <= 12 < start + count), (pos, start, count)
        elif op == 0x24 or op == 0x25:
            raise AssertionError('unreachable')

with zipfile.ZipFile(source) as zin:
    classes4 = zin.read('classes4.dex')
    d4 = DexMutator(classes4)
    shot_args = ('Landroid/hardware/camera2/CaptureRequest$Builder;', 'I', 'I')
    shot_entry = d4._find_method_entry('Ln9/e1;', 'x', 'V', shot_args)
    shot_ci = d4.code_by_off[shot_entry[2]]
    # Move n()'s incoming this from v12 to v14, giving v12/v13 as new locals.
    n_entry = d4._find_method_entry('Ln9/e1;', 'n', 'V', ())
    n_ci = d4.code_by_off[n_entry[2]]
    remap_register_12_to_14(n_ci.units)
    insertion = 415
    following = {pos: (kind, words) for pos, kind, words in _decode_insns(n_ci.units)}
    kind, words = following[insertion]
    assert kind == 'm16' and words[0] & 0xff == 0x6e
    build_cls, _, build_name = d4.methods[words[1]]
    assert decode_mutf8_item(d4.strings[d4.types[build_cls]]) == 'Landroid/hardware/camera2/CaptureRequest$Builder;'
    assert decode_mutf8_item(d4.strings[build_name]) == 'build'
    asm = Asm(d4)
    asm.iget_obj(12, 2, 'Ln9/G0;', 'F', 'Ln9/f;')
    asm.iget_obj(13, 2, 'Ln9/G0;', 'G', 'Ln9/l0;')
    asm.iget_obj(13, 13, 'Ln9/l0;', 'a', 'Ln9/m0;')
    asm.invoke_static([5, 12, 13], 'Ln9/r0;', 'o1', 'V',
        ('Landroid/hardware/camera2/CaptureRequest$Builder;', 'Ln9/f;', 'Ln9/m0;'))
    d4.patch_method_at('Ln9/e1;', 'n', 'V', (), asm.units(),
        at_u=insertion, replace_units=0, new_regs=15, new_outs=4, drop_debug=True)
    classes4 = d4.build()
    classes4, dynamic4 = bypass_final_dynamic_crop(classes4, 'Ln9/r0;', 'o1',
        ('Landroid/hardware/camera2/CaptureRequest$Builder;', 'Ln9/f;', 'Ln9/m0;'))

    classes11 = zin.read('classes11.dex')
    classes11, dynamic11 = bypass_final_dynamic_crop(classes11, 'LMp/a;', 'P',
        ('Ln9/f;', 'Ln9/m0;', 'Lpa/V;'))

keys = root / 'keys/camera'
key, cert = keys / 'signing-key.pem', keys / 'signing-cert.der'
assert key.is_file() and cert.is_file()
unsigned = fix / 'camera-v3-unsigned.zip'
patched_dex = {'classes4.dex': classes4, 'classes11.dex': classes11}
with zipfile.ZipFile(source) as zin, zipfile.ZipFile(unsigned, 'w') as zout:
    for info in zin.infolist():
        name = info.filename
        if name.startswith('META-INF/') and (name == 'META-INF/MANIFEST.MF' or
                name.endswith(('.SF', '.RSA', '.DSA', '.EC'))):
            continue
        payload = patched_dex.get(name, zin.read(name))
        item = zipfile.ZipInfo(name, info.date_time)
        item.compress_type = info.compress_type
        item.external_attr = info.external_attr
        if item.compress_type == zipfile.ZIP_STORED:
            data_start = zout.fp.tell() + 30 + len(name.encode())
            pad = (-data_start) % 4096
            if pad:
                if pad < 4: pad += 4096
                item.extra = struct.pack('<HH', 0xd935, pad-4) + b'\0'*(pad-4)
        zout.writestr(item, payload)
sign_apk_v2(str(unsigned), str(candidate), signing_key=key, signing_cert=cert)
unsigned.unlink()
with zipfile.ZipFile(source) as before, zipfile.ZipFile(candidate) as after:
    for name in after.namelist():
        assert after.read(name) == patched_dex.get(name, before.read(name)), name

report = {
    'source_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
    'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
    'request_path_patch': {
        'class': 'Ln9/e1;', 'method': 'n()V', 'insert_before_code_offset': insertion,
        'helper': 'Ln9/r0;->o1(CaptureRequest.Builder,n9.f,n9.m0)V',
        'config_zoom_applied_after_shot_setup': True,
        'dynamic_crop_bypasses': [dynamic4, dynamic11],
    },
    'all_other_apk_payloads_identical': True,
    'previous_camera_fixes_preserved': True,
    'super_resolution_disabled': False,
    'global_signature_checks_changed': False,
    'production_source_replaced': False,
    'temporary_test_only': True,
    'runtime_zoom_test_passed': False,
}
(fix / 'candidate-v3-report.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report, indent=2))
