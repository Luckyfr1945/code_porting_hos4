"""Patch both Camera request builders' final full-sensor crop overwrite."""
from pathlib import Path
import sys, zipfile, struct, hashlib, zlib, subprocess, json

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dex_mutator import DexMutator, _decode_insns, decode_mutf8_item
from patch_miuikamera import sign_apk_v2

root = Path(__file__).resolve().parents[1]
fix = root / 'fixes/camera-zoom-20261117'
source = root / 'port/ROM/product/priv-app/MiuiCamera/MiuiCamera.apk'
candidate = fix / 'MiuiCamera-zoom-candidate-v2.apk'

targets = {
    'classes4.dex': ('Ln9/r0;', 'o1', 'V',
        ('Landroid/hardware/camera2/CaptureRequest$Builder;', 'Ln9/f;', 'Ln9/m0;')),
    'classes11.dex': ('LMp/a;', 'P', 'V', ('Ln9/f;', 'Ln9/m0;', 'Lpa/V;')),
}
patched_dex = {}
patch_report = {}
with zipfile.ZipFile(source) as zin:
    for dex_name, (cls, method, ret, args) in targets.items():
        original = zin.read(dex_name)
        d = DexMutator(original)
        entry = d._find_method_entry(cls, method, ret, args)
        ci = d.code_by_off[entry[2]]
        matches = []
        for pos, kind, words in _decode_insns(ci.units):
            if kind != 'm16':
                continue
            callee_cls, _, callee_name = d.methods[words[1]]
            if (decode_mutf8_item(d.strings[d.types[callee_cls]]) == 'Ln9/f;' and
                    decode_mutf8_item(d.strings[callee_name]) == 'D0'):
                matches.append(pos)
        assert len(matches) == 1, (dex_name, matches)
        pos = matches[0]
        assert ci.units[pos] & 0xff == 0x6e
        assert ci.units[pos + 3] & 0xff == 0x0a
        assert ci.units[pos + 4] & 0xff == 0x38
        target = pos + 4 + ci.units[pos + 5]
        assert target == len(ci.units) - 1 and ci.units[target] == 0x000e
        patched = bytearray(original)
        offset = entry[2] + 16 + pos * 2
        struct.pack_into('<4H', patched, offset, 0x0029, target-pos, 0, 0)
        patched[12:32] = hashlib.sha1(patched[32:]).digest()
        struct.pack_into('<I', patched, 8, zlib.adler32(patched[12:]) & 0xffffffff)
        check = DexMutator(bytes(patched))
        assert check.code_by_off[entry[2]].units[pos:pos+4] == [0x29, target-pos, 0, 0]
        assert patched[32:offset] == original[32:offset]
        assert patched[offset+8:] == original[offset+8:]
        patched_dex[dex_name] = bytes(patched)
        patch_report[dex_name] = {
            'method': f'{cls}->{method}({",".join(args)}){ret}',
            'code_offset': entry[2], 'instruction_offset': pos,
            'return_target': target, 'changed_code_units': 4,
        }

keys = root / 'keys/camera'
key, cert = keys / 'signing-key.pem', keys / 'signing-cert.der'
assert key.is_file() and cert.is_file()
unsigned = fix / 'camera-v2-unsigned.zip'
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
    'patches': patch_report,
    'all_other_apk_payloads_identical': True,
    'previous_camera_fixes_preserved': True,
    'super_resolution_disabled': False,
    'global_signature_checks_changed': False,
    'production_source_replaced': False,
    'temporary_test_only': True,
    'runtime_zoom_test_passed': False,
}
(fix / 'candidate-v2-report.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report, indent=2))
