#!/usr/bin/env python3
"""Prepare an isolated system-image candidate using managed AppZygote for services.

Live evidence: ActivityManager:procStart sleeps in AppZygote's native child
connection retry while all later app launches queue behind it. The existing
framework flag-disabled branch selects managed AppZygote with the same IDs.
No published image, release ZIP, device setting or device partition is changed.
"""
from pathlib import Path
import hashlib
import json
import os
import shutil
import struct
import zipfile
import zlib

from dex_mutator import DexMutator, decode_mutf8_item, _decode_insns, verify_dex_strict

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / 'fixes/native-appzygote-compat-20261207'
CLASS = 'Lcom/android/server/am/ActiveServices;'


def digest(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def main():
    source = ROOT / 'port/ROM'
    tree = CASE / 'ROM'
    CASE.mkdir(parents=True, exist_ok=True)
    tree.mkdir(exist_ok=True)
    if not (tree / 'system').exists():
        shutil.copytree(source / 'system', tree / 'system', symlinks=True, copy_function=os.link)
    if not (tree / 'config').exists():
        shutil.copytree(source / 'config', tree / 'config', symlinks=True)
    jar = tree / 'system/system/framework/services.jar'
    original = source / 'system/system/framework/services.jar'
    before_hash = digest(original)
    tmp = jar.with_suffix('.jar.candidate')
    proof = None
    with zipfile.ZipFile(original) as zin, zipfile.ZipFile(tmp, 'w') as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            if info.filename == 'classes.dex':
                dex = DexMutator(raw)
                names = [decode_mutf8_item(s) for s in dex.strings]
                cd = dex._find_class_def(CLASS)
                methods = dex.class_data_by_off[cd[6]]
                entries = [e for e in methods['dmethods'] + methods['vmethods']
                           if names[dex.methods[e[0]][2]] == 'bringUpServiceInnerLocked' and e[2]]
                assert len(entries) == 1
                off = entries[0][2]
                code = dex.code_by_off[off].units
                expected = [0x0071, 0x5219, 0, 0x000a, 0x0038, 9]
                assert code[1369:1375] == expected, code[1369:1375]
                ref = dex.methods[code[1370]]
                assert names[dex.types[ref[0]]] == 'Lcom/android/internal/hidden_from_bootclasspath/android/os/Flags;'
                assert names[ref[2]] == 'nativeAppZygote'
                # Replace move-result v0 with const/4 v0, 0. The existing
                # if-eqz then selects isNativeService=false at code unit 1382.
                patched = bytearray(raw)
                at = off + 16 + 1372 * 2
                assert patched[at:at+2] == bytes.fromhex('0a00')
                patched[at:at+2] = bytes.fromhex('1200')
                patched[12:32] = hashlib.sha1(patched[32:]).digest()
                struct.pack_into('<I', patched, 8, zlib.adler32(patched[12:]) & 0xffffffff)
                verify_dex_strict(bytes(patched))
                check = DexMutator(bytes(patched)).code_by_off[off].units
                assert check[:1372] == code[:1372] and check[1373:] == code[1373:]
                assert check[1372] == 0x0012
                assert code[1382:1384] == [0x1613, 0]
                proof = {'dex': info.filename, 'class': CLASS,
                         'method': 'bringUpServiceInnerLocked', 'code_offset': off,
                         'instruction_unit': 1372, 'before': 'move-result v0',
                         'after': 'const/4 v0, 0', 'dex_strict_verified': True,
                         'all_other_instruction_units_unchanged': True}
                raw = bytes(patched)
            zout.writestr(info, raw)
    assert proof
    tmp.replace(jar)  # Atomic replacement avoids writing through the hardlink.
    removed = []
    oat = tree / 'system/system/framework/oat'
    for p in oat.rglob('services.*') if oat.exists() else []:
        if p.is_file():
            removed.append(str(p.relative_to(tree)))
            p.unlink()
    assert digest(original) == before_hash
    report = {'status': 'offline candidate; on-device validation required',
              'reason': 'Native AppZygote connection refused blocks procStart queue',
              'source_services_sha256': before_hash,
              'candidate_services_sha256': digest(jar),
              'removed_candidate_precompiled_services': removed, 'patch': proof,
              'device_modified': False, 'release_zip_modified': False}
    (CASE / 'patch-report.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
