#!/usr/bin/env python3
"""Build native log-FD lifecycle fix; published ROM and device stay untouched."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / 'fixes/native-zygote-logfd-20261207'
SOURCE = ROOT / 'port/ROM'
LIB = Path('system/system/lib64/libzygote.dylib.so')
ORIGINAL_SHA = '52dc30216022fb838c1959e84d72445db406ec749169241215abd93f4e3180fc'
CAVE = 0x43000
AUDIT = 0x28cd4


def sha(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def main():
    CASE.mkdir(parents=True, exist_ok=True)
    (CASE / 'lib').mkdir(exist_ok=True)
    original = SOURCE / LIB
    assert sha(original) == ORIGINAL_SHA
    obj, blob, elf = CASE / 'patch.o', CASE / 'patch.bin', CASE / 'patch.elf'
    subprocess.run(['clang', '--target=aarch64-linux-android28', '-c',
                    str(ROOT / 'scripts/native_zygote_logfd_20261207.S'), '-o', str(obj)], check=True)
    subprocess.run(['ld.lld', '--image-base=0', '-Ttext='+hex(CAVE), '-e', 'patch_entry',
                    '--defsym=original_audit_tail=0x28cd8',str(obj), '-o', str(elf)], check=True)
    subprocess.run(['llvm-objcopy','-O','binary','-j','.text',str(elf),str(blob)],check=True)
    b = bytearray(original.read_bytes())
    payload = blob.read_bytes()
    assert len(payload) < 0x1000
    assert b[CAVE:CAVE+len(payload)] == bytes(len(payload))
    assert b[AUDIT:AUDIT+4] == bytes.fromhex('3f2303d5')
    delta = CAVE-AUDIT
    struct.pack_into('<I', b, AUDIT, 0x14000000 | ((delta//4) & 0x3ffffff))
    b[CAVE:CAVE+len(payload)] = payload
    phoff = struct.unpack_from('<Q', b, 32)[0]
    entsize, count = struct.unpack_from('<HH', b, 54)
    changed = []
    for i in range(count):
        at = phoff+i*entsize
        typ,flags,off,va,pa,fsz,msz,align = struct.unpack_from('<IIQQQQQQ',b,at)
        if typ==1 and flags==5 and off==0 and va==0:
            assert fsz==msz==0x42d78
            assert CAVE+len(payload) < 0x44000
            struct.pack_into('<QQ',b,at+32,CAVE+len(payload),CAVE+len(payload))
            changed.append(i)
    assert len(changed)==1
    candidate = CASE / 'lib/libzygote.dylib.so'
    candidate.write_bytes(b)
    report = {'status':'native candidate; device service/app validation pending',
              'original_sha256':ORIGINAL_SHA, 'candidate_sha256':sha(candidate),
              'audit_entry':hex(AUDIT), 'helper_address':hex(CAVE),
              'helper_bytes':len(payload), 'rx_program_header_extended':changed,
              'guard':'only closed EBADF + ignored + socket-kind 1 + exact /dev/socket/logdw',
              'strict_original_audit_preserved':True,
              'services_jar_uses_original_native_dispatch':True,
              'release_zip_modified':False}
    if '--prepare-system' in sys.argv:
        tree=CASE/'ROM';tree.mkdir(exist_ok=True)
        if not (tree/'system').exists():
            shutil.copytree(SOURCE/'system',tree/'system',symlinks=True,copy_function=os.link)
        if not (tree/'config').exists():
            shutil.copytree(SOURCE/'config',tree/'config',symlinks=True)
        target=tree/LIB;tmp=target.with_suffix('.candidate')
        shutil.copyfile(candidate,tmp);tmp.replace(target)
        assert sha(tree/'system/system/framework/services.jar')==sha(SOURCE/'system/system/framework/services.jar')
        assert sha(original)==ORIGINAL_SHA
        report['system_tree_prepared']=True
    (CASE/'patch-report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))


if __name__=='__main__':main()
