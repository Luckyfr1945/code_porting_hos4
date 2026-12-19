#!/usr/bin/env python3
"""Preserve the currently allocated system geometry while replacing two files.

The helper occupies an old sparse hole, so a fresh minimized filesystem grew
one block. Reuse the verified old filesystem layout, allocating from its free
blocks instead. Full filesystem/content/label verification must follow.
"""
from pathlib import Path
import hashlib,json,shutil,subprocess

ROOT=Path(__file__).resolve().parents[1]
CASE=ROOT/'fixes/native-zygote-logfd-20261207'
BASE=ROOT/'fixes/native-appzygote-compat-20261207/output/system.img'

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def debug(image,command,write=False):
    result=subprocess.run(['debugfs',*(['-w'] if write else []),'-R',command,str(image)],capture_output=True,text=True,check=True)
    if 'File not found' in result.stderr or 'Could not allocate' in result.stderr:
        raise RuntimeError(result.stderr)
    return result.stdout

def main():
    assert sha(BASE)=='ced05e78f9ce8342c2e039300c268b97869cc45b70223efa013f4c922ef04ca9'
    target=CASE/'output/system.img';tmp=target.with_suffix('.fit.img')
    saved=CASE/'backups/system-before-geometry-fit.img'
    saved.parent.mkdir(exist_ok=True)
    if not saved.exists():shutil.copyfile(target,saved)
    shutil.copyfile(BASE,tmp)
    source=CASE/'ROM/system/system/framework/services.jar'
    blocks=[int(x) for x in debug(BASE,'blocks /system/framework/services.jar').split()]
    data=source.read_bytes()
    assert len(data)==39994758 and len(blocks)==(len(data)+4095)//4096
    assert len(set(blocks))==len(blocks)
    with tmp.open('r+b') as f:
        for i,block in enumerate(blocks):
            f.seek(block*4096);f.write(data[i*4096:(i+1)*4096])
    label=CASE/'native-selinux-label.bin'
    debug(tmp,'ea_get -f '+str(label)+' /system/lib64/libzygote.dylib.so security.selinux')
    assert label.read_bytes()==b'u:object_r:system_lib_file:s0\0'
    debug(tmp,'rm /system/lib64/libzygote.dylib.so',True)
    source=CASE/'ROM/system/system/lib64/libzygote.dylib.so'
    debug(tmp,'write '+str(source)+' /system/lib64/libzygote.dylib.so',True)
    debug(tmp,'ea_set -f '+str(label)+' /system/lib64/libzygote.dylib.so security.selinux',True)
    assert tmp.stat().st_size==BASE.stat().st_size==1347354624
    subprocess.run(['fsck.ext4','-fn',str(tmp)],check=True)
    tmp.replace(target)
    alias=target.with_name('system-native-logfd-v2.img')
    if alias.exists():alias.unlink()
    alias.hardlink_to(target)
    digest=sha(target)
    (target.parent/'SHA256SUMS').write_text(''.join(digest+'  '+n+'\n' for n in ['system.img',alias.name]))
    r=json.loads((CASE/'patch-report.json').read_text());r['image_sha256']=digest;r['image_bytes']=target.stat().st_size;r['unique_flash_filename']=str(alias);r['geometry']='Matches current system_a exactly; no logical partition resize required';r['status']='fitted image pending full roundtrip verification and device flash';(CASE/'patch-report.json').write_text(json.dumps(r,indent=2)+'\n')
    print(digest,alias)

if __name__=='__main__':main()
