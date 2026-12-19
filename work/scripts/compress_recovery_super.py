from pathlib import Path
import subprocess,hashlib,json,os
root=Path(__file__).resolve().parents[1];raw=root/'verify/super.raw.img';dest=root/'recovery-package/super.img.zst'
checks=json.loads((root/'reports/super-roundtrip-verification.json').read_text())
assert len(checks)==6 and all(checks.values())
assert raw.stat().st_size==9126805504
h=hashlib.sha256()
with raw.open('rb') as f:
 while b:=f.read(8*1024*1024):h.update(b)
rawsha=h.hexdigest()
level=int(os.environ.get('KI_ZSTD_LEVEL','19'))
assert 1 <= level <= 19
subprocess.run(['zstd','-T0',f'-{level}','--no-progress','-f',str(raw),'-o',str(dest)],check=True)
print('Compressed super:',dest.stat().st_size,'bytes; checking decompressed SHA-256...',flush=True)
h=hashlib.sha256();total=0
proc=subprocess.Popen(['zstd','-d','-c',str(dest)],stdout=subprocess.PIPE)
while b:=proc.stdout.read(8*1024*1024):h.update(b);total+=len(b)
assert proc.wait()==0
assert h.hexdigest()==rawsha and total==raw.stat().st_size
compressed_hash=hashlib.sha256()
with dest.open('rb') as f:
 while b:=f.read(8*1024*1024):compressed_hash.update(b)
(root/'reports/recovery-super-compression.json').write_text(json.dumps({'raw_bytes':total,'raw_sha256':rawsha,'zstd_bytes':dest.stat().st_size,'compressed_sha256':compressed_hash.hexdigest(),'decompression_roundtrip_verified':True,'compression':f'zstd level {level}, default window, auto threads','source':'verified F4 raw super, not Android sparse image'},indent=2))
raw.unlink()
print('Recovery super compression verified; raw intermediate removed.',flush=True)
