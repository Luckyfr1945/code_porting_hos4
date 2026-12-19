from pathlib import Path
import gzip,struct,hashlib,subprocess,json
root=Path(__file__).resolve().parents[1]
def var(b,i):
 v=s=0
 while True:
  x=b[i];i+=1;v|=(x&127)<<s
  if x<128:return v,i
  s+=7

def fields(b):
 i=0
 while i<len(b):
  k,i=var(b,i);w=k&7
  if w==0:v,i=var(b,i)
  elif w==2:n,i=var(b,i);v=b[i:i+n];i+=n
  elif w==1:v=b[i:i+8];i+=8
  elif w==5:v=b[i:i+4];i+=4
  else:raise ValueError(w)
  yield k>>3,v
manifest=(root/'reports/donor-manifest.pb').read_bytes()
part=next(v for k,v in fields(manifest) if k==13 and next(v for k,v in fields(v) if k==1)==b'init_boot')
info=dict(fields(next(v for k,v in fields(part) if k==7)))
p=root/'donor/init-boot/init_boot.img';assert p.stat().st_size==info[1]
assert hashlib.sha256(p.read_bytes()).digest()==info[2]
generic=root/'donor/init-boot/ramdisk/init';g=generic.read_bytes()
assert g[:4]==b'\x7fELF' and b'androidboot.force_normal_boot' in g
raw=gzip.decompress((root/'twrp/latest/unpacked/ramdisk').read_bytes())
entries={};order=[];pos=0
while pos+110<=len(raw):
 h=raw[pos:pos+110];assert h[:6] in [b'070701',b'070702']
 fs=[int(h[6+i*8:14+i*8],16) for i in range(13)]
 n=raw[pos+110:pos+110+fs[11]-1].decode();start=(pos+110+fs[11]+3)&~3;payload=raw[start:start+fs[6]];pos=(start+fs[6]+3)&~3
 if n=='TRAILER!!!':break
 entries[n]=[fs,payload];order.append(n)
assert entries['init'][0][1]&0o170000==0o120000
ino=max(x[0][0] for x in entries.values())+1

def add(name,payload,mode):
 global ino
 if name not in entries:
  entries[name]=[[ino,mode,0,0,1,0,len(payload),0,0,0,0,len(name.encode())+1,0],payload];ino+=1;order.append(name)
 else:
  fs,_=entries[name];fs[1]=mode;fs[2]=fs[3]=0;fs[4]=1;fs[6]=len(payload);entries[name]=[fs,payload]
add('init',g,0o100750)
fstab=(root/'port/ROM/vendor/etc/fstab.qcom').read_bytes()
for name in ['first_stage_ramdisk/fstab.default','first_stage_ramdisk/fstab.qcom']:add(name,fstab,0o100644)
for name in ['system/etc/ramdisk','first_stage_ramdisk/system','first_stage_ramdisk/system/bin']:add(name,b'',0o040755)
for name in ['system/bin/snapuserd','first_stage_ramdisk/system/bin/snapuserd']:
 add(name,(root/'donor/init-boot/ramdisk/system/bin/snapuserd_ramdisk').read_bytes(),0o100755)
add('system/etc/ramdisk/build.prop',(root/'donor/init-boot/ramdisk/system/etc/ramdisk/build.prop').read_bytes(),0o100644)
out=bytearray()
for name in order+['TRAILER!!!']:
 if name=='TRAILER!!!':fs=[ino,0,0,0,1,0,0,0,0,0,0,11,0];payload=b''
 else:fs,payload=entries[name]
 fs[11]=len(name.encode())+1;fs[6]=len(payload)
 out.extend(b'070701'+b''.join(f'{v:08x}'.encode() for v in fs)+name.encode()+b'\0');out.extend(b'\0'*((-len(out))%4));out.extend(payload);out.extend(b'\0'*((-len(out))%4))
out.extend(b'\0'*((-len(out))%512))
stage=root/'port/normal-init-fix';stage.mkdir(exist_ok=True)
rd=stage/'ramdisk.gz';rd.write_bytes(gzip.compress(bytes(out),mtime=0))
source=root/'output/boot_Ki-v1.6_TWRP_LATEST.img'
r=subprocess.run(['unpack_bootimg','--boot_img',str(source),'--out',str(stage/'source'),'--format','mkbootimg','-0'],capture_output=True,check=True)
parts=r.stdout.split(b'\0');parts.pop();args=[p.decode() for p in parts];args[args.index('--ramdisk')+1]=str(rd)
dest=root/'output/boot_Ki-v1.6_TWRP_LATEST_NORMAL_INIT_FIX.img'
subprocess.run(['mkbootimg',*args,'--output',str(dest)],check=True)
assert dest.stat().st_size<128*1024**2
verify=stage/'verify';subprocess.run(['unpack_bootimg','--boot_img',str(dest),'--out',str(verify)],check=True,stdout=subprocess.DEVNULL)
assert (verify/'kernel').read_bytes()==(root/'kernel/kernels/miui/Image').read_bytes()
assert (verify/'ramdisk').read_bytes()==rd.read_bytes()
extract=stage/'extracted';extract.mkdir(exist_ok=True)
r=subprocess.run(['cpio','-idm','--no-absolute-filenames'],input=gzip.decompress((verify/'ramdisk').read_bytes()),cwd=extract,capture_output=True);assert r.returncode==0,r.stderr
assert not (extract/'init').is_symlink() and (extract/'init').read_bytes()==g
assert (extract/'system/bin/init').read_bytes()==(root/'twrp/latest/ramdisk/system/bin/init').read_bytes()
assert (extract/'first_stage_ramdisk/fstab.default').read_bytes()==fstab
h=hashlib.sha256(dest.read_bytes()).hexdigest();dest.with_suffix('.img.sha256').write_text(h+'  '+dest.name+'\n')
report={'image':str(dest),'bytes':dest.stat().st_size,'sha256':h,'kernel':'Ki v1.6 MIUI unchanged','recovery':'user TWRP LATEST A12-A16','first_stage_init':'donor Android17 init_boot, verified against payload SHA256','first_stage_init_sha256':hashlib.sha256(g).hexdigest(),'changes':['root /init symlink replaced with donor static first-stage init','matching first-stage fstab.default and fstab.qcom added','donor static snapuserd and ramdisk build props added'],'verification':{'kernel_and_ramdisk_roundtrip':True,'root_init_is_verified_generic_init':True,'TWRP_recovery_init_preserved':True,'staged_fstab_matches':True},'device_boot_tested':False,'diagnostic_status':'hypothesis based on recovery-only logs; requires controlled normal boot test'}
(root/'reports/normal-init-fix.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
