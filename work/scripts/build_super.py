from pathlib import Path
import subprocess,json,hashlib,shutil,sys
root=Path(__file__).resolve().parents[1];out=root/'output'
size=9126805504;limit=9124708352
parts=['mi_ext','odm','product','system','system_ext','vendor']
sizes={p:(out/(p+'.img')).stat().st_size for p in parts}
assert sum(sizes.values())<limit
args=['lpmake','--metadata-size','65536','--metadata-slots','3','--super-name','super','--device-size',str(size),'--group','qti_dynamic_partitions_a:'+str(limit),'--group','qti_dynamic_partitions_b:'+str(limit)]
for p in parts:
 n=sizes[p];assert n%4096==0
 args+=['--partition',f'{p}_a:none:{n}:qti_dynamic_partitions_a','--partition',f'{p}_b:none:0:qti_dynamic_partitions_b','--image',f'{p}_a={out/(p+".img")}']
raw=root/'verify/super.raw.img';raw.parent.mkdir(parents=True,exist_ok=True)
raw_only='--raw-only' in sys.argv
args+=([] if raw_only else ['--sparse'])+['--output',str(raw if raw_only else out/'super.img')]
subprocess.run(args,check=True)
(root/'reports/super-build.json').write_text(json.dumps({'device_size':size,'group_limit':limit,'partition_sizes':sizes,'partition_total':sum(sizes.values()),'group_free_bytes':limit-sum(sizes.values()),'command':args},indent=2))
if not raw_only:
 subprocess.run([str(root.parent/'RomTools/tool/bin/simg2img'),str(out/'super.img'),str(raw)],check=True)
with (root/'reports/output-super-layout.txt').open('w') as log:subprocess.run(['lpdump',str(raw)],stdout=log,stderr=subprocess.STDOUT,check=True)
extracted=root/'verify/super-parts';extracted.mkdir(exist_ok=True)
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  while b:=f.read(8*1024*1024):h.update(b)
 return h.hexdigest()
checks={}
for p in parts:
 subprocess.run(['lpunpack','-p',p+'_a',str(raw),str(extracted)],check=True,stdout=subprocess.DEVNULL)
 image=extracted/(p+'_a.img')
 checks[p]=digest(image)==digest(out/(p+'.img'))
 image.unlink()
assert all(checks.values()),checks
(root/'reports/super-roundtrip-verification.json').write_text(json.dumps(checks,indent=2))
layout=json.loads((root/'reports/super-build.json').read_text())
layout['partition_sha256']={p:digest(out/(p+'.img')) for p in parts}
layout['raw_sha256']=digest(raw)
(root/'reports/super-build.json').write_text(json.dumps(layout,indent=2))
shutil.rmtree(extracted)
if '--keep-raw' not in sys.argv:raw.unlink()
print('Built verified super; logical partitions:',sum(sizes.values()),'of',limit,flush=True)
