from pathlib import Path
import hashlib,json,zipfile,shutil
root=Path(__file__).resolve().parents[1];out=root/'output'
fs=json.loads((root/'reports/image-roundtrip-verification.json').read_text());supercheck=json.loads((root/'reports/super-roundtrip-verification.json').read_text());bootcheck=json.loads((root/'reports/boot-verification.json').read_text());policy=json.loads((root/'reports/policy-validation.json').read_text())
assert len(fs)==6 and all(v['ownership_modes_and_labels_match'] for v in fs.values())
assert len(supercheck)==6 and all(supercheck.values()) and all(bootcheck.values()) and policy['passed']
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  while b:=f.read(8*1024*1024):h.update(b)
 return h.hexdigest()
for part,data in fs.items():assert digest(out/(part+'.img'))==data['sha256'],part
names=['boot.img','vendor_boot.img','dtbo.img','vbmeta.img','vbmeta_system.img','super.img']
files={n:{'bytes':(out/n).stat().st_size,'sha256':digest(out/n)} for n in names}
manifest={'name':'POCO F4 HyperOS4 OS4.0.2.0 Android17 Ki-v1.6 alpha1','type':'manual fastboot image set; not recovery installer','device':['munch','munchin'],'kernel':'Ki Universal v1.6 supplied ZIP, MIUI kernel and stock GPU DTB','stock':'munch Indonesia OS1.0.8.0.ULMIDXM Android14','donor':'annibale global OS4.0.2.0.XPKMIXM Android17 SDK37','reference':'MUNCH#Port#4.0.24.0_Stable_NoSaori#indone#_zyn.zip','device_boot_tested':False,'files':files,'verification':{'filesystem_roundtrip':fs,'super_partition_roundtrip':supercheck,'boot_roundtrip':bootcheck,'policy_compile':policy},'limitations':['Requires device boot/hardware and linker namespace/symbol testing','64-bit Android apps; 32-bit native vendor HAL support only','Slot A populated; slot B logical partitions empty','FBE retained; requires clean-install testing','No donor bootloader/modem firmware included','No runtime VINTF, SELinux or overlay idmap validation']}
(out/'BUILD-MANIFEST.json').write_text(json.dumps(manifest,indent=2))
shutil.copy2(root/'reports/PORTING_STATUS.md',out/'BUILD-STATUS.md')
include=[*names,'README-ID.txt','BUILD-MANIFEST.json','BUILD-STATUS.md']
(out/'SHA256SUMS').write_text(''.join(digest(out/n)+'  '+n+'\n' for n in include))
include.append('SHA256SUMS')
archive=out/'munch_HOS4_OS4.0.2.0_A17_Ki-v1.6_ALPHA1_fastboot.zip'
with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_STORED,allowZip64=True) as z:
 for name in include:z.write(out/name,name)
print('Packaged:',archive,'bytes:',archive.stat().st_size,flush=True)
with zipfile.ZipFile(archive) as z:
 bad=z.testzip();assert bad is None,bad
archivehash=digest(archive)
(archive.with_suffix('.zip.sha256')).write_text(archivehash+'  '+archive.name+'\n')
(root/'reports/package-verification.json').write_text(json.dumps({'archive':str(archive),'bytes':archive.stat().st_size,'sha256':archivehash,'zip_crc_verified':True,'members':include},indent=2))
print('ZIP CRC and SHA-256 complete:',archivehash,flush=True)
