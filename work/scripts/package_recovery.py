from pathlib import Path
import hashlib,json,zipfile,shutil,os,time,struct
root=Path(__file__).resolve().parents[1];stage=root/'recovery-package';out=root/'output'
revision='20261117-ONDEMAND-DIAG'
def load(name):return json.loads((root/'reports'/name).read_text())
def digest(path):
 h=hashlib.sha256()
 with path.open('rb') as f:
  while b:=f.read(8*1024*1024):h.update(b)
 return h.hexdigest()
fs=load('image-roundtrip-verification.json');supercheck=load('super-roundtrip-verification.json');boot=load('boot-verification.json');policy=load('policy-validation.json');compression=load('recovery-super-compression.json');tests=load('recovery-installer-tests.json');debloat=load('debloat-light.json')
snapshot=load('live-snapshot-verification.json')
assert snapshot['all_11_partition_images_match_live_sha256']
derivation=load('release-derived-images.json') if (root/'reports/release-derived-images.json').exists() else None
if derivation:
 assert derivation['base_snapshot_sha256']==digest(root/'reports/live-snapshot-verification.json')
 assert derivation['source_changes_audited'] and set(derivation['modified_partitions'])=={'product','system_ext','vendor'}
 assert set(derivation['partitions'])==set(snapshot['partitions'])
 for part,data in snapshot['partitions'].items():
  if part not in derivation['modified_partitions']:assert derivation['partitions'][part]==data
package_parts=derivation['partitions'] if derivation else snapshot['partitions']
for part,data in package_parts.items():
 assert digest(out/(part+'.img'))==data['sha256'],part
 assert (out/(part+'.img')).stat().st_size==data['bytes'],part
assert len(fs)==6 and all(v['ownership_modes_and_labels_match'] for v in fs.values())
assert len(supercheck)==6 and all(supercheck.values()) and all(boot.values()) and policy['passed']
assert compression['decompression_roundtrip_verified'] and all(t['passed'] for t in tests['scenarios'])
staged_super=stage/'super.img.zst'
if not staged_super.exists():
 archive=out/'kiproject-HOS4-port.zip'
 with zipfile.ZipFile(archive) as z, z.open('super.img.zst') as src, staged_super.open('wb') as dst:
  shutil.copyfileobj(src,dst,8*1024*1024)
assert digest(stage/'super.img.zst')==compression['compressed_sha256']
for part,data in fs.items():assert digest(out/(part+'.img'))==data['sha256'],part
images=['boot','vendor_boot','dtbo','vbmeta_system','vbmeta'];(stage/'images').mkdir(exist_ok=True)
for part in images:shutil.copy2(out/(part+'.img'),stage/'images'/(part+'.img'))
imageinfo={p+'.img':{'bytes':(stage/'images'/(p+'.img')).stat().st_size,'sha256':digest(stage/'images'/(p+'.img'))} for p in images}
for part in images:
 assert imageinfo[part+'.img']['sha256']==package_parts[part]['sha256']
 assert imageinfo[part+'.img']['bytes']==package_parts[part]['bytes']
(stage/'images/SHA256SUMS').write_text(''.join(v['sha256']+'  '+p+'\n' for p,v in imageinfo.items()))
staging_kib=(sum(v['bytes'] for v in imageinfo.values())+1023)//1024+65536
def write_build_env(offset):
 # Fixed-width decimal fields keep every ZIP member offset stable.
 (stage/'build.env').write_text(f"INSTALLER_REVISION='{revision}'\nSUPER_BYTES={compression['raw_bytes']}\nSUPER_SHA256='{compression['raw_sha256']}'\nSTAGING_KIB={staging_kib}\nSUPER_ZIP_OFFSET={offset:<20d}\nSUPER_ZIP_BYTES={compression['zstd_bytes']:<20d}\n")
write_build_env(0)
shutil.copy2(root/'reports/debloat-light.json',stage/'DEBLOAT-LIGHT.json')
shutil.copy2(root/'reports/recovery-installer-tests.json',stage/'INSTALLER-TESTS.json')
shutil.copy2(root/'reports/recovery-live-readonly-probe.json',stage/'LIVE-READONLY-PROBE.json')
public_snapshot={k:v for k,v in snapshot.items() if k!='serial'}
(stage/'LIVE-SNAPSHOT.json').write_text(json.dumps(public_snapshot,indent=2)+'\n')
if derivation:(stage/'IMAGE-PROVENANCE.json').write_text(json.dumps(derivation,indent=2)+'\n')
manifest={
 'name':'Ki Project - HOS4 Port (POCO F4 / munch)',
 'installer_revision':revision,
 'installer_reference':'MUNCH#Port#4.0.24.0_Stable_NoSaori#indone#_zyn.zip shell package_extract_file/package_extract_zstd/flash_partition pattern; adapted device/slot/hash guards and 64-bit super reader',
 'type':'recovery shell update-binary ZIP installer; TWRP recovery included',
 'devices':['munch','munchin'],'device_boot_tested':not bool(derivation),'baseline_device_boot_tested':True,'device_installer_tested':False,
 'derived_image_provenance':derivation,
 'app_integrations':json.loads((stage/'APP-INTEGRATIONS-20261118.json').read_text()) if (stage/'APP-INTEGRATIONS-20261118.json').exists() else None,
 'partition_flash_booted':['product','system_ext'],
 'kernel':snapshot['kernel_version'],
 'live_snapshot':public_snapshot,
 'recovery_ramdisk':load('boot-build.json'),
 'debloat':debloat,'small_images':imageinfo,'super':compression,
 'partition_layout':load('super-build.json'),
 'verification':{'filesystem_roundtrip':fs,'super_roundtrip':supercheck,'boot':boot,'policy':policy,'installer_host_simulation':tests,'live_readonly_probe':load('recovery-live-readonly-probe.json')},
 'installer_behavior':{'target_slot':'a','format_data':False,'reboot':False,'writes':['super',*[p+'_a' for p in images]],'preflash_super_sha256':True,'postflash_readback_sha256':True,'super_reader':'bundled BusyBox dd exact 64-bit byte range of ZIP_STORED member; no recovery unzip for super','slot_control':'requires bootloader slot _a already active; no bootctl or slot changes'},
 'limitations':[('The product and system_ext partition updates booted on device; the vendor image in this derived package was not flashed for this app update. Clean-flash ZIP and the downgraded app feature behavior remain untested; battery savings are unmeasured' if derivation else 'This rebuilt full ZIP has not been clean-flashed; all 11 packaged image sources match the recorded boot-tested phone snapshot'),'Existing diagnostic boot collector retained from the tested baseline','User apps, accounts, app data and settings stored in userdata are not included','Millet backend and BCL percentage sensor limitations remain as on the tested phone','64-bit apps; 32-bit native vendor HAL compatibility only','FBE encryption kept (stock userdata scheme)','Slot B logical partitions empty','OTA updates unsupported'],
 'source_archives':{'stock':'munch_id_global_images_OS1.0.8.0.ULMIDXM_20250409.0000.00_14.0_id_e7da784880.tgz','donor':'annibale_global-ota_full-OS4.0.2.0.XPKMIXM-user-17.0-52a5ad5b93.zip','reference':'MUNCH#Port#4.0.24.0_Stable_NoSaori#indone#_zyn.zip','twrp':'/home/kiki/Unduhan/TWRP LATEST (A12-A16).img'},
}
(stage/'BUILD-MANIFEST.json').write_text(json.dumps(manifest,indent=2,ensure_ascii=False))
# Include readable files first, large data last. TWRP native ziptool supports ZIP64.
files=sorted(p for p in stage.rglob('*') if p.is_file() and p.name!='super.img.zst')
files.append(stage/'super.img.zst')
def local_header_bytes(p):
 return 30+len(p.relative_to(stage).as_posix().encode())+(20 if p.stat().st_size*1.05>zipfile.ZIP64_LIMIT else 0)
payload_offset=sum(local_header_bytes(p)+p.stat().st_size for p in files[:-1])+local_header_bytes(files[-1])
write_build_env(payload_offset)
archive=out/'kiproject-HOS4-port.zip'
candidate=archive.with_suffix('.zip.partial')
with zipfile.ZipFile(candidate,'w',zipfile.ZIP_STORED,allowZip64=True) as z:
 for p in files:z.write(p,p.relative_to(stage).as_posix())
print('Recovery ZIP built:',candidate.stat().st_size,'bytes; checking CRC...',flush=True)
with zipfile.ZipFile(candidate) as z:
 info=z.getinfo('super.img.zst')
 assert info.compress_type==zipfile.ZIP_STORED
 with candidate.open('rb') as f:
  f.seek(info.header_offset);header=f.read(30)
  name_len,extra_len=struct.unpack_from('<HH',header,26)
 assert info.header_offset+30+name_len+extra_len==payload_offset
 # Read every member fully (also checking ZIP CRC), and verify that the bytes
 # actually stored in the archive match the already verified image payloads.
 for member in z.infolist():
  h=hashlib.sha256()
  with z.open(member) as f:
   while chunk:=f.read(8*1024*1024):h.update(chunk)
  if member.filename=='super.img.zst':assert h.hexdigest()==compression['compressed_sha256']
  elif member.filename.startswith('images/') and member.filename.endswith('.img'):
   assert h.hexdigest()==imageinfo[member.filename.split('/')[-1]]['sha256']
 assert 'META-INF/com/google/android/update-binary' in z.namelist()
 assert z.getinfo('META-INF/com/google/android/update-binary').external_attr>>16 & 0o111
 assert 'super.img' not in z.namelist() and 'super.img.zst' in z.namelist()
hashvalue=digest(candidate)
candidate.replace(archive)
archive.with_suffix('.zip.sha256').write_text(hashvalue+'  '+archive.name+'\n')
report={'archive':str(archive),'bytes':archive.stat().st_size,'sha256':hashvalue,'zip_crc_verified':True,'archive_payload_sha256_verified':True,'super_payload_offset':payload_offset,'super_reader':'bundled BusyBox dd byte range, ZIP_STORED','all_11_images_match_live_phone':not bool(derivation),'source_image_provenance_verified':True,'modified_partitions':derivation['modified_partitions'] if derivation else [],'members':[p.relative_to(stage).as_posix() for p in files],'host_installer_scenarios':len(tests['scenarios']),'real_device_tested':False}
(root/'reports/recovery-package-verification.json').write_text(json.dumps(report,indent=2))
staged_super.unlink(missing_ok=True)
shutil.rmtree(stage/'images',ignore_errors=True)
print('Verified recovery ZIP:',hashvalue,flush=True)
