from pathlib import Path
import hashlib, json, struct, zipfile

root=Path(__file__).resolve().parents[1]
old=root/'output/kiproject-HOS4-port.zip'
new=root/'output/kiproject-HOS4-port-InstallerV3.zip'
zstd=root/'recovery-package/super.img.zst'
compression=json.loads((root/'reports/recovery-super-compression.json').read_text())
system=root/'output/system.img'
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for chunk in iter(lambda:f.read(8*1024*1024),b''):h.update(chunk)
 return h.hexdigest()
system_sha=sha(system)
with zipfile.ZipFile(old) as src:
 data={i.filename:src.read(i) for i in src.infolist() if i.filename!='super.img.zst'}
 manifest=json.loads(data['BUILD-MANIFEST.json'])
 manifest['device_boot_tested']=False
 manifest['device_installer_tested']=False
 manifest['partition_flash_booted']=['product','system_ext']
 manifest['limitations'].insert(0,'Installer V3 tested on the same phone through built-in NoMount; integrated system image and full recovery ZIP have not been flashed.')
 manifest['super']=compression
 manifest['partition_layout']=json.loads((root/'reports/super-build.json').read_text())
 manifest['derived_image_provenance']['modified_partitions']=sorted(set(manifest['derived_image_provenance']['modified_partitions'])|{'system'})
 manifest['derived_image_provenance']['partitions']['system']={'bytes':system.stat().st_size,'sha256':system_sha}
 manifest['app_integrations']['newui_package_installer_v3']={'package':'com.google.android.packageinstaller','location':'/system/priv-app/GooglePackageInstaller/GooglePackageInstaller.apk','original_signature_differs':True,'module_test_booted':True,'system_image_boot_tested':False,'permission_whitelist_extended':True,'privapp_enforcement_disabled':False}
 data['BUILD-MANIFEST.json']=json.dumps(manifest,indent=2,ensure_ascii=False).encode()
 provenance=json.loads(data['IMAGE-PROVENANCE.json'])
 provenance['modified_partitions']=sorted(set(provenance['modified_partitions'])|{'system'})
 provenance['partitions']['system']={'bytes':system.stat().st_size,'sha256':system_sha}
 data['IMAGE-PROVENANCE.json']=json.dumps(provenance,indent=2).encode()
 integrations=json.loads(data['APP-INTEGRATIONS-20261118.json'])
 integrations['newui_package_installer_v3']=manifest['app_integrations']['newui_package_installer_v3']
 data['APP-INTEGRATIONS-20261118.json']=json.dumps(integrations,indent=2).encode()
 data['README-ID.txt']+=b'\nNewUI Package Installer V3 integrated into system partition. AOD mod is not included.\n'
 data['build.env']=f"INSTALLER_REVISION='20261118-INSTALLER-V3'\nSUPER_BYTES={compression['raw_bytes']}\nSUPER_SHA256='{compression['raw_sha256']}'\nSTAGING_KIB=393472\nSUPER_ZIP_OFFSET={0:<20d}\nSUPER_ZIP_BYTES={compression['zstd_bytes']:<20d}\n".encode()
 names=sorted(data)+['super.img.zst']
 def offset():
  total=0
  for name in names:
   size=zstd.stat().st_size if name=='super.img.zst' else len(data[name])
   total+=30+len(name.encode())+(20 if size>zipfile.ZIP64_LIMIT else 0)
   if name!='super.img.zst':total+=size
  return total
 data['build.env']=data['build.env'].replace(f'{0:<20d}'.encode(),f'{offset():<20d}'.encode(),1)
 partial=new.with_suffix('.zip.partial')
 with zipfile.ZipFile(partial,'w',zipfile.ZIP_STORED,allowZip64=True) as out:
  for name in names[:-1]:
   info=src.getinfo(name)
   out.writestr(info,data[name])
  out.write(zstd,'super.img.zst')
 with zipfile.ZipFile(partial) as check:
  info=check.getinfo('super.img.zst')
  with partial.open('rb') as f:
   f.seek(info.header_offset);header=f.read(30)
  n,e=struct.unpack_from('<HH',header,26)
  assert info.header_offset+30+n+e==offset()
  assert info.file_size==compression['zstd_bytes']
  assert check.testzip() is None
 partial.replace(new)
 new.with_suffix('.zip.sha256').write_text(sha(new)+'  '+new.name+'\n')
 print(new,sha(new))
