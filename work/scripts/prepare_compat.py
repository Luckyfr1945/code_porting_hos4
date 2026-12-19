from pathlib import Path
import shutil,json,subprocess
root=Path(__file__).resolve().parents[1];rom=root/'port/ROM';ref=root/'reference/full'
log=[]
def copy(src,dst,reason):
 if src.is_dir():
  if dst.exists():
   for existing in dst.rglob('*'):
    if not existing.is_symlink():existing.chmod(existing.stat().st_mode | 0o200)
  for link in src.rglob('*'):
   target=dst/link.relative_to(src)
   if link.is_symlink() and target.is_symlink():target.unlink()
  shutil.copytree(src,dst,symlinks=True,dirs_exist_ok=True)
 else:
  dst.parent.mkdir(parents=True,exist_ok=True)
  if dst.is_symlink():dst.unlink()
  elif dst.exists():dst.chmod(dst.stat().st_mode | 0o200)
  shutil.copy2(src,dst,follow_symlinks=False)
 log.append({'source':str(src.relative_to(root)),'target':str(dst.relative_to(root)),'reason':reason})
# Start vendor from the supplied F4 stock. No donor hardware or reference GPU/thermal changes.
copy(root/'stock/vendor_full/vendor_a',rom/'vendor','stock F4 hardware baseline')
for suffix in ['fs_config','file_contexts','fs_options']:
 copy(root/'stock/vendor_full/config'/('vendor_a_'+suffix),rom/'config'/('vendor_'+suffix),'stock vendor metadata')
# Old 32-bit vendor processes require a 32-bit linker, Bionic and platform libraries.
copy(ref/'system/system/lib',rom/'system/system/lib','32-bit native compatibility for vendor processes')
for name in ['linker','linker_asan']:
 src=ref/'system/system/bin/bootstrap'/name
 if src.exists():copy(src,rom/'system/system/bin/bootstrap'/name,'32-bit bootstrap linker')
p=rom/'system/system/bin/linker'
if not p.exists() and not p.is_symlink():p.symlink_to('/apex/com.android.runtime/bin/linker')
copy(ref/'system/system/apex/com.android.runtime.apex',rom/'system/system/apex/com.android.runtime.apex','dual ABI Bionic runtime from Android 17 reference')
copy(ref/'system_ext/apex/com.android.vndk.v30.apex',rom/'system_ext/apex/com.android.vndk.v30.apex','VNDK 30 required by stock vendor')
# Preserve donor VNDK 34 alongside VNDK 30 for donor native services.
p=rom/'system_ext/etc/vintf/manifest.xml';text=p.read_text()
if '<version>30</version>' not in text:text=text.replace('</manifest>','    <vendor-ndk>\n        <version>30</version>\n    </vendor-ndk>\n</manifest>')
p.write_text(text)
for part,base in [('system','system/system'),('system_ext','system_ext'),('product','product')]:
 for name in ['30.0.cil','30.0.compat.cil']:
  src=ref/base/'etc/selinux/mapping'/name
  if src.exists():copy(src,rom/base/'etc/selinux/mapping'/name,'legacy vendor SELinux mapping; compilation required')
for name in ['AospFrameworkResOverlay.apk','DevicesAndroidOverlay.apk','MiuiFrameworkResOverlay.apk']:
 copy(root/'stock/ROM/product_a/overlay'/name,rom/'product/overlay'/name,'stock F4 device overlay per supplied guide')
# Ki has no userfaultfd. Keep donor ART and Java framework matched and 64-bit.
p=rom/'product/etc/build.prop';text=p.read_text().replace('ro.dalvik.vm.enable_uffd_gc=true','ro.dalvik.vm.enable_uffd_gc=false');p.write_text(text)
# Unsigned custom framework images need first-stage fstab to omit AVB descriptors.
# Retain stock FBE and metadata encryption; do not inherit reference's decrypted /data.
p=rom/'vendor/etc/fstab.qcom';lines=[]
for line in p.read_text().splitlines():
 if line and not line.lstrip().startswith('#'):
  fields=line.split()
  if len(fields)==5 and ('logical' in fields[4].split(',')):
   fields[4]=','.join(x for x in fields[4].split(',') if x!='avb' and not x.startswith(('avb=','avb_keys=')))
   line='\t'.join(fields)
 lines.append(line)
p.write_text('\n'.join(lines)+'\n')
(root/'reports/compatibility-changes.json').write_text(json.dumps(log,indent=2))
print('Compatibility layer prepared:',len(log),'copy operations')
