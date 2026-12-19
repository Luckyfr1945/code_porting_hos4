"""Exercise the real shell installer with filesystem-backed fake block I/O.
The distributed installer has no mock/test switch. Only this temporary copy
replaces the hardware-access functions. No /dev nodes are opened by this test.
"""
from pathlib import Path
import tempfile,subprocess,hashlib,zipfile,os,json,shutil
root=Path(__file__).resolve().parents[1]
script=(root/'recovery-package/install.sh').read_text()
assert script.rstrip().endswith('main "$@"')
functions=script.rstrip().rsplit('main "$@"',1)[0].replace('write_super() {','real_write_super() {')
scenarios=['success_slot_a','success_dirty_flash_caches','success_no_twrp_property','success_orangefox','success_sideload','success_no_toybox','sideload_corrupt','sideload_write_failure','reject_slot_b','wrong_device','wrong_recovery','super_too_small','boot_too_small','small_image_corrupt','super_corrupt','unmount_failure','write_failure','slot_changed','zip_truncated','range_missing','range_wrong']
results=[]
with tempfile.TemporaryDirectory(prefix='ki-recovery-test-',dir='/tmp') as temp:
 base=Path(temp)
 for scenario in scenarios:
  case=base/scenario;case.mkdir();stage=case/'stage';stage.mkdir();(stage/'bin').mkdir();(stage/'images').mkdir();(stage/'cts').mkdir();shutil.copyfile(root/'recovery-package/cts/core_annotator.fb',stage/'cts/core_annotator.fb');blocks=case/'blocks';blocks.mkdir()
  raw=b'KI-TEST-SUPER\0'*16384;sha=hashlib.sha256(raw).hexdigest();zstd=subprocess.check_output(['zstd','-q','-c'],input=raw)
  imgs={p:(p+' fixture\n').encode()*64 for p in ['boot','vendor_boot','dtbo','vbmeta','vbmeta_system']}
  for name in ['super',*[n+'_a' for n in imgs]]:(blocks/name).write_bytes(b'\0'*(len(raw) if name=='super' else 8192))
  if scenario=='super_too_small':(blocks/'super').write_bytes(b'\0'*1024)
  if scenario=='boot_too_small':(blocks/'boot_a').write_bytes(b'\0'*8)
  (case/'slot').write_text('1' if scenario=='reject_slot_b' else '0')
  if scenario=='sideload_corrupt':zstd=zstd[:-1]+bytes([zstd[-1]^1]) # damage the frame's XXH64 checksum
  zstsha='0'*64 if scenario=='super_corrupt' else hashlib.sha256(zstd).hexdigest()
  (stage/'build.env').write_text(f"INSTALLER_REVISION='20261119-FAST-TEST'\nSUPER_BYTES={len(raw)}\nSUPER_SHA256='{sha}'\nSUPER_ZST_SHA256='{zstsha}'\nSTAGING_KIB=1\n")
  hashes=''.join(hashlib.sha256(data).hexdigest()+'  '+name+'.img\n' for name,data in imgs.items())
  (stage/'images/SHA256SUMS').write_text(hashes)
  sideload=scenario.startswith('sideload') or scenario.startswith('success_sideload')
  # TWRP/OrangeFox serve adb sideload packages at /sideload/package.zip.
  archive=case/'sideload/package.zip' if sideload else case/'test package.zip'
  archive.parent.mkdir(exist_ok=True)
  with zipfile.ZipFile(archive,'w') as z:
   z.writestr('super.img.zst',zstd)
   for name,data in imgs.items():z.writestr('images/'+name+'.img',data+(b'corrupt' if scenario=='small_image_corrupt' and name=='boot' else b''))
  with zipfile.ZipFile(archive) as z:
   info=z.getinfo('super.img.zst')
   offset=info.header_offset+30+len(info.filename.encode())
  if scenario!='range_missing':
   with (stage/'build.env').open('a') as f:
    f.write(f'SUPER_ZIP_OFFSET={offset+(1 if scenario=="range_wrong" else 0)}\nSUPER_ZIP_BYTES={len(zstd)}\n')
  if scenario=='zip_truncated':
   with archive.open('r+b') as f:f.truncate(offset+len(zstd)-1)
  # Model a recovery unzip which cannot stream large ZIP64 payloads.
  # Small-member extraction remains available for bootstrap/images.
  (stage/'bin/unzip').write_text('#!/bin/sh\n[ "$1" != -p ] || exit 77\nexec /usr/bin/unzip "$@"\n')
  (stage/'bin/unzip').chmod(0o755)
  bb=stage/'bin/busybox'
  bb.write_text('''#!/bin/bash
set -eu
applet=$1; shift
if [ "$applet" = dd ]; then
 case " $* " in
  *" of="*) :;;
  *) case " $* " in *skip_bytes*) echo "$*" >> "$CASE_DIR/payload_reads";; esac
    exec /usr/bin/dd "$@";;
 esac
 echo "$*" >> "$CASE_DIR/writes"
 case "$SCENARIO" in
  write_failure) exit 1;;
 esac
 /usr/bin/dd "$@" 2>/dev/null
 exit 0
fi
exec "$applet" "$@"
''');bb.chmod(0o755)
  if scenario=='sideload_write_failure':
   # zstd dies mid-stream: abort before any other partition is flashed.
   (stage/'bin/zstd').write_text('#!/bin/sh\nhead -c 100 >/dev/null\nexit 1\n')
   (stage/'bin/zstd').chmod(0o755)
  else:
   (stage/'bin/zstd').symlink_to(shutil.which('zstd'))
  tb=stage/'bin/toybox'
  if scenario=='success_no_toybox':tb.write_text('#!/bin/sh\nexit 1\n')
  else:tb.write_text('#!/bin/sh\n[ "$1" = sha256sum ] || exit 1\nshift\necho used >> "$CASE_DIR/toybox_used"\nexec sha256sum "$@"\n')
  tb.chmod(0o755)
  overrides='''
property() {
 case "$1" in
  init.svc.recovery) [ "$SCENARIO" = wrong_recovery ] || printf running;;
  ro.twrp.version) case "$SCENARIO" in success_no_twrp_property|success_orangefox) :;; *) printf '3.7.1';; esac;;
  ro.orangefox.release.version) [ "$SCENARIO" != success_orangefox ] || printf R12.0;;
  ro.boot.slot_suffix) if [ "$(cat "$CASE_DIR/slot")" = 0 ]; then printf _a; else printf _b; fi;;
  ro.product.device) if [ "$SCENARIO" = wrong_device ]; then printf 'other'; else printf 'munch'; fi;;
 esac
 return 0
}
resolve_block() { [ -f "$CASE_DIR/blocks/$1" ] || return 1; printf '%s' "$CASE_DIR/blocks/$1"; }
block_size() { wc -c < "$1" | tr -d ' '; }
write_super() {
 echo super >> "$CASE_DIR/writes"
 [ "$SCENARIO" != write_failure ] || return 1
 real_write_super || return 1
}
prepare_mounts() {
 [ "$SCENARIO" != unmount_failure ] || abort 'Mock mounted partition'
 if [ "$SCENARIO" = slot_changed ]; then printf 1 > "$CASE_DIR/slot"; fi
}
main "$@"
'''
  dirty_data=case/('dirty_data' if scenario=='success_dirty_flash_caches' else 'no_data')
  if scenario=='success_dirty_flash_caches':
   (dirty_data/'system/package_cache/abc').mkdir(parents=True)
   (dirty_data/'system/package_cache/abc/pkg.cache').write_text('old')
   (dirty_data/'system/job').mkdir(parents=True)
   (dirty_data/'system/job/jobs_10195.xml').write_text('<job package="com.android.mms"/>')
   (dirty_data/'system/job/jobs_1000.xml').write_text('<job package="android"/>')
   (dirty_data/'system/packages.xml').write_text('<packages/>')
   (dirty_data/'resource-cache').mkdir(parents=True)
   (dirty_data/'resource-cache/product@overlay@X.apk@idmap').write_bytes(b'old')
   (dirty_data/'resource-cache/com.android.systemui-accent.frro').write_bytes(b'keep')
   (dirty_data/'dalvik-cache/arm64').mkdir(parents=True)
   (dirty_data/'dalvik-cache/arm64/product@app@Settings.apk@classes.vdex').write_bytes(b'stale')
   (dirty_data/'dalvik-cache/arm64/data@app@userapp.apk@classes.vdex').write_bytes(b'keep')
   (dirty_data/'misc/apexdata/com.android.art/dalvik-cache/arm64').mkdir(parents=True)
   (dirty_data/'misc/apexdata/com.android.art/dalvik-cache/arm64/boot-framework.art').write_bytes(b'stale')
   (dirty_data/'misc/apexdata/com.android.art/dalvik-cache/arm64/data@app@userapp.apk@classes.vdex').write_bytes(b'keep')
   (dirty_data/'system/job/jobs_10299.xml').write_text('<job package="com.google.android.apps.wellbeing"/>')
   (dirty_data/'app/userapp').mkdir(parents=True)
   (dirty_data/'app/userapp/base.apk').write_bytes(b'keep')
   (dirty_data/'user/0/com.xiaomi.aiservice/databases').mkdir(parents=True)
   (dirty_data/'user/0/com.xiaomi.aiservice/databases/ai_db').write_bytes(b'stale')
   (dirty_data/'user/0/com.xiaomi.aiservice/databases/ai_db-wal').write_bytes(b'stale')
   (dirty_data/'user_de/0/com.xiaomi.aiservice/taiyi/plugin/segment_v3_npu/4').mkdir(parents=True)
   (dirty_data/'user_de/0/com.xiaomi.aiservice/taiyi/plugin/segment_v3_npu/4/npu.apk').write_bytes(b'stale')
   (dirty_data/'user_de/0/com.xiaomi.aiservice/taiyi/model/segment_model_qcom_qnn_8950/1').mkdir(parents=True)
   (dirty_data/'user_de/0/com.xiaomi.aiservice/taiyi/model/segment_model_qcom_qnn_8950/1/seg.minn').write_bytes(b'stale')
   (dirty_data/'user_de/0/com.xiaomi.aiservice/taiyi/plugin/segment_v3_gpu/3').mkdir(parents=True)
   (dirty_data/'user_de/0/com.xiaomi.aiservice/taiyi/plugin/segment_v3_gpu/3/gpu.apk').write_bytes(b'keep')
   dd_u0=dirty_data/'user/0/com.google.android.googlequicksearchbox/files/googleapp/shared/datadownload/public'
   dd_u0.mkdir(parents=True)
   (dd_u0/'datadownloadfile_1795483764397').write_bytes(b'hdr'+b'\0'*4096)
   (dd_u0/'datadownloadfile_keep').write_bytes(b'valid')
   (dd_u0/'datadownloadfile_empty').write_bytes(b'')
   sp_u0=dirty_data/'user/0/com.google.android.googlequicksearchbox/shared_prefs'
   sp_u0.mkdir(parents=True)
   (sp_u0/'gms_icing_mdd_groups.xml').write_text('<map/>')
   dd_u10=dirty_data/'user/10/com.google.android.googlequicksearchbox/files/googleapp/shared/datadownload/public'
   dd_u10.mkdir(parents=True)
   (dd_u10/'datadownloadfile_1795483764397').write_bytes((root/'recovery-package/cts/core_annotator.fb').read_bytes())
  runner=case/'run.sh';runner.write_text(functions+overrides)
  env=dict(os.environ,CASE_DIR=str(case),SCENARIO=scenario,DATA_ROOT=str(dirty_data),PATH=str(stage/'bin')+os.pathsep+os.environ['PATH'])
  proc=subprocess.run(['bash',str(runner),'1',str(archive),str(stage)],env=env,capture_output=True,text=True,timeout=60)
  writes=(case/'writes').read_text().splitlines() if (case/'writes').exists() else []
  reads=(case/'payload_reads').read_text().splitlines() if (case/'payload_reads').exists() else []
  if scenario.startswith('success'):
   assert proc.returncode==0,proc.stdout+proc.stderr
   assert (blocks/'super').read_bytes()==raw
   for name,data in imgs.items():assert (blocks/(name+'_a')).read_bytes()[:len(data)]==data
   assert len(writes)==6 and (case/'slot').read_text()=='0'
   # Local ZIP: verify pass + write pass. Sideload: a single pass over USB.
   assert len(reads)==(1 if sideload else 2),(scenario,reads)
   assert (case/'toybox_used').exists()==(scenario!='success_no_toybox'),scenario
   assert 'Verifying super...' not in proc.stdout and '_a...\nui_print\nui_print   Verifying' not in proc.stdout and 'Payload checksums verified' in proc.stdout
   if scenario=='success_dirty_flash_caches':
    assert 'Dirty-flash caches cleaned (/data preserved).' in proc.stdout
    assert not list((dirty_data/'system/package_cache').iterdir())
    assert not (dirty_data/'system/job/jobs_10195.xml').exists()
    assert not (dirty_data/'system/job/jobs_10299.xml').exists()
    assert (dirty_data/'system/job/jobs_1000.xml').exists()
    assert (dirty_data/'system/packages.xml').exists()
    assert not (dirty_data/'resource-cache/product@overlay@X.apk@idmap').exists()
    assert (dirty_data/'resource-cache/com.android.systemui-accent.frro').exists()
    assert not (dirty_data/'dalvik-cache/arm64/product@app@Settings.apk@classes.vdex').exists()
    assert (dirty_data/'dalvik-cache/arm64/data@app@userapp.apk@classes.vdex').exists()
    assert not (dirty_data/'misc/apexdata/com.android.art/dalvik-cache/arm64/boot-framework.art').exists()
    assert (dirty_data/'misc/apexdata/com.android.art/dalvik-cache/arm64/data@app@userapp.apk@classes.vdex').exists()
    assert (dirty_data/'app/userapp/base.apk').exists()
    assert not (dirty_data/'user/0/com.xiaomi.aiservice/databases/ai_db').exists()
    assert not (dirty_data/'user/0/com.xiaomi.aiservice/databases/ai_db-wal').exists()
    assert not (dirty_data/'user_de/0/com.xiaomi.aiservice/taiyi/plugin/segment_v3_npu').exists()
    assert not (dirty_data/'user_de/0/com.xiaomi.aiservice/taiyi/model/segment_model_qcom_qnn_8950').exists()
    assert (dirty_data/'user_de/0/com.xiaomi.aiservice/taiyi/plugin/segment_v3_gpu/3/gpu.apk').exists()
    clean_cts=(root/'recovery-package/cts/core_annotator.fb').read_bytes()
    assert (dirty_data/'user/0/com.google.android.googlequicksearchbox/files/googleapp/shared/datadownload/public/datadownloadfile_1795483764397').read_bytes()==clean_cts
    assert (dirty_data/'user/0/com.google.android.googlequicksearchbox/files/googleapp/shared/datadownload/public/datadownloadfile_keep').read_bytes()==b'valid'
    assert not (dirty_data/'user/0/com.google.android.googlequicksearchbox/files/googleapp/shared/datadownload/public/datadownloadfile_empty').exists()
    assert not (dirty_data/'user/0/com.google.android.googlequicksearchbox/shared_prefs/gms_icing_mdd_groups.xml').exists()
    assert (dirty_data/'user/10/com.google.android.googlequicksearchbox/files/googleapp/shared/datadownload/public/datadownloadfile_1795483764397').read_bytes()==clean_cts
  else:
   assert proc.returncode!=0,scenario
   wrote_super=['write_failure','sideload_corrupt','sideload_write_failure']
   if scenario not in wrote_super:assert not writes,(scenario,writes)
   if scenario in wrote_super:assert len(writes)==1 and (case/'slot').read_text()=='0',(scenario,writes)
   if scenario.startswith('sideload') or scenario=='write_failure':assert 'Do NOT reboot' in proc.stdout,proc.stdout
   if scenario=='super_corrupt':assert 'Nothing was written' in proc.stdout,proc.stdout
  assert not stage.exists(),('temporary extraction not cleaned',scenario)
  results.append({'scenario':scenario,'passed':True,'exit_code':proc.returncode,'write_operations':len(writes),'payload_reads':len(reads)})
  print('PASS',scenario,flush=True)
(root/'reports/recovery-installer-tests.json').write_text(json.dumps({'type':'host-side simulated block devices; not a real TWRP/device test','scenarios':results},indent=2))
