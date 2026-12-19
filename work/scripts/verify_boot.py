from pathlib import Path
import subprocess,json,gzip
root=Path(__file__).resolve().parents[1];out=root/'output';dest=root/'verify/boot';dest.mkdir(parents=True,exist_ok=True)
for part in ['boot','vendor_boot']:
 subprocess.run(['unpack_bootimg','--boot_img',str(out/(part+'.img')),'--out',str(dest/part)],check=True,stdout=subprocess.DEVNULL)
build=json.loads((root/'reports/boot-build.json').read_text())
capacities=build.get('partition_capacity',{'boot':128*1024**2,'vendor_boot':96*1024**2})
checks={
 'ki_kernel_matches':(dest/'boot/kernel').read_bytes()==(root/'kernel/kernels/miui/Image').read_bytes(),
 'selected_recovery_ramdisk_matches':(dest/'boot/ramdisk').read_bytes()==(root/json.loads((root/'reports/boot-build.json').read_text()).get('ramdisk_source_path','stock/boot/ramdisk')).read_bytes(),
 'ki_stock_dtb_matches':(dest/'vendor_boot/dtb').read_bytes()==(root/'kernel/kernels/miui/dtb_stock').read_bytes(),
 'vendor_ramdisk_matches':(dest/'vendor_boot/vendor_ramdisk').read_bytes()==(root/'port/vendor_ramdisk.gz').read_bytes(),
 'stock_dtbo_matches':(out/'dtbo.img').read_bytes()==(root/'stock/images/dtbo.img').read_bytes(),
 'boot_within_verified_partition_capacity':(out/'boot.img').stat().st_size<=capacities['boot'],
 'vendor_boot_within_verified_partition_capacity':(out/'vendor_boot.img').stat().st_size<=capacities['vendor_boot'],
}
snapshot_path=root/'reports/live-snapshot-verification.json'
if snapshot_path.exists():
 import hashlib
 snapshot=json.loads(snapshot_path.read_text())
 for part in ['boot','vendor_boot','dtbo','vbmeta','vbmeta_system']:
  with (out/(part+'.img')).open('rb') as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
  checks[part+'_matches_live_partition']=sha==snapshot['partitions'][part]['sha256']
assert all(checks.values()),checks
(root/'reports/boot-verification.json').write_text(json.dumps(checks,indent=2))
print('Boot verification passed.')
