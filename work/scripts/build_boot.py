from pathlib import Path
import subprocess,json,shlex,hashlib,shutil,sys
root=Path(__file__).resolve().parents[1];out=root/'output';out.mkdir(exist_ok=True)
def args_for(img,directory):
 result=subprocess.run(['unpack_bootimg','--boot_img',str(img),'--out',str(directory),'--format','mkbootimg','-0'],capture_output=True,check=True)
 parts=result.stdout.split(b'\0')
 if parts[-1]==b'':parts.pop()
 return [v.decode() for v in parts]
def setarg(args,key,value):
 if key in args:args[args.index(key)+1]=str(value)
 else:args.extend([key,str(value)])
use_twrp='--twrp-experimental' in sys.argv
source_image=root/'twrp/experimental/boot.img' if use_twrp else root/'stock/images/boot.img'
source_unpacked=root/'twrp/experimental/unpacked' if use_twrp else root/'stock/boot'
boot=args_for(source_image,source_unpacked)
setarg(boot,'--kernel',root/'kernel/kernels/miui/Image')
setarg(boot,'--ramdisk',source_unpacked/'ramdisk')
setarg(boot,'--cmdline',('twrpfastboot=1 ' if use_twrp else '')+'e404_args=rom_oem,dtbo_oem,dtb_def,batt_def')
# Header version comes from F4; OS fields track the Android 17 framework build.
setarg(boot,'--os_version','17.0.0');setarg(boot,'--os_patch_level','2026-10')
subprocess.run(['mkbootimg',*boot,'--output',str(out/'boot.img')],check=True)
assert (out/'boot.img').stat().st_size<=128*1024*1024
# Keep stock ramdisk ownership and encryption config, stripping only logical AVB.
ram=root/'stock/vendor_boot.cpio';data=bytearray(ram.read_bytes());pos=0;replaced=0
fstab=(root/'port/ROM/vendor/etc/fstab.qcom').read_bytes()
rebuilt=bytearray()
while pos+110<=len(data):
 h=data[pos:pos+110]
 if h[:6] not in [b'070701',b'070702']:break
 fields=[int(h[6+i*8:14+i*8],16) for i in range(13)]
 size=fields[6];namesize=fields[11];name=bytes(data[pos+110:pos+110+namesize-1]);start=(pos+110+namesize+3)&~3;end=start+size;nextpos=(end+3)&~3
 payload=bytes(data[start:end])
 if name.endswith(b'fstab.qcom'):
  payload=fstab;fields[6]=len(payload);replaced+=1
 header=bytes(h[:6])+b''.join(f'{v:08x}'.encode() for v in fields)
 rebuilt.extend(header+name+b'\0');rebuilt.extend(b'\0'*((-len(rebuilt))%4));rebuilt.extend(payload);rebuilt.extend(b'\0'*((-len(rebuilt))%4))
 pos=nextpos
 if name==b'TRAILER!!!':break
assert replaced==1,replaced
import gzip
rd=root/'port/vendor_ramdisk.gz';rd.write_bytes(gzip.compress(bytes(rebuilt),mtime=0))
vendor=args_for(root/'stock/images/vendor_boot.img',root/'stock/vendor_boot')
setarg(vendor,'--dtb',root/'kernel/kernels/miui/dtb_stock');setarg(vendor,'--vendor_ramdisk',rd)
subprocess.run(['mkbootimg',*vendor,'--vendor_boot',str(out/'vendor_boot.img')],check=True)
assert (out/'vendor_boot.img').stat().st_size<=96*1024*1024
shutil.copy2(root/'stock/images/dtbo.img',out/'dtbo.img')
report={'boot_args':boot,'vendor_boot_args':vendor,'ramdisk_source':str(source_image.relative_to(root)),'ramdisk_source_path':str((source_unpacked/'ramdisk').relative_to(root)),'recovery':'user supplied TWRP-F4-Experimental-261111' if use_twrp else 'stock F4 recovery','dtbo_source':'supplied F4 stock','gpu_profile':'stock','fstab':'stock FBE retained; logical partition AVB removed','kernel_sha256':hashlib.sha256((root/'kernel/kernels/miui/Image').read_bytes()).hexdigest(),'boot_size':(out/'boot.img').stat().st_size,'vendor_boot_size':(out/'vendor_boot.img').stat().st_size}
(root/'reports/boot-build.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
