from pathlib import Path
import shutil,json
root=Path(__file__).resolve().parents[1]
rom=root/'port/ROM';stock=root/'stock/ROM'
backup=root/'port/original_props';backup.mkdir(exist_ok=True)
changes=[]
def patch(relative, values):
 p=rom/relative;b=backup/relative
 if not b.exists():
  b.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,b)
 lines=p.read_text().splitlines();seen=set();out=[]
 for line in lines:
  key=line.split('=',1)[0] if '=' in line and not line.startswith('#') else None
  if key in values:
   if key not in seen:out.append(key+'='+values[key]);seen.add(key)
  else:out.append(line)
 out.extend(k+'='+v for k,v in values.items() if k not in seen)
 p.write_text('\n'.join(out)+'\n');changes.append({'file':relative,'properties':values})
patch('mi_ext/etc/build.prop',{'ro.product.mod_device':'munch_id_global','ro.miui.build.region':'id'})
patch('product/etc/build.prop',{'ro.product.product.name':'munch_global','ro.sf.lcd_density':'440','persist.miui.density_v2':'440','ro.miui.notch':'1'})
for directory in ['device_features','displayconfig']:
 src=stock/'product_a/etc'/directory;dst=rom/'product/etc'/directory
 if not src.is_dir():raise RuntimeError('Missing stock '+directory)
 saved=root/'port/original_product_etc'/directory
 if dst.exists() and not saved.exists():
  saved.parent.mkdir(parents=True,exist_ok=True);shutil.copytree(dst,saved,symlinks=True)
 if dst.exists():shutil.rmtree(dst)
 shutil.copytree(src,dst,symlinks=True)
 changes.append({'directory':str(dst.relative_to(root)),'source':str(src.relative_to(root))})
(root/'reports/device-preparation.json').write_text(json.dumps(changes,indent=2))
print('Device preparation complete; vendor compatibility, overlays, fingerprints and boot integration remain pending.')
