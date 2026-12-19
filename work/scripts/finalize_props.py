from pathlib import Path
root=Path(__file__).resolve().parents[1];rom=root/'port/ROM'
def update(path,values):
 lines=path.read_text().splitlines();out=[];seen=set()
 for l in lines:
  k=l.partition('=')[0]
  if k in values:
   if k not in seen:out.append(k+'='+values[k]);seen.add(k)
  else:out.append(l)
 out.extend(k+'='+v for k,v in values.items() if k not in seen);path.write_text('\n'.join(out)+'\n')
update(rom/'product/etc/build.prop',{
 'ro.product.product.device':'munch','ro.product.product.model':'POCO F4',
 'ro.product.product.marketname':'POCO F4','ro.product.product.name':'munch_id_global',
 'ro.product.build.fingerprint':'POCO/munch_id_global/munch:17/CP2A.260605.016/OS4.0.2.0.XPKMIXM:user/release-keys',
 'ro.build.flavor':'munch_id_global-user',
 'ro.build.description':'munch_id_global-user 17 CP2A.260605.016 OS4.0.2.0.XPKMIXM release-keys',
})
# Remove donor partition assumptions; this experimental port has no OTA package.
p=rom/'mi_ext/etc/build.prop'
update(p,{'ro.vendor.build.ab_ota_partitions':'boot,dtbo,mi_ext,odm,product,system,system_ext,vbmeta,vbmeta_system,vendor,vendor_boot','ro.vendor.miui.support_esim':'false'})
print('F4 identity finalized; donor SDK/build identifiers retained.')

# Donor ART remains 64-bit; 32-bit support is restricted to native vendor HALs.
update(rom/'vendor/default.prop', {'ro.zygote':'zygote64'})
for base in ['system/system','vendor']:
 update(rom/base/'build.prop', {'ro.product.property_source_order':'product,odm,vendor,system_ext,system'})
