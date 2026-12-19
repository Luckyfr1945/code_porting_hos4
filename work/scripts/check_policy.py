"""Compile the staged Android CIL files with host libsepol, without installing anything.
API sequence follows SELinuxProject/selinux secilc/secilc.c.
"""
from pathlib import Path
import ctypes as c,sys,json
sys.path.insert(0,str(Path(__file__).resolve().parent))
root=Path(__file__).resolve().parents[1];rom=root/'port/ROM'
lib=c.CDLL('/usr/lib64/libsepol.so.2');ptr=c.c_void_p
lib.cil_db_init.argtypes=[c.POINTER(ptr)];lib.cil_db_destroy.argtypes=[c.POINTER(ptr)]
lib.cil_add_file.argtypes=[ptr,c.c_char_p,c.c_char_p,c.c_size_t];lib.cil_add_file.restype=c.c_int
lib.cil_compile.argtypes=[ptr];lib.cil_compile.restype=c.c_int
lib.cil_build_policydb.argtypes=[ptr,c.POINTER(ptr)];lib.cil_build_policydb.restype=c.c_int
lib.sepol_policydb_free.argtypes=[ptr]
files=[rom/'system/system/etc/selinux/plat_sepolicy.cil']
for base,policy in [('system/system','plat'),('system_ext','system_ext'),('product','product')]:
 d=rom/base/'etc/selinux'
 if policy!='plat' and (d/(policy+'_sepolicy.cil')).exists():files.append(d/(policy+'_sepolicy.cil'))
 for n in ['30.0.cil','30.0.compat.cil']:
  if (d/'mapping'/n).exists():files.append(d/'mapping'/n)
for part in ['vendor','odm']:
 d=rom/part/'etc/selinux'
 for n in (['plat_pub_versioned.cil','vendor_sepolicy.cil'] if part=='vendor' else ['odm_sepolicy.cil']):
  if (d/n).exists():files.append(d/n)
db=ptr();pdb=ptr();lib.cil_db_init(c.byref(db))
try:
 for name,value in [('cil_set_mls',1),('cil_set_multiple_decls',1),('cil_set_disable_neverallow',1),('cil_set_policy_version',30),('cil_set_attrs_expand_generated',1)]:
  f=getattr(lib,name);f.argtypes=[ptr,c.c_int];f(db,value)
 for p in files:
  b=p.read_bytes();rc=lib.cil_add_file(db,str(p).encode(),b,len(b))
  if rc:raise RuntimeError(f'cil_add_file failed: {p}: {rc}')
 rc=lib.cil_compile(db)
 if rc:raise RuntimeError(f'cil_compile failed: {rc}')
 rc=lib.cil_build_policydb(db,c.byref(pdb))
 if rc:raise RuntimeError(f'cil_build_policydb failed: {rc}')
 print('Policy compiled successfully for kernel policy version 30.')
 import build_precompiled_sepolicy as pre
 stale=pre.check()
 if stale:raise RuntimeError('precompiled_sepolicy out of date (run scripts/build_precompiled_sepolicy.py): '+'; '.join(stale))
 if pre.PRECOMPILED.exists():print('precompiled_sepolicy in sync with all CIL inputs.')
 (root/'reports/policy-validation.json').write_text(json.dumps({'passed':True,'policy_version':30,'neverallow_checked':False,'files':[str(p.relative_to(root)) for p in files]},indent=2))
finally:
 if pdb:lib.sepol_policydb_free(pdb)
 lib.cil_db_destroy(c.byref(db))
