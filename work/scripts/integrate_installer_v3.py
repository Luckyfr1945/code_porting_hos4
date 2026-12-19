from pathlib import Path
from zipfile import ZipFile
import shutil
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parents[1]
rom = root / 'port/ROM/system/system'
source = Path('/home/kiki/Unduhan/New_UI_Package_InstallerV3@kashis_cringey_stuffs.zip')
target_dir = rom / 'priv-app/GooglePackageInstaller'
target = target_dir / 'GooglePackageInstaller.apk'
backup = root / 'backups/installer-v3/GooglePackageInstaller.apk'
backup.parent.mkdir(parents=True, exist_ok=True)
if not backup.exists():
    shutil.copy2(target, backup)
with ZipFile(source) as z, z.open('files/GooglePackageInstaller.apk') as src, target.open('wb') as dst:
    shutil.copyfileobj(src, dst)
shutil.rmtree(target_dir / 'oat', ignore_errors=True)

# Keep the ROM's whitelist and add only permissions requested by this package.
whitelist = rom / 'etc/permissions/privapp-permissions-gms-international-system.xml'
tree = ET.parse(whitelist)
node = tree.find(".//privapp-permissions[@package='com.google.android.packageinstaller']")
assert node is not None
with ZipFile(source) as z:
    mod = ET.fromstring(z.read('files/privapp_whitelist_kashi.pkginstaller.xml'))
mod_node = mod.find(".//privapp-permissions[@package='com.google.android.packageinstaller']")
assert mod_node is not None
existing = {p.attrib['name'] for p in node.findall('permission')}
for permission in mod_node.findall('permission'):
    name = permission.attrib['name']
    if name not in existing:
        ET.SubElement(node, 'permission', {'name': name})
        existing.add(name)
tree.write(whitelist, encoding='utf-8', xml_declaration=True)
print('Integrated NewUI Installer V3 into system; kept privileged permission enforcement.')
