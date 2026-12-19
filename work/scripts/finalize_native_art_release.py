"""Audit the exact native configuration edits and pin release image hashes.

The phone snapshot remains historical evidence; rebuilt images are explicitly
derived artifacts, never relabeled as hashes read from the phone.
"""
from pathlib import Path
import hashlib, json, copy

root = Path(__file__).resolve().parents[1]
backup = root / 'fixes/native-art-rom-20261117'

def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

edits = {
    'product/etc/build.prop': [
        ('# Performance & faster boot/app launch tweaks for munch (SM8250 8-core)',
         '# Bound post-boot compiler parallelism to leave CPU time for the foreground UI.'),
        ('dalvik.vm.dex2oat-threads=8\n',
         'dalvik.vm.dex2oat-threads=4\ndalvik.vm.background-dex2oat-threads=2\n'),
        ('ro.surface_flinger.set_idle_timer_ms=2147483647',
         'ro.surface_flinger.set_idle_timer_ms=1000'),
        ('ro.surface_flinger.set_touch_timer_ms=2147483647',
         'ro.surface_flinger.set_touch_timer_ms=1000'),
        ('ro.surface_flinger.set_display_power_timer_ms=2147483647',
         'ro.surface_flinger.set_display_power_timer_ms=1000'),
    ],
    'vendor/build.prop': [
        ('ro.surface_flinger.set_touch_timer_ms=2147483647',
         'ro.surface_flinger.set_touch_timer_ms=1000'),
        ('ro.surface_flinger.set_idle_timer_ms=2147483647',
         'ro.surface_flinger.set_idle_timer_ms=1000'),
    ],
    'system_ext/etc/init/init.miui.ext.rc': [
        ('setprop dalvik.vm.dex2oat-threads ${system_perf_init.dex2oat-threads}',
         'setprop dalvik.vm.dex2oat-threads 4'),
        ('setprop dalvik.vm.background-dex2oat-threads ${system_perf_init.bg-dex2oat-threads}',
         'setprop dalvik.vm.background-dex2oat-threads 2'),
    ],
    'vendor/etc/init/init.charge_logger.rc': [
        ('on property:sys.boot_completed=1\n    chmod 0660 /sys/class/power_supply/wireless/reverse_chg_mode\n    start charge_logger',
         'on property:sys.boot_completed=1\n    chmod 0660 /sys/class/power_supply/wireless/reverse_chg_mode\n    # Diagnostic charge_logger is on-demand; do not start it on every boot.'),
        ('on charger\n    mkdir /data/vendor/charge_logger 0771 system system\n    chmod 0660 /sys/class/power_supply/wireless/reverse_chg_mode\n    start charge_logger',
         'on charger\n    mkdir /data/vendor/charge_logger 0771 system system\n    chmod 0660 /sys/class/power_supply/wireless/reverse_chg_mode\n    # Keep off-mode charging setup; diagnostic capture remains on-demand.'),
    ],
}
audit = {}
for name, replacements in edits.items():
    before = backup / 'before' / name
    after = root / 'port/ROM' / name
    expected = before.read_text()
    for old, new in replacements:
        assert expected.count(old) == 1, (name, old)
        expected = expected.replace(old, new)
    assert after.read_text() == expected, name
    audit[name] = {'before_sha256': digest(before), 'after_sha256': digest(after)}

baseline = json.loads((root / 'reports/live-snapshot-verification.json').read_text())
fs_path = root / 'reports/image-roundtrip-verification.json'
fs = json.loads(fs_path.read_text())
parts = copy.deepcopy(baseline['partitions'])
changed = ['product', 'system_ext', 'vendor']
for part in changed:
    image = root / 'output' / (part + '.img')
    assert fs[part]['ownership_modes_and_labels_match']
    assert digest(image) == fs[part]['sha256']
    capacity = baseline['partitions'][part]['bytes']
    assert image.stat().st_size <= capacity, part
    with image.open('r+b') as f:
        f.truncate(capacity)
    parts[part]['sha256'] = digest(image)
    parts[part]['bytes'] = capacity
    assert parts[part]['sha256'] != baseline['partitions'][part]['sha256']
    fs[part].update(sha256=parts[part]['sha256'], image_bytes=capacity,
                    live_partition_sha256_match=False,
                    provenance='Native ART/SurfaceFlinger configuration edits; rebuilt, not flashed')
for part, info in parts.items():
    assert digest(root / 'output' / (part + '.img')) == info['sha256'], part

report = {
    'base_snapshot_sha256': digest(root / 'reports/live-snapshot-verification.json'),
    'modified_partitions': changed,
    'partitions': parts,
    'source_changes_audited': True,
    'source_file_changes': audit,
    'requires_root_for_optimization': False,
    'additional_ksu_scripts_or_modules': False,
    'general_compiler_threads': 4,
    'background_compiler_threads': 2,
    'oem_init_overrides_aligned': True,
    'boot_compiler_threads_unchanged': 8,
    'surfaceflinger_timers_ms': {'idle': 1000, 'touch': 1000, 'display_power': 1000},
    'surfaceflinger_vendor_idle_touch_match_stock': True,
    'frame_rate_cap_changed': False,
    'thermal_or_app_background_policy_changed': False,
    'battery_life_improvement_measured': False,
    'charge_logger_automatic_start_removed': True,
    'charge_logger_binary_and_manual_diagnostics_retained': True,
    'boot_tested_after_rebuild': False,
    'performance_benefit_measured': False,
    'tradeoff': 'Reduced compilation parallelism; app compilation may take longer',
}
fs_path.write_text(json.dumps(fs, indent=2) + '\n')
(root / 'reports/release-derived-images.json').write_text(json.dumps(report, indent=2) + '\n')
(root / 'recovery-package/NATIVE-ROM-OPTIMIZATION.json').write_text(json.dumps(report, indent=2) + '\n')
(root / 'recovery-package/NATIVE-ART-OPTIMIZATION.json').unlink(missing_ok=True)
print('PASS exact configuration edits, filesystem checks and 11 release image hashes')
