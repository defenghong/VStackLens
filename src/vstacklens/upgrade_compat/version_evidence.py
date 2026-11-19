"""Compare like evidence, retaining complete vendor versions and raw readings."""
from __future__ import annotations

from collections import defaultdict
from functools import lru_cache
import re


def driver_identity(value):
    return ''.join(str(value or '').split()).casefold()


def unordered_catalog_driver(driver, version):
    """Retain this source label, but do not infer its position in ntg3 ordering."""
    value = driver_identity(version)
    return driver_identity(driver) == 'ntg3' and (value == '34.1.15.0' or value.startswith('34.1.15.0-'))


def numeric_version(value):
    match = re.match(r'^(\d+(?:\.\d+)*)', driver_identity(value))
    return tuple(int(part) for part in match[1].split('.')) if match else None


def numeric_compare(left, right):
    left, right = numeric_version(left), numeric_version(right)
    if left is None or right is None:
        return None
    width = max(len(left), len(right))
    left, right = left + (0,) * (width - len(left)), right + (0,) * (width - len(right))
    return (left > right) - (left < right)


def package_evidence(device):
    """Match certified numeric versions; retain full package labels for display."""
    current = str(device.get('driver_version') or '')
    certified = ((device.get('matches') or {}).get('vcg') or {}).get('certified_driver_versions') or []
    if not certified:
        return 'no_certified_versions'
    if any(numeric_compare(current, version) == 0 for version in certified):
        return 'exact'
    return 'unlisted'


def driver_observations(device):
    saved = device.get('driver_observations')
    if isinstance(saved, list) and saved:
        return [dict(row) for row in saved if isinstance(row, dict) and row.get('source')]
    readings = []
    match = ((device.get('matches') or {}).get('vcg') or {})
    if match.get('status') == 'AMBIGUOUS_DEVICE' and '冲突' in str(match.get('detail') or ''):
        readings.append({'source': 'KernelModuleSystem.QueryModules', 'version': None, 'kind': 'module', 'loaded': None})
    sources = device.get('field_sources') or []
    readings.append({'source': '、'.join(sources) or '原采集记录', 'version': device.get('driver_version'),
                     'kind': 'saved_reading', 'loaded': None})
    return readings


def loaded_driver(observations, driver):
    rows = [r for r in observations if r.get('kind') == 'module' and r.get('loaded') is True
            and r.get('driver') == driver and r.get('version')]
    values = {str(r['version']) for r in rows}
    return rows[0] if len(values) == 1 else None


def firmware_parts(value, model=''):
    raw = str(value or '').strip()
    compound = re.match(r'(?i)^([\d.\-]+)\s*-\s*Firmware\s+Package\s+Version\s*:\s*([\d.\-]+)', raw)
    if compound:
        return {'raw': raw, 'kind': 'compound', 'firmware': compound[1], 'package': compound[2]}
    cleaned = re.sub(r'(?i)^(?:firmware\s+version|firmware|fw)\s*[:=]\s*', '', raw)
    package = '9560' in model and bool(re.match(r'^52\.\d+\.\d+-', cleaned))
    return {'raw': raw, 'kind': 'package' if package else 'firmware', 'normalized': driver_identity(cleaned)}


def firmware_comparison(device):
    current = firmware_parts(device.get('firmware_raw') or device.get('firmware_version'), str(device.get('model') or ''))
    certificates = ((device.get('matches') or {}).get('vsan_hcl') or {}).get('certified_firmware_versions') or []
    if not current['raw'] or not certificates or current['kind'] != 'firmware':
        return {'status': 'unknown', 'reading': current, 'certified': certificates}
    matches = any(current['normalized'] == driver_identity(version) for version in certificates)
    wildcard = any(re.search(r'(?i)x{2,}', str(version)) for version in certificates)
    return {'status': 'match' if matches else 'unknown' if wildcard else 'mismatch', 'reading': current, 'certified': certificates}


@lru_cache(maxsize=1)
def _bundled_disk_catalogue():
    from vstacklens.hcl.sources import VsanHclDataSource
    from vstacklens.resources import bundled_builtin_hcl_path
    try:
        data = VsanHclDataSource(bundled_builtin_hcl_path('vsan_hcl')).load()
    except (OSError, ValueError):
        return None, {}
    disks = {(kind, str(row.get('model') or '').strip().casefold(), row.get('vcglink')): row
             for kind in ('hdd', 'ssd') for row in (data.get('data') or {}).get(kind, [])}
    return data.get('jsonUpdatedTime'), disks


def recorded_firmware_versions(device, catalog_date):
    match = ((device.get('matches') or {}).get('vsan_hcl') or {})
    if match.get('certified_firmware_versions'):
        return match['certified_firmware_versions']
    if device.get('category') not in {'hdd', 'ssd'} or not catalog_date or not match.get('vcglink'):
        return []
    date, disks = _bundled_disk_catalogue()
    if date != catalog_date:
        return []
    key = (device['category'], str(device.get('model') or '').strip().casefold(), match['vcglink'])
    releases = (disks.get(key) or {}).get('releases') or {}
    return list(dict.fromkeys(row['firmware'] for row in releases.get(match.get('target_release'), []) if row.get('firmware')))


def requirements_by_server(devices, server_models):
    from vstacklens.upgrade_compat.classification import normalized_server_model
    grouped = defaultdict(list)
    for row in devices:
        match = (row.get('matches') or {}).get('vcg') or {}
        versions = match.get('certified_driver_versions') or []
        values = [str(v) for v in versions if numeric_version(v) is not None
                  and not unordered_catalog_driver(row.get('driver_name'), v)]
        minimum = min(values, key=lambda value: (numeric_version(value), driver_identity(value))) if values else None
        key = (normalized_server_model(server_models.get(row.get('host'), '')), str(match.get('vcglink') or ''),
               tuple(match.get('device_quadruple') or ()))
        grouped[key].append((row, minimum, values, list(versions)))
    return [{'server': key[0], 'link': key[1], 'quad': list(key[2]), 'min': rows[0][1],
             'latest': max(rows[0][2], key=lambda value: (numeric_version(value), driver_identity(value))) if rows[0][2] else None,
             'ports': len(rows), 'hosts': len({row[0].get('host') for row in rows}),
             'certified': rows[0][3]} for key, rows in grouped.items()]


def vsan_review_rows(devices, *, vsan_hosts=None):
    rows = []
    for device in devices:
        if device.get('category') not in {'controller', 'hdd', 'ssd'}:
            continue
        enabled = device.get('host') in vsan_hosts if vsan_hosts is not None else device.get('vsan_enabled')
        if enabled is not True:
            continue
        evidence = device.get('vsan') or {}
        status, detail = evidence.get('status'), str(evidence.get('detail') or '')
        part = 'disk' if device.get('category') in {'hdd', 'ssd'} else 'controller'
        if status == 'VSAN_NOT_IN_HCL' and 'NOT_CERTIFIED' in detail:
            review = 'not_certified'
        elif part == 'controller' and status == 'VSAN_MODE_MISMATCH':
            review = 'fw_unknown' if firmware_comparison(device)['status'] == 'unknown' else 'fw_mismatch'
        elif part == 'controller' and status == 'VSAN_CONTEXT_UNKNOWN' and '固件' in detail:
            review = 'fw_unknown'
        else:
            continue
        rows.append({'device': device, 'part': part, 'status': review})
    return rows
