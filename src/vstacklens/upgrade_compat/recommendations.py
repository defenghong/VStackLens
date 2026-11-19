"""Version advice follows the same server and adapter configuration, across clusters."""
from __future__ import annotations

import re
from functools import lru_cache

from vstacklens.upgrade_compat.classification import classify_device, normalized_server_model
from vstacklens.upgrade_compat.version_evidence import driver_identity, numeric_compare, numeric_version, unordered_catalog_driver


def device_model(device):
    value = str(device.get('model') or device.get('object_name') or '').strip()
    return re.sub(r'(?i)\s+-\s+[0-9a-f]{4}:[0-9a-f]{2,4}:[0-9a-f]{4}:[0-9a-f]{4}$', '', value)


def configuration_key(device, server_models):
    quad = ((device.get('matches') or {}).get('vcg') or {}).get('device_quadruple')
    return (normalized_server_model(server_models.get(device.get('host'), '')).casefold(),
            device_model(device).casefold(), str(device.get('driver_name') or '').casefold(), tuple(quad or ()))


def certified_versions(device):
    return ((device.get('matches') or {}).get('vcg') or {}).get('certified_driver_versions') or []


def runtime_evidence(device):
    rows = device.get('driver_observations') or []
    if rows and all(row.get('kind') == 'installed_package' for row in rows):
        return False
    return True


def recommend_driver(device, inventory, server_models, *, host_clusters=None, newer_only=False):
    versions = [value for value in certified_versions(device) if not unordered_catalog_driver(device.get('driver_name'), value)]
    if newer_only and unordered_catalog_driver(device.get('driver_name'), device.get('driver_version')):
        versions = []
    elif newer_only:
        versions = [version for version in versions if numeric_compare(device.get('driver_version'), version) == -1]
    key = configuration_key(device, server_models)
    common = {'server': normalized_server_model(server_models.get(device.get('host'), '')), 'version': None, 'peer': None}
    if key[0] in {'', '资料不足', '未知', 'unknown'} or not key[1] or not versions:
        return {**common, 'basis': 'unknown', 'note': '资料不足，无法确认同型号配置的认证版本'}
    peers = []
    for peer in inventory:
        if peer.get('host') == device.get('host') or configuration_key(peer, server_models) != key:
            continue
        if not runtime_evidence(peer) or classify_device(peer).code != 'O':
            continue
        current = str(peer.get('driver_version') or '')
        if current and any(driver_identity(current) == driver_identity(version) for version in versions):
            peers.append(peer)
    if peers:
        clusters = host_clusters or {}
        local = clusters.get(device.get('host'))
        peer = min(peers, key=lambda row: (not local or clusters.get(row.get('host')) != local, str(row.get('host') or '')))
        return {**common, 'version': peer['driver_version'], 'peer': peer['host'], 'basis': 'peers',
                'note': f"与同型号、同设备配置主机 {peer['host']} 的在用认证版本一致"}
    parseable = [str(version) for version in versions if numeric_version(version) is not None]
    if not parseable:
        return {**common, 'basis': 'unknown', 'note': '资料不足，认证版本无法可靠排序'}
    highest = max(numeric_version(version) for version in parseable)
    candidates = [version for version in parseable if numeric_version(version) == highest]
    if len({driver_identity(version) for version in candidates}) > 1:
        return {**common, 'basis': 'unknown', 'candidates': candidates,
                'note': '最高数字版本存在多个发行包，需按服务器厂商确认完整包版本'}
    return {**common, 'version': candidates[0], 'basis': 'latest', 'note': '该服务器型号所匹配认证条目的最新完整版本'}


def candidate_driver_entries(store, match):
    quad = tuple(match.get('device_quadruple') or ())
    links = set(match.get('candidate_links') or [])
    if len(quad) != 4 or not links:
        return []
    entries = []
    for row in store.get_device(quad, source='vcg'):
        if row['vcglink'] not in links:
            continue
        features = [{'version': feature['driver_version'], 'firmware': feature['firmware_version']}
                    for feature in store.release_rows(row['hcl_device_id'], match['target_release'])
                    if feature['driver_name'] == match.get('driver_name')]
        if features:
            entries.append({'model': row['model'], 'link': row['vcglink'], 'features': features})
    return entries


@lru_cache(maxsize=1)
def _bundled_vcg():
    from vstacklens.hcl.sources import VcgDataSource
    from vstacklens.resources import bundled_builtin_hcl_path
    try:
        data = VcgDataSource(bundled_builtin_hcl_path('vcg')).load()
    except (OSError, ValueError):
        return None, {}
    return (data.get('metadata') or {}).get('jsonUpdatedTime'), {row.get('vcgLink'): row for row in data.get('iodevices') or []}


def saved_candidate_entries(match, catalog_date):
    """Read saved candidates or restore them from the matching bundled catalog."""
    if match.get('candidate_versions'):
        return match['candidate_versions']
    links = match.get('candidate_links') or []
    if not catalog_date or not links:
        return []
    date, catalogue = _bundled_vcg()
    if date != catalog_date:
        return []
    entries = []
    quad = tuple(str(value).casefold() for value in match.get('device_quadruple') or ())
    for link in links:
        row = catalogue.get(link) or {}
        if quad != tuple(str(row.get(field) or '').casefold() for field in ('vid', 'did', 'svid', 'ssid')):
            continue
        features = [{'version': feature.get('driverVersion'), 'firmware': feature.get('firmware')}
                    for release in row.get('supportedReleases') or [] if release.get('releaseVersion') == match.get('target_release')
                    for feature in release.get('certFeatures') or [] if feature.get('driverName') == match.get('driver_name')]
        if features:
            entries.append({'model': row.get('modelName'), 'link': link, 'features': features})
    return entries


def driver_action_level(*, on_target):
    return 'P2'
