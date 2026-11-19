"""Build one customer upgrade checklist from the captured certification evidence."""
from collections import Counter

from .classification import normalized_server_model
from .prerequisites import release_key
from .recommendations import device_model, recommend_driver, saved_candidate_entries
from .version_evidence import firmware_parts, numeric_compare, numeric_version


WHEN = {'P1': '本周内', 'P2': '本月内', 'P3': '下次维护窗口'}
COLUMNS = ['等级与时限', '组件', '型号', '当前版本', '升级到', '涉及主机']


def version_label(release, build):
    return f'{release} Build {build}' if release and build else str(release or '资料不足')


def build_upgrade_plan(metadata, devices, classes, hosts, prerequisites, scenario):
    grouped = {}
    listed = set()
    models = {host['ip']: host['model'] for host in hosts}
    clusters = {host['ip']: host['cluster'] for host in hosts}
    addresses = list(models)

    def add(priority, component, model, current, destination, affected):
        if destination:
            key = (priority, component, model or '资料不足', current or '资料不足', destination)
            grouped.setdefault(key, set()).update(ip for ip in affected if ip)

    target = version_label(metadata.get('target_release'), metadata.get('target_build'))
    vc = prerequisites['vcenter']
    if scenario['scenario'] == 'pre':
        if vc.get('level'):
            required = str(vc['required']).removeprefix('ESXi ')
            add('P1 · 本周内', 'vCenter', 'vCenter Server', version_label(vc['current'], vc.get('build')),
                f'先升级到 vCenter {required}', addresses)
        cpu = {row['host']: row for row in prerequisites['cpu']['rows']}
        for row in prerequisites['cpu']['rows']:
            if row['status'] == 'unsupported':
                add('P1 · 本周内', 'CPU', row.get('cpu'), '当前 CPU', '先确认支持目标版本的整机和 CPU', [row['host']])
            elif row['status'] == 'deprecated':
                add('P2 · 本月内', 'CPU', row.get('cpu'), '当前 CPU', '先核对整机厂商的支持条件', [row['host']])
        for row in prerequisites['path']['rows']:
            host = row['host']
            current = version_label(row['from'], row.get('from_build'))
            if row.get('kind') == 'path_two_step':
                add('P1 · 本周内', 'ESXi', models.get(host), current, f"先升至 {row['via']}，再升至 {target}", [host])
            elif row.get('kind') == 'path_blocked':
                add('P1 · 本周内', 'ESXi', models.get(host), current,
                    f'{target} 的直接路径受阻。请核对源和目标构建号', [host])
            elif row['status'] == 'direct' and cpu.get(host, {}).get('status') == 'ok':
                add('计划升级', 'ESXi', models.get(host), current, target, [host])
            elif row['status'] != 'on_target' and row['from'] != '资料不足' and cpu.get(host, {}).get('status') != 'unsupported':
                source, destination = release_key(row['from']), release_key(metadata.get('target_release'))
                if source and destination and source <= destination:
                    add('需核对', 'ESXi', models.get(host), current, f'{target}。请先确认整机支持和升级路径', [host])

    date = (metadata.get('vcg_catalog') or {}).get('json_updated_time')
    for device, state in zip(devices, classes):
        if state['code'] not in {'A', 'C'} or device.get('category') not in {'nic', 'controller'}:
            continue
        host = device['host']
        hardware = '网卡' if device['category'] == 'nic' else '存储控制器'
        driver = device.get('driver_name') or ''
        current = device.get('driver_version')
        model = ' / '.join(filter(None, (device_model(device), normalized_server_model(models.get(host)))))
        match = ((device.get('matches') or {}).get('vcg') or {})
        options = []
        if state['reason'] == 'multi_entry':
            for entry in saved_candidate_entries(match, date):
                features = [row for row in entry['features'] if numeric_compare(current, row.get('version')) == -1]
                if not features:
                    continue
                highest = max(numeric_version(row['version']) for row in features)
                candidates = [row for row in features if numeric_version(row['version']) == highest]
                for version in dict.fromkeys(row['version'] for row in candidates):
                    firmware = '、'.join(dict.fromkeys(str(row['firmware']) for row in candidates if row['version'] == version and row.get('firmware')))
                    note = f'，配对固件 {firmware}' if firmware else ''
                    label = ' / '.join(filter(None, (entry.get('model'), normalized_server_model(models.get(host)))))
                    options.append((label, f'建议 {version}{note}'))
        elif state['reason'] in {'driver_below_min', 'driver_unlisted'}:
            recommendation = recommend_driver(device, devices, models, host_clusters=clusters, newer_only=True)
            versions = [recommendation['version']] if recommendation['version'] else recommendation.get('candidates') or []
            options = [(model, ('建议 ' if state['code'] == 'C' or len(versions) > 1 else '') + version) for version in versions]
        elif match.get('status') == 'FIRMWARE_MISMATCH':
            reading = firmware_parts(device.get('firmware_raw') or device.get('firmware_version'), device_model(device))
            if reading['kind'] == 'firmware':
                for version in match.get('certified_firmware_versions') or []:
                    if numeric_compare(reading['normalized'], version) == -1:
                        add('需核对', hardware + '固件', model, reading['raw'], f'建议 {version}，核对驱动配对', [host])
                        listed.add(id(device))
        for label, version in options:
            priority = 'P2 · 本月内' if state['code'] == 'A' else '需核对'
            add(priority, ' '.join(filter(None, (hardware + '驱动', driver))), label, current, version, [host])
            listed.add(id(device))

    entries = []
    for (priority, component, model, current, destination), affected in grouped.items():
        scope = Counter(clusters.get(host) or '集群资料不足' for host in affected)
        names = '、'.join(f'{cluster} {count} 台' for cluster, count in sorted(scope.items()))
        entries.append({'priority': priority, 'component': component, 'model': model, 'current': current,
                        'destination': destination, 'scope': names or '资料不足', 'host_count': len(affected)})
    order = {'vCenter': 0, 'CPU': 1, 'ESXi': 2}
    entries.sort(key=lambda row: (order.get(row['component'], 3), row['priority'], row['model'], row['current']))
    return entries, listed
