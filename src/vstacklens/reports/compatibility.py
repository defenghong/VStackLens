"""Compatibility evidence projection and the approved offline customer template."""
from __future__ import annotations

from collections import Counter, defaultdict
from copy import deepcopy
from datetime import datetime
from pathlib import Path
import re

from vstacklens.application.report_names import is_report_name, report_environment, report_name
from vstacklens.reports.report_template import prepare_view, write_view_report
from vstacklens.reports.report_links import safe_evidence_url
from vstacklens.upgrade_compat.classification import LABELS, classify_inventory, normalized_server_model
from vstacklens.upgrade_compat.prerequisites import build_prerequisites
from vstacklens.upgrade_compat.recommendations import device_model, driver_action_level, recommend_driver
from vstacklens.upgrade_compat.scenario import assessment_scenario
from vstacklens.upgrade_compat.upgrade_plan import COLUMNS, WHEN, build_upgrade_plan, version_label
from vstacklens.upgrade_compat.version_evidence import (
    driver_observations, firmware_parts, numeric_compare, recorded_firmware_versions, requirements_by_server, vsan_review_rows,
)


MISSING = '资料不足'
NODATA_LABELS = {
    'onboard_ctrl': '主板集成或启动盘控制器型号',
    'driver_certification_unknown': '驱动认证版本明细', 'fw_unmatched': '固件比对资料',
    'vsan_disk_nomatch': 'vSAN 磁盘型号匹配', 'nic_subtype': '网卡子型号', 'oob_usb': '设备标识',
    'disk_non_vsan': '非 vSAN 主机磁盘', 'evidence_missing': '兼容性证据', 'model_unmatched': '设备型号匹配',
    'vsan_scope_unknown': 'vSAN 检查范围', 'vsan_disk_evidence': 'vSAN 磁盘认证证据',
    'driver_reading_missing': '驱动版本读数',
}


def _stamp(value):
    if value:
        try:
            stamp = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
            return stamp.astimezone() if stamp.tzinfo else stamp.astimezone()
        except ValueError:
            pass
    return datetime.now().astimezone()


def _date(version):
    value = str((version or {}).get('json_updated_time') or '').strip()
    if value:
        try:
            return datetime.fromisoformat(value.replace('Z', '+00:00')).date().isoformat()
        except ValueError:
            for pattern, text in (('%B %d, %Y', value),
                                  ('%B %d, %Y, %I:%M %p', re.sub(r' (?:PDT|PST|UTC)$', '', value))):
                try:
                    return datetime.strptime(text, pattern).date().isoformat()
                except ValueError:
                    pass
    return MISSING


def _unique(values):
    return sorted({str(value) for value in values if value not in (None, '')})


def _family(device):
    model = device_model(device)
    family = re.search(r'(?i)\bX\d{3}\b', model)
    return 'Intel ' + family[0].upper() if family and device.get('driver_name') == 'i40en' else model or MISSING


def _firmware_display(device):
    value = device.get('firmware_raw') or device.get('firmware_version')
    parts = firmware_parts(value, str(device.get('model') or ''))
    if parts['kind'] == 'compound':
        return f"固件版本 {parts['firmware']}；包版本 {parts['package']}"
    if parts['kind'] == 'package':
        return '包版本 ' + parts['raw']
    return str(value or MISSING)


def _hosts(payload, inspection):
    saved = {row.get('host'): deepcopy(row) for row in payload.get('server_results') or []}
    details = ((inspection or {}).get('asset_inventory') or {}).get('details') or {}
    inventory = {row.get('object_name'): row.get('properties') or {} for row in details.get('HostSystem') or []}
    vsan_clusters = ((inspection or {}).get('vsan_summary') or {}).get('clusters')
    addresses = _unique([*saved, *(row.get('host') or MISSING for row in payload.get('device_results') or [])])
    result = []
    for address in addresses:
        row = saved.get(address) or {}
        context, standard = row.get('host_context') or {}, inventory.get(address) or {}
        cluster = context.get('cluster') or str(standard.get('asset_location') or '').split(' / ')[-1] or MISSING
        enabled = context.get('vsan_enabled')
        if enabled is None and vsan_clusters is not None and cluster != MISSING:
            enabled = cluster in vsan_clusters
        model = normalized_server_model(row.get('model')) or MISSING
        status = row.get('status')
        cert = {'SERVER_CERTIFIED': 'ok', 'SERVER_MODEL_AMBIGUOUS': 'check', 'SERVER_NOT_CERTIFIED': 'check'}.get(status, 'nodata')
        result.append({'ip': address, 'cluster': cluster, 'model': model, 'model_label': model,
                       'cpu': context.get('cpu_model') or MISSING, 'bios': context.get('bios_version') or MISSING,
                       'esxi': context.get('esxi_version') or MISSING, 'build': context.get('esxi_build') or MISSING,
                       'vsan': enabled, 'server_cert': cert, 'items': [], 'on_target': False})
    return result


def _presentation(title, hosts, *, phenomenon, impact, advice, steps, evidence=(), windows=0, versions=()):
    return {'title': title, 'facts': [f'{len(hosts)} 台主机'], 'phenomenon': phenomenon, 'impact': impact, 'advice': advice,
            'steps': steps, 'evidence': list(evidence), 'versions': list(versions), 'window_count': windows,
            'verify': [], 'boundary': [],
            'plan': title, 'effect': f'{windows} 次主机维护' if windows else ''}


def _driver_steps(post):
    install = '安装已核实的完整驱动包并按厂商要求重启主机' if post else '使用包含已核实驱动的厂商镜像执行 ESXi 升级'
    return [
        {'text': '核对驱动包所覆盖的设备和目标版本。', 'business': ''},
        {'text': '迁移虚拟机后将主机置于维护模式。', 'business': ''},
        {'text': install + '。', 'business': ''},
        {'text': '确认主机连接、网卡和存储状态。', 'business': ''},
        {'text': 'vSAN 主机完成重同步后再处理下一台。', 'business': ''},
    ]


def _action_items(devices, classes, hosts, post):
    server_models = {host['ip']: host['model'] for host in hosts}
    clusters = {host['ip']: host['cluster'] for host in hosts}
    grouped, items = defaultdict(list), []
    for device, state in zip(devices, classes):
        if state['code'] == 'A':
            grouped[(_family(device), device.get('driver_name') or MISSING)].append(device)
    for index, ((model, driver), rows) in enumerate(sorted(grouped.items()), 1):
        addresses = _unique(row.get('host') for row in rows)
        entries = requirements_by_server(rows, server_models)
        recommendations = {}
        for row in rows:
            recommendation = recommend_driver(row, devices, server_models, host_clusters=clusters, newer_only=True)
            recommendations.setdefault(recommendation['server'], recommendation)
        recs = list(recommendations.values())
        versions = _unique(row['version'] for row in recs)
        minimum = _unique(entry['min'] for entry in entries)
        required = minimum[0] if len(minimum) == 1 else '按服务器分别核对'
        advice = '；'.join(f"{r['server']}：建议 {r['version'] or MISSING}，{r['note']}" for r in recs)
        evidence = [{'title': '认证版本与服务器对照',
                     'headers': ['服务器', '最低认证版本', '建议完整版本', '依据'],
                     'rows': [[r['server'], next((e['min'] for e in entries if e['server'] == r['server']), None) or MISSING,
                               r['version'] or MISSING, r['note']] for r in recs]}]
        evidence.append({'title': '设备标识与认证条目', 'headers': ['服务器', '设备标识', '最低认证', '最新认证', '官方条目'],
                         'rows': [[e['server'], ':'.join(e['quad']) or MISSING, e['min'] or MISSING,
                                   e['latest'] or MISSING, e['link'] or MISSING] for e in entries]})
        selected_keys = {id(row) for row in rows}
        siblings = [(row, state) for row, state in zip(devices, classes) if row.get('host') in addresses
                    and row.get('driver_name') == driver and id(row) not in selected_keys]
        if siblings:
            evidence.append({'title': '同驱动还会涉及的其他设备', 'headers': ['主机', '设备', '当前版本', '当前核对结论'],
                             'rows': [[row['host'], device_model(row), row.get('driver_version') or MISSING, LABELS[state['code']]]
                                      for row, state in siblings]})
            advice += f'；该驱动同时涉及 {len(siblings)} 个其他设备，安装包覆盖范围须逐项核实。'
        current = _unique(row.get('driver_version') for row in rows)
        phenomenon = f"{len(addresses)} 台主机的 {model} 使用 {driver} {'、'.join(current)}，低于本次目标最低认证版本。"
        item = {'id': f'action-driver-{index}', 'kind': 'driver_below_min', 'group': 'action',
                'level': driver_action_level(on_target=post), 'label': model + ' 驱动', 'hosts': addresses,
                'name': model, 'driver': driver, 'category': rows[0].get('category'), 'count': len(rows),
                'unit': '网口' if rows[0].get('category') == 'nic' else '控制器', 'current': current, 'required': required,
                'recommended': versions[0] if len(versions) == 1 else None, 'recommended_basis': recs[0]['basis'] if recs else 'unknown',
                'rec_by_server': [{**r, 'version': r['version'] or MISSING} for r in recs], 'entries': entries,
                'peers': [{'host': r['peer'], 'version': r['version']} for r in recs if r['peer']],
                'siblings': {'ok': sum(s['code'] == 'O' for _, s in siblings), 'nodata': sum(s['code'] == 'N' for _, s in siblings),
                             'check': sum(s['code'] in {'A', 'C'} for _, s in siblings)}}
        item['presentation'] = _presentation(model + ' 驱动低于最低认证版本', addresses, phenomenon=phenomenon,
            impact='当前驱动未满足目标版本最低认证要求；变更前需确认设备与同驱动其他网口的支持组合。',
            advice=advice, steps=_driver_steps(post), evidence=evidence, windows=len(addresses),
            versions=[{'label': '当前版本', 'value': '、'.join(current) or MISSING}]
                     + [{'label': server + ' 最低认证', 'value': minimum or MISSING}
                        for server, minimum in dict.fromkeys((e['server'], e['min']) for e in entries)]
                     + [{'label': r['server'] + ' 建议', 'value': r['version'] or MISSING} for r in recs])
        item['presentation']['facts'].append(f"{len(rows)} 个{item['unit']}")
        items.append(item)
    return items


def _review_item(identity, kind, label, rows, title, *, phenomenon, headers, evidence_rows,
                 impact='', advice='', steps=(), versions=()):
    addresses = _unique(row.get('host') for row in rows)
    presentation = _presentation(title, addresses, phenomenon=phenomenon, impact=impact, advice=advice,
        steps=list(steps), versions=versions,
        evidence=[{'title': title + '明细', 'headers': headers, 'rows': evidence_rows}])
    return {'id': identity, 'kind': kind, 'group': 'check', 'level': None, 'label': label,
            'hosts': addresses, 'count': len(rows), 'rows': [], 'presentation': presentation}


def _review_items(payload, devices, classes, hosts, listed):
    items = []
    servers = [row for row in payload.get('server_results') or [] if row.get('host')
               and row.get('status') in {'SERVER_MODEL_AMBIGUOUS', 'SERVER_NOT_CERTIFIED'}]
    if servers:
        models = '、'.join(_unique(normalized_server_model(row.get('model')) for row in servers))
        item = _review_item('review-server', 'server_ambiguous', '整机认证', servers, '整机认证条目需要核对',
            phenomenon=f'{len(servers)} 台主机涉及 {models}，整机认证条目缺失或不唯一。',
            advice=f'按 {models} 的具体机型标识和目标 {payload.get("metadata", {}).get("target_release") or MISSING} 核对下列整机认证链接。',
            headers=['主机', '服务器型号', '认证条目'], evidence_rows=[[r['host'], normalized_server_model(r.get('model')),
                [safe_evidence_url(url) for url in r.get('candidate_links') or [r.get('vcglink') or ''] if safe_evidence_url(url)] or MISSING]
                for r in servers])
        item.update(model='、'.join(_unique(normalized_server_model(r.get('model')) for r in servers)), entries=[])
        items.append(item)
    grouped = defaultdict(list)
    for row, state in zip(devices, classes):
        if state['reason'] in {'driver_conflict', 'driver_unlisted', 'multi_entry', 'certification_check'} and id(row) not in listed:
            grouped[state['reason']].append(row)
    if grouped['driver_conflict']:
        rows = grouped['driver_conflict']
        evidence, observations = [], set()
        source_names = {'KernelModuleSystem.QueryModules': '已加载模块接口', 'storage.san.sas.list': 'SAS适配器查询',
                        'storage.core.adapter.list': '存储适配器查询', 'software.vib.list': '已安装驱动包查询'}
        for row in rows:
            reads = driver_observations(row)
            for reading in reads:
                observations.add((device_model(row), source_names.get(reading['source'], '原采集记录'), reading['version'] or MISSING))
            evidence.append([row['host'], device_model(row),
                '；'.join(f"{source_names.get(r['source'], '原采集记录')}：{r['version'] or MISSING}" for r in reads)])
        drivers = _unique(row.get('driver_name') for row in rows)
        commands = [{'text': 'esxcli system module get -m ' + driver, 'business': '', 'cmd': True}
                    for driver in drivers if re.fullmatch(r'[A-Za-z0-9_-]+', driver)]
        item = _review_item('review-driver-readings', 'driver_conflict', '驱动读数', rows, '存储控制器驱动读数不一致',
            phenomenon=f'{len(rows)} 个控制器的采集读数存在冲突，各来源已保存的版本见下表。',
            advice='在对应主机执行下列模块查询，确认实际加载版本；与适配器读数及已安装驱动包分别核对。',
            steps=commands, versions=[{'label': model + ' · ' + source, 'value': version}
                                      for model, source, version in sorted(observations)],
            headers=['主机', '设备', '各来源读数'], evidence_rows=evidence)
        item['other_reading'] = None
        item['rows'] = [{'model': device_model(r), 'driver': r.get('driver_name'), 'read': r.get('driver_version'),
                         'count': 1, 'hosts': [r['host']], 'face': 'nolist', 'readings': driver_observations(r)} for r in rows]
        models = Counter(device_model(row) for row in rows)
        item['presentation']['phenomenon'] += ' 涉及' + '、'.join(f'{model} {count} 个' for model, count in models.items()) + '。'
        items.append(item)
    reviews = vsan_review_rows(devices)
    if reviews:
        catalog_date = ((payload.get('data_versions') or {}).get('vsan_hcl') or {}).get('json_updated_time')
        firmware = {id(entry['device']): recorded_firmware_versions(entry['device'], catalog_date) for entry in reviews}
        rows = [entry['device'] for entry in reviews]
        labels = {'not_certified': '现用组合未匹配认证记录', 'fw_unknown': '资料不足，缺少设备固件版本', 'fw_mismatch': '固件组合需要核对'}
        models = '、'.join(_unique(device_model(row) for row in rows))
        item = _review_item('review-vsan', 'vsan_combo', 'vSAN 组合', rows, 'vSAN 磁盘与控制器认证组合需要核对',
            phenomenon=f'{len(rows)} 个存储设备涉及 {models}，型号认证或固件组合尚未匹配。',
            advice=f'请在 vSAN 兼容性列表核对 {models}。磁盘核对厂商部件号与固件分支，控制器核对驱动、固件与运行模式。',
            headers=['主机', '设备', '当前固件或包读数', '认证固件', '核对状态'], evidence_rows=[
                [r['device']['host'], device_model(r['device']), _firmware_display(r['device']),
                 '、'.join(firmware[id(r['device'])]) or MISSING, labels[r['status']]] for r in reviews])
        groups = defaultdict(list)
        for entry in reviews:
            groups[(device_model(entry['device']), entry['part'], entry['status'])].append(entry['device'])
        item['rows'] = [{'model': key[0], 'part': key[1], 'status': key[2], 'count': len(rows),
                         'hosts': _unique(r['host'] for r in rows), 'fw': _unique(_firmware_display(r) for r in rows),
                         'fw_certified': _unique(v for r in rows for v in firmware[id(r)]),
                         'links': _unique(((r.get('matches') or {}).get('vsan_hcl') or {}).get('vcglink') for r in rows)}
                        for key, rows in groups.items()]
        item['nomatch_disks'] = sum(state['reason'] == 'vsan_disk_nomatch' for state in classes)
        item['presentation']['phenomenon'] += ' ' + '；'.join(
            f"{row['model']} {row['count']} {'块磁盘' if row['part'] == 'disk' else '个控制器'}：{labels[row['status']]}" for row in item['rows']) + '。'
        items.append(item)
    for reason, title, label in [('driver_unlisted', '当前驱动数字版本不在认证列表', '驱动版本'),
                                 ('multi_entry', '设备对应多个认证条目且要求不一致', '多条认证')]:
        rows = grouped[reason]
        if not rows:
            continue
        item = _review_item('review-' + reason, reason, label, rows, title,
            phenomenon=(f'{len(rows)} 个设备的驱动数字版本未命中对应认证列表。' if reason == 'driver_unlisted' else
                        f'{len(rows)} 个设备匹配到多个要求不同的认证条目。'),
            advice=('按下表的设备型号、当前数字版本与认证版本逐项核对，选择对应版本分支。' if reason == 'driver_unlisted' else
                    '按设备四元标识和整机型号核对候选条目，确认适用的子型号及其版本要求。'),
            headers=['主机', '设备', '当前版本', '认证版本'], evidence_rows=[[r['host'], device_model(r), r.get('driver_version') or MISSING,
                '、'.join(((r.get('matches') or {}).get('vcg') or {}).get('certified_driver_versions') or []) or MISSING] for r in rows])
        item.update(name='、'.join(_unique(_family(r) for r in rows)), driver='、'.join(_unique(r.get('driver_name') for r in rows)),
                    current='、'.join(_unique(r.get('driver_version') for r in rows)), certified=[], unit='设备')
        items.append(item)
    if grouped['certification_check']:
        rows = grouped['certification_check']
        items.append(_review_item('review-certification', 'certification_check', '设备认证', rows, '设备认证组合需要核对',
            phenomenon=f'{len(rows)} 个设备需要补齐目标版本的认证组合。',
            advice='请在厂商兼容性列表核对型号、驱动和固件组合。', headers=['主机', '型号', '当前版本'],
            evidence_rows=[[row['host'], device_model(row), row.get('driver_version') or MISSING] for row in rows]))
    return items


def _prerequisite_items(prereq):
    items = []
    for section in ('cpu', 'path'):
        grouped = defaultdict(list)
        for row in prereq[section]['rows']:
            if row.get('level'):
                grouped[(row.get('kind') or ('cpu_unsupported' if row['status'] == 'unsupported' else 'cpu_deprecated'),
                         row.get('cpu') or row.get('from'), row.get('via'), row['level'])].append(row)
        for index, (key, rows) in enumerate(grouped.items(), 1):
            addresses = _unique(row['host'] for row in rows)
            kind, value, via, level = key
            title = {'cpu_unsupported': 'CPU 不受目标版本支持', 'cpu_deprecated': 'CPU 已弃用但仍受支持',
                     'path_two_step': '升级需要经过中间版本', 'path_blocked': '目标构建升级路径受阻'}[kind]
            item = {'id': f'prerequisite-{section}-{index}', 'kind': kind, 'group': 'block' if level == 'P1' else 'action',
                    'level': level, 'label': title, 'hosts': addresses, 'cpu': value, 'from': value, 'via': via, 'gen': rows[0].get('gen')}
            item['presentation'] = _presentation(title, addresses, phenomenon=f"{value}：{rows[0]['note']}",
                impact='该项关系到本次目标版本的升级前提；需按所列限制核实后安排变更。',
                advice=('先经过 ' + via + '，再到达已核实的目标构建。' if via else rows[0]['note']),
                steps=[{'text': '先核对 CPU、整机厂商支持或具体源目标构建的官方条目。', 'business': '查阅资料不影响业务。'},
                       {'text': '前提确认后逐台安排迁移或硬件变更，并复核升级结果。', 'business': '实际变更与重启的业务影响需在维护窗口前确认。'}])
            items.append(item)
    vc = prereq['vcenter']
    if vc.get('level'):
        addresses = _unique(row['host'] for row in prereq['cpu']['rows'])
        item = {'id': 'prerequisite-vcenter', 'kind': 'vcenter_low', 'group': 'block', 'level': 'P1',
                'label': 'vCenter 版本', 'hosts': addresses, 'current': vc['current'], 'required': vc['required']}
        item['presentation'] = _presentation('先升级 vCenter', addresses,
            phenomenon=f"vCenter {vc['current']} 低于本次目标 {vc['required']}。", impact='管理端版本前提尚未满足，先安排管理端升级。',
            advice='先确认备份及产品互操作关系，再升级 vCenter，之后安排主机变更。',
            steps=[{'text': '核对备份、互操作关系和回退方案。', 'business': ''},
                   {'text': '按已确认的维护方案升级 vCenter。', 'business': '期间管理服务可能暂不可用，先评估依赖管理服务的任务。'}])
        items.insert(0, item)
    return items


def _group_prerequisites(prereq):
    result = deepcopy(prereq)
    for section in ('cpu', 'path'):
        grouped = {}
        for row in result[section]['rows']:
            key = (row.get('cpu'), row.get('gen'), row.get('from'), row.get('status'), row.get('via'), row.get('note'))
            grouped.setdefault(key, {**row, 'hosts': 0, 'host_list': []})
            grouped[key]['hosts'] += 1
            grouped[key]['host_list'].append(row['host'])
        result[section]['rows'] = list(grouped.values())
    return result


def _optional_upgrades(devices, classes, models):
    from vstacklens.upgrade_compat.version_evidence import unordered_catalog_driver
    groups = defaultdict(list)
    for row, state in zip(devices, classes):
        if state['code'] != 'O' or row.get('category') not in {'nic', 'controller'}:
            continue
        server = normalized_server_model(models.get(row.get('host'), '')) or '资料不足'
        versions = ((row.get('matches') or {}).get('vcg') or {}).get('certified_driver_versions') or []
        for raw in versions:
            if unordered_catalog_driver(row.get('driver_name'), raw):
                groups[(server, device_model(row), row.get('driver_name'), row.get('driver_version'),
                        raw, '按兼容性数据原文；版本高低需复核')].append(row)
        entries = requirements_by_server([row], models)
        latest = entries[0]['latest'] if entries else None
        if latest and not unordered_catalog_driver(row.get('driver_name'), row.get('driver_version')) and numeric_compare(row.get('driver_version'), latest) == -1:
            groups[(server, device_model(row), row.get('driver_name'), row.get('driver_version'), latest, '')].append(row)
    return [{'server': key[0], 'device': key[1], 'driver': key[2], 'current': key[3], 'latest': key[4], 'note': key[5],
             'count': len(rows), 'hosts': len({row['host'] for row in rows})} for key, rows in groups.items()]


def _collection_limits(payload):
    labels = {'esxcli_unavailable': '补充接口不可用', 'esxcli_command_failed': '补充接口查询未完成',
              'permission_denied': '权限不足', 'unsupported': '接口能力资料不足',
              'field_source_conflict': '采集来源提示需核实（不等同已确认冲突）', 'host_collection_failed': '主机补充数据未完成'}
    counts = Counter()
    for warning in payload.get('collection_warnings') or []:
        if not isinstance(warning, dict):
            counts['补充采集限制'] += 1
            continue
        code = str(warning.get('status') or warning.get('kind') or '')
        error = str(warning.get('error') or '')
        label = '权限不足' if 'NoPermission' in error or warning.get('http_status') in {401, 403} else labels.get(code, '补充采集限制')
        counts[label] += 1
    result = [f'{label}：{count} 条' for label, count in counts.items()]
    grouped = defaultdict(list)
    for row in payload.get('device_results') or []:
        if row.get('category') in {'hdd', 'ssd'} and not row.get('object_key'):
            grouped[(row.get('host'), device_model(row))].append(row)
    if any(len({row.get('driver_name') for row in rows}) > 1 for rows in grouped.values()):
        result.append('部分旧磁盘记录缺少稳定标识且控制器关联不同；保留全部记录，物理磁盘数量资料不足。')
    return result


def build_compatibility_view(payload, *, inspection=None, started_at=None):
    metadata = payload.get('metadata') or {}
    stamp = _stamp(started_at or metadata.get('started_at'))
    address = metadata.get('vcenter_address') or next(iter(
        (((inspection or {}).get('asset_inventory') or {}).get('details') or {}).get('vCenter') or []), {}).get('object_name') or MISSING
    environment = report_environment(metadata.get('environment_name'), address)
    title = metadata.get('report_title')
    if not is_report_name(title):
        title = report_name(metadata.get('customer_name'), environment, kind='upgrade', now=stamp)
    hosts = _hosts(payload, inspection)
    by_host = {host['ip']: host for host in hosts}
    devices = deepcopy(payload.get('device_results') or [])
    for device in devices:
        device['host'] = device.get('host') or MISSING
        device['vsan_enabled'] = by_host.get(device.get('host'), {}).get('vsan')
    classification = classify_inventory(devices)
    classes, counts = classification['results'], classification['counts']
    saved_hosts = {row['host']: row for row in payload.get('server_results') or [] if row.get('host')}
    analysis_hosts = [saved_hosts.get(host['ip']) or {'host': host['ip'], 'host_context': {}} for host in hosts]
    scenario = assessment_scenario(analysis_hosts, metadata.get('target_release'), target_build=metadata.get('target_build'))
    for state in scenario['hosts']:
        if state['host'] in by_host:
            by_host[state['host']]['on_target'] = state['on_target']
    prereq = build_prerequisites(metadata, analysis_hosts)
    versions = payload.get('data_versions') or {}
    from vstacklens.hcl.freshness import assess_freshness
    stale_sources = []
    for key, label in (('vcg', 'VMware 兼容性列表'), ('vsan_hcl', 'vSAN 兼容性列表')):
        record = versions.get(key) or {}
        updated = record.get('json_updated_time')
        if assess_freshness(updated, now=stamp).critical:
            stale_sources.append((key, label, str(updated)))
    stale_keys = {source[0] for source in stale_sources}
    for row, state in zip(devices, classes):
        vcg_status = ((row.get('matches') or {}).get('vcg') or {}).get('status')
        vsan = row.get('vsan') or {}
        stale_missing = ('vcg' in stale_keys and vcg_status in {'NOT_CERTIFIED', 'DRIVER_NOT_CERTIFIED'}) or (
            'vsan_hcl' in stale_keys and vsan.get('status') == 'VSAN_NOT_IN_HCL' and 'NOT_CERTIFIED' in str(vsan.get('detail') or ''))
        if stale_missing:
            state['note'] = state['note'].replace('未认证', '需按最新兼容性数据复核')
            if '需按最新兼容性数据复核' not in state['note']:
                state['note'] += '；需按最新兼容性数据复核'
    upgrade_plan, listed = build_upgrade_plan({**metadata, 'vcg_catalog': versions.get('vcg')}, devices, classes, hosts, prereq, scenario)
    items = _prerequisite_items(prereq) + _action_items(devices, classes, hosts, scenario['scenario'] == 'post')
    items += _review_items(payload, devices, classes, hosts, listed)
    for item in items:
        item['when'] = WHEN.get(item['level'], '')
        if item['when']:
            item['presentation']['facts'].append('处理时限：' + item['when'])
    notes, links, compact = [], [], []
    host_index = {host['ip']: index for index, host in enumerate(hosts)}
    nodata = defaultdict(list)
    for row, state in zip(devices, classes):
        note = state['note'] + ('；' + state['vsan_note'] if state['vsan_note'] else '')
        if note not in notes:
            notes.append(note)
        candidates = list(row.get('candidate_links') or [])
        for match in (row.get('matches') or {}).values():
            candidates.extend([match.get('vcglink'), *(match.get('candidate_links') or [])])
        safe_links = _unique(safe_evidence_url(value) for value in candidates)
        for link in safe_links:
            if link not in links:
                links.append(link)
        link = safe_links[0] if safe_links else ''
        compact.append([host_index[row['host']], row.get('category') or '', device_model(row) or MISSING,
                        row.get('driver_name') or MISSING, row.get('driver_version') or MISSING,
                        _firmware_display(row), state['code'], notes.index(note),
                        links.index(link) if link else -1, [links.index(value) for value in safe_links]])
        if state['code'] in {'N', 'X'}:
            nodata[state['reason']].append(state)
    review_hosts = {row['host'] for row, state in zip(devices, classes) if state['code'] == 'C'}
    for host in hosts:
        host['items'] = [item['id'] for item in items if host['ip'] in item['hosts']]
        related = [item for item in items if item['id'] in host['items']]
        missing = any(row.get('host') == host['ip'] and state['code'] == 'N' for row, state in zip(devices, classes))
        missing = missing or prereq['vcenter']['status'] == 'nodata' or any(
            row['host'] == host['ip'] and row['status'] == 'nodata' for section in ('cpu', 'path') for row in prereq[section]['rows'])
        host['verdict'] = ('block' if any(row['group'] == 'block' for row in related) else
                           'action' if any(row['group'] == 'action' for row in related) else
                           'check' if host['ip'] in review_hosts or any(row['group'] == 'check' for row in related) else
                           'nodata' if missing or host['server_cert'] == 'nodata' else 'ok')
    level_counts = Counter(item['level'] for item in items if item['level'])
    actions = [item for item in items if item['group'] in {'action', 'block'}]
    reviews = [item for item in items if item['group'] == 'check']
    affected = _unique(host for item in actions for host in item['hosts'])
    windows = sum(item['presentation']['window_count'] for item in actions)
    known = f"{len(hosts)} 台主机已在 {metadata.get('target_release') or MISSING}。" if scenario['scenario'] == 'post' else scenario['label'] + '。'
    conclusion = known + (f'需处理 {len(actions)} 项，涉及 {len(affected)} 台主机。' if actions else '未发现有充分证据需要处理的驱动或升级阻断项。')
    conclusion += f'另有 {len(reviews)} 项需要核对。' if reviews else ''
    if counts['N']:
        conclusion += f"{counts['N']} 个设备资料不足。"
    unidentified = sum(not row.get('host') for row in payload.get('server_results') or [])
    if unidentified:
        conclusion += f'{unidentified} 条主机记录缺少地址，无法确认其归属与数量。'
    limitations = _collection_limits(payload)
    for key, label in (('vcg', 'VMware 兼容性列表'), ('vsan_hcl', 'vSAN 兼容性列表')):
        record = versions.get(key) or {}
        if record and assess_freshness(record.get('json_updated_time'), now=stamp).status == 'UNKNOWN':
            try:
                imported = datetime.fromisoformat(str(record.get('downloaded_at') or '').replace('Z', '+00:00')).date().isoformat()
            except ValueError:
                imported = ''
            if imported:
                limitations.append(f'{label}原始更新日期资料不足；记录的导入日期为 {imported}（按原记录时间，不代表数据更新时间）。')
            else:
                limitations.append(f'{label}原始更新日期资料不足，无法确认数据新旧。')
    for _key, label, updated in stale_sources:
        limitations.append(f'{label}数据日期：{updated}，已超过 90 天；未找到认证记录的结论需按最新兼容性数据复核。')
    missing_prereq = sum(row['status'] == 'nodata' for section in ('cpu', 'path') for row in prereq[section]['rows'])
    missing_prereq += prereq['vcenter']['status'] == 'nodata'
    eligible = sum(host['verdict'] == 'ok' for host in hosts)
    raw_time = ((inspection or {}).get('report_info') or {}).get('generated_at')
    offline_source = inspection is not None or str(metadata.get('collection_source') or '').casefold() == 'support bundle'
    source_text = metadata.get('scope_text') or ('保存的巡检数据' if offline_source else '')
    view = {'schema': 'vstacklens.compatibility-report/1',
        'meta': {'id': 'A', 'title': title, 'customer': metadata.get('customer_name') or '', 'example': '', 'banner': '',
                 'vcenter': {'addr': address, 'version': metadata.get('vcenter_version') or MISSING, 'build': metadata.get('vcenter_build') or MISSING},
                 'target': {'label': version_label(metadata.get('target_release'), metadata.get('target_build')),
                            'version': metadata.get('target_release') or ''},
                 'report_time': stamp.strftime('%Y-%m-%d %H:%M'), 'scenario': scenario['scenario'], 'scenario_label': scenario['label'],
                 'time_label': '巡检开始时间' if metadata.get('started_at') else '离线复核开始时间', 'source_text': source_text,
                 'saved_time': _stamp(raw_time).strftime('%Y-%m-%d %H:%M') if raw_time else '', 'derivation_policy': 'compatibility/4',
                 'data_dates': {'vcg': _date(versions.get('vcg')), 'vsan': _date(versions.get('vsan_hcl'))}},
        'scope': {'clusters': len({h['cluster'] for h in hosts if h['cluster'] != MISSING}),
                  'vsan_clusters': len({h['cluster'] for h in hosts if h['vsan'] is True and h['cluster'] != MISSING}),
                  'hosts': len(hosts), 'vsan_hosts': sum(h['vsan'] is True for h in hosts),
                  'devices': {'total': len(devices), 'nic': sum(r.get('category') == 'nic' for r in devices),
                              'controller': sum(r.get('category') == 'controller' for r in devices),
                              'disk': sum(r.get('category') in {'hdd', 'ssd'} for r in devices)}},
        'hosts': hosts, 'items': items, 'prereq': _group_prerequisites(prereq),
        'upgrade_columns': COLUMNS, 'upgrade_plan': upgrade_plan,
        'optional': _optional_upgrades(devices, classes, {host['ip']: host['model'] for host in hosts}),
        'nodata': [{'reason': reason, 'label': NODATA_LABELS.get(reason, '判断资料'), 'count': len(rows), 'note': rows[0]['note']}
                   for reason, rows in nodata.items()],
        'server_nodata': [{'model': model, 'count': count} for model, count in Counter(
            h['model'] for h in hosts if h['server_cert'] == 'nodata').items()],
        'devices': compact, 'notes': notes, 'links': links,
        'unassigned_servers': [{'model': normalized_server_model(row.get('model')) or MISSING,
                               'links': _unique(safe_evidence_url(url) for url in row.get('candidate_links') or [])}
                              for row in payload.get('server_results') or [] if not row.get('host')],
        'statistics': {'classification': counts, 'levels': {level: level_counts[level] for level in WHEN},
                       'action_groups': len(actions), 'review_groups': len(reviews), 'missing_prerequisites': missing_prereq},
        'summary': {'conclusion': conclusion, 'workload': f'已确认的驱动处理涉及 {windows} 次主机维护；先核实迁移条件，核对项后续变更窗口另行确认。',
                    'limitations': limitations,
                    'ready_hosts': eligible, 'window_count': windows, 'progress_label': '可以升级' if eligible == len(hosts) and hosts else '升级条件待核对'}}
    view['scope']['limitations'] = limitations
    view['summary']['limitations'] = []
    view['summary']['workload'] = f'涉及 {windows} 次主机维护。' if windows else ''
    return prepare_view('compatibility', view)


def render_compatibility_html(payload, destination: Path, *, inspection=None, started_at=None, secrets=()):
    view = build_compatibility_view(payload, inspection=inspection, started_at=started_at)
    return write_view_report('compatibility', view, destination, source=payload, secrets=secrets)
