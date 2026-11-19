"""Bounded prerequisite facts: unknown combinations never become a false pass."""
from __future__ import annotations

import json
import re

from vstacklens.resources import package_resource_path


def load_table(name):
    table = json.loads(package_resource_path('assets', 'hcl', name).read_text(encoding='utf-8'))
    if not table.get('sources') or not table.get('date'):
        raise ValueError('前提检查依据缺少来源或日期')
    return table


def release_key(value):
    match = re.search(r'(?i)(\d+)\.(\d+)(?:\.(\d+))?(?:\s*(?:U|Update)\s*(\d+))?', str(value or ''))
    if not match:
        return None
    major, minor, patch, update = match.groups()
    return int(major), int(minor), int(update or patch or 0)


def vcenter_prerequisite(current, target):
    source, destination = release_key(current), release_key(target)
    if source is None or destination is None:
        return {'status': 'nodata', 'level': None, 'note': '资料不足，无法确认 vCenter 版本前提'}
    if source < destination:
        return {'status': 'block', 'level': 'P1', 'kind': 'vcenter_low', 'current': current, 'required': target,
                'note': '先升级 vCenter，再安排 ESXi 变更'}
    return {'status': 'ok', 'level': None, 'note': 'vCenter 版本达到本次目标版本前提'}


def cpu_prerequisite(model, target, *, table=None):
    table = table or load_table('cpu_support.json')
    clean = re.sub(r'\((?:R|TM)\)|[®™]', '', str(model or ''), flags=re.I)
    series = None
    for alias in table.get('aliases', []):
        if re.search(alias['pattern'], clean, re.I):
            series = next((row for row in table['series'] if row['id'] == alias['series_id']), None)
            break
    if series is None:
        series = next((row for row in table['series'] if row['name'].casefold() == clean.strip().casefold()), None)
    target_key = release_key(target)
    common = {'cpu': model or '资料不足', 'gen': series['name'] if series else '资料不足',
              'table_date': table['date'], 'example': bool(table.get('example')), 'level': None}
    if series is None or target_key is None:
        return {**common, 'status': 'nodata', 'note': '资料不足，内置依据未能对应此 CPU 与目标版本'}
    for policy in table.get('policies', []):
        if target_key[0] == policy['major'] and re.search(policy['pattern'], series['name'], re.I):
            unsupported = policy['status'] == 'unsupported'
            return {**common, 'status': policy['status'], 'source': policy['source'],
                    'level': 'P1' if unsupported else 'P2',
                    'note': '目标版本已停止支持此 CPU' if unsupported else '此 CPU 已弃用但仍受支持，需确认整机厂商支持条件'}
    supported = [release_key(version) for version in series['supported_releases']]
    lookup = target_key[:2] + (0,) if target_key[0] >= 9 else target_key
    if lookup in supported:
        return {**common, 'status': 'ok', 'source': 'guide', 'note': 'CPU 系列在目标版本支持目录中'}
    return {**common, 'status': 'nodata', 'note': '资料不足，内置目录未覆盖该组合，不能仅凭缺项判定不支持'}


def upgrade_path(current, target, *, current_build=None, target_build=None, table=None):
    table = table or load_table('upgrade_paths.json')
    source, destination = release_key(current), release_key(target)
    common = {'from': current or '资料不足', 'from_build': current_build, 'table_date': table['date'],
              'example': bool(table.get('example')), 'level': None}
    if source is None or destination is None:
        return {**common, 'status': 'nodata', 'note': '资料不足，无法确认当前或目标 ESXi 版本'}
    try:
        current_build = int(current_build) if current_build else None
        target_build = int(target_build) if target_build else None
    except (TypeError, ValueError):
        return {**common, 'status': 'nodata', 'note': '资料不足，版本构建号无法识别'}
    if source == destination and (not target_build or current_build and current_build >= target_build):
        return {**common, 'status': 'on_target', 'note': '主机已在本次目标版本范围'}
    for row in table.get('matrix', []):
        if current_build == row['from_build'] and target_build == row['to_build']:
            if row['status'] == 'direct':
                return {**common, **row, 'note': '官方条目明确支持此直接升级路径'}
            return {**common, **row, 'level': 'P1', 'kind': 'path_blocked',
                    'note': '官方条目不支持此直接路径；尚无已核实的中间路径，请改选受支持的目标构建'}
    for row in table.get('ranges', []):
        if current_build == row['from_build'] and destination == release_key(row['to_release']):
            if target_build and target_build >= row['min_build']:
                return {**common, **row, 'note': '官方条目支持到此更新线的指定或更新构建'}
    for row in table.get('families', []):
        if source[:2] != release_key(row['from_release'])[:2] or destination != release_key(row['to_release']):
            continue
        if target_build and row.get('target_min_build') and target_build < row['target_min_build']:
            return {**common, 'status': 'blocked', 'kind': 'path_blocked', 'level': 'P1',
                    'note': '当前版本不能直接升级至目标；现有依据尚不能给出到该构建的可靠中间路径'}
        if target_build and destination == (8, 0, 1) and target_build != 21495797:
            break
        return {**common, **row, 'kind': 'path_two_step', 'level': 'P1',
                'note': row.get('note') or '需先升级到已核实的中间版本，再升级到目标版本'}
    if source[:2] == (6, 5) and destination[0] == 8:
        return {**common, 'status': 'blocked', 'kind': 'path_blocked', 'level': 'P1', 'source': 'historical',
                'note': '官方明确不支持从 ESXi 6.5 直接升级至 ESXi 8；该目标构建的中间路径资料不足'}
    return {**common, 'status': 'nodata', 'note': '资料不足，内置升级依据未覆盖此组合，请核对官方互操作矩阵'}


def build_prerequisites(metadata, hosts):
    cpu_table, path_table = load_table('cpu_support.json'), load_table('upgrade_paths.json')
    target = metadata.get('target_release')
    cpu_rows, path_rows = [], []
    for host in hosts:
        context = host.get('host_context') or {}
        cpu_rows.append({**cpu_prerequisite(context.get('cpu_model'), target, table=cpu_table), 'host': host.get('host')})
        path_rows.append({**upgrade_path(context.get('esxi_version'), target, current_build=context.get('esxi_build'),
                                         target_build=metadata.get('target_build'), table=path_table), 'host': host.get('host')})
    return {
        'vcenter': {**vcenter_prerequisite(metadata.get('vcenter_version'), target),
                    'current': metadata.get('vcenter_version') or '资料不足', 'build': metadata.get('vcenter_build') or '资料不足',
                    'required': target or '资料不足', 'example': False},
        'cpu': {'table_date': cpu_table['date'], 'example': bool(cpu_table.get('example')), 'rows': cpu_rows, 'sources': cpu_table['sources']},
        'path': {'table_date': path_table['date'], 'example': bool(path_table.get('example')), 'rows': path_rows, 'sources': path_table['sources']},
    }
