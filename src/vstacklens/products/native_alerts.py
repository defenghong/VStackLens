"""Readable native alert presentation without changing saved observations."""
import hashlib
import json
import math
import re
from datetime import datetime, timezone

from vstacklens.reports.customer_format import INTERNAL_UUID

from .management_scope import alarm_lifecycle_of
from .model import captured_node_names


ALARM_TYPES = {
    ('nsx', 'manager_memory_usage_high'): ('Manager 内存使用率过高', 'Manager 内存使用率达到原生告警阈值。'),
    ('nsx', 'remote_logging_not_configured'): ('未配置远程日志服务器', '一个或多个 Manager 节点未配置远程日志转发。'),
}


_AVI_TYPES = {
    'ESX_HOST_UNREACHABLE': (
        '主机连接异常',
        'AVI Controller 报告主机连接异常，请在云设置中核对主机连接状态。'),
    'SE_REBOOTED': (
        '服务引擎重启',
        '设备记录了服务引擎重启，请在 Service Engine 页面核对重启时间和当前状态。'),
    'SE_DOWN': (
        '服务引擎不可用',
        'AVI Controller 报告服务引擎不可用，请在 Service Engine 页面核对运行状态。'),
    'VIP_DOWN': (
        '虚拟地址不可用',
        'AVI Controller 报告虚拟地址不可用，请在虚拟服务页面核对地址和运行状态。'),
    'VS_DOWN': (
        '虚拟服务不可用',
        'AVI Controller 报告虚拟服务不可用，请在虚拟服务页面核对运行状态。'),
}
_COMPONENT_WORDS = {
    'NSX', 'AVI', 'Manager', 'Controller', 'Edge', 'Service', 'Engine',
    'ESXi', 'vCenter', 'CPU', 'DNS', 'NTP', 'TLS', 'MTU', 'IP', 'API', 'VIP', 'HA',
}


def _readable_chinese(value):
    """Accept device Chinese prose while keeping generated identifiers out."""
    if not isinstance(value, str) or not re.search(r'[\u3400-\u9fff]', value):
        return None
    value = value.strip()
    words = re.findall(r'[A-Za-z]+(?:[-_][A-Za-z0-9]+)*', value)
    if (INTERNAL_UUID.search(value) or 'System-' in value
            or any(word not in _COMPONENT_WORDS for word in words)):
        return None
    return value or None


def _avi_event_type(alert):
    identifiers = []
    if isinstance(alert.get('event_id'), str):
        identifiers.append(alert['event_id'])
    for event in alert.get('events') or []:
        if isinstance(event, dict) and isinstance(event.get('event_id'), str):
            identifiers.append(event['event_id'])
    known = list(dict.fromkeys(identifier for identifier in identifiers if identifier in _AVI_TYPES))
    if len(known) == 1:
        return _AVI_TYPES[known[0]]
    name = str(alert.get('name') or '')
    if name.startswith('System-VS-') or any(identifier.startswith(('VS_', 'VIP_')) for identifier in identifiers):
        label, page = '虚拟服务告警', '虚拟服务和告警页面'
    elif name.startswith('System-SE-') or any(identifier.startswith('SE_') for identifier in identifiers):
        label, page = '服务引擎告警', 'Service Engine 和告警页面'
    elif name.startswith('System-CC-') or any(identifier.startswith(('CLOUD_', 'ESX_')) for identifier in identifiers):
        label, page = '云接入告警', '云设置和告警页面'
    else:
        label, page = '设备运行提醒', 'AVI Controller 告警页面'
    return label, f'设备记录了这类提醒，请在{page}核对具体原因。'


def native_alert_display(module, alert):
    kind = str(alert.get('event_type') or alert.get('event_id') or '')
    if module.get('product') == 'avi':
        title, description = _avi_event_type(alert)
    else:
        title, description = ALARM_TYPES.get(
            (module.get('product'), kind),
            ('管理设备告警', '设备记录了这类提醒，请在 NSX Manager 告警页面核对具体原因。'))
    readable_title = next((value for key in ('event_type_display_name', 'display_name', 'name')
                           if (value := _readable_chinese(alert.get(key)))), None)
    readable_description = next((value for key in ('description', 'summary', 'reason', 'message')
                                 if (value := _readable_chinese(alert.get(key)))), None)
    title = readable_title or title
    description = readable_description or description
    names = captured_node_names(module)
    owner = alert.get('object_name') or alert.get('obj_name') or names.get(str(alert.get('node_id')))
    owner = INTERNAL_UUID.sub(lambda match: names.get(match[0], ''), str(owner or '')).strip()
    owner = owner or str(module.get('target_name') or '管理设备')
    return {'type': title, 'description': description, 'object': owner}


def _device_severity(alert):
    raw = alert.get('severity') or alert.get('level') or alert.get('native_severity')
    if raw is None or raw == '':
        return '级别未提供'
    severity = str(raw).strip().upper().removeprefix('ALERT_')
    return {'CRITICAL': '严重', 'HIGH': '高', 'MEDIUM': '中', 'LOW': '低',
            'WARNING': '警告', 'WARN': '警告', 'INFO': '提示', 'INFORMATIONAL': '提示',
            'RED': '严重', 'YELLOW': '警告', '严重': '严重', '高': '高',
            '中': '中', '低': '低', '警告': '警告', '提示': '提示'}.get(severity, '级别未识别')


def _occurrence_time(alert):
    for key in ('last_reported_time', 'last_occurrence_time', 'timestamp', 'time'):
        value = alert.get(key)
        try:
            if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value > 0:
                return datetime.fromtimestamp(value / 1000 if value > 100_000_000_000 else value, timezone.utc)
            if isinstance(value, str):
                parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
                if parsed.tzinfo is not None:
                    return parsed.astimezone(timezone.utc)
        except (ValueError, OverflowError, OSError):
            continue
    return None


def group_native_alerts(module):
    """Group display rows only; every saved alert ordinal remains traceable."""
    groups = {}
    for ordinal, alert in enumerate(module.get('native_alerts') or []):
        display = native_alert_display(module, alert)
        severity = _device_severity(alert)
        lifecycle = alarm_lifecycle_of(module['product'], alert)
        key = (display['type'], severity, lifecycle)
        group = groups.setdefault(key, {
            'type': display['type'], 'description': '', 'severity': severity,
            'lifecycle': lifecycle, 'object': '', 'count': 0,
            'last_time': '发生时间未返回', 'ordinals': [],
            '_objects': [], '_descriptions': [], '_last': None,
        })
        group['count'] += 1
        group['ordinals'].append(ordinal)
        if display['object'] not in group['_objects']:
            group['_objects'].append(display['object'])
        if display['description'] not in group['_descriptions']:
            group['_descriptions'].append(display['description'])
        moment = _occurrence_time(alert)
        if moment is not None and (group['_last'] is None or moment > group['_last']):
            group['_last'] = moment
    result = []
    for group in groups.values():
        group['object'] = '\n'.join(group.pop('_objects'))
        group['description'] = ' '.join(group.pop('_descriptions'))
        moment = group.pop('_last')
        if moment is not None:
            group['last_time'] = moment.isoformat()
        result.append(group)
    return result



def alarm_identity(alert):
    identifier = alert.get('id') or alert.get('uuid')
    if identifier:
        return f'alarm:{identifier}'
    facts = [alert.get(key) for key in ('node_id', 'entity_id', 'obj_uuid', 'event_type',
                                      'event_id', 'name', 'first_reported_time', 'timestamp')]
    token = hashlib.sha256(json.dumps(facts, ensure_ascii=False).encode()).hexdigest()[:20]
    return f'alarm:{token}'


def saved_alarm_grades(module):
    """Return None for historical results without a saved grading policy."""
    grades = None
    for check in module.get('checks') or []:
        saved = check.get('risk_assessment') or {}
        if (saved.get('policy') or {}).get('mode') != 'alarms':
            continue
        if grades is None:
            grades = {}
        for finding in saved.get('findings') or []:
            identity, level = finding.get('object_id'), finding.get('level')
            if identity and level in {'P1', 'P2', 'P3'}:
                grades[identity] = min(grades.get(identity, level), level)
    return grades
