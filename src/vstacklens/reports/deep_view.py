"""Project actual Deep findings, coverage and references without evaluating rules."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
import re
from zoneinfo import ZoneInfo

from vstacklens.application.report_names import report_name
from vstacklens.deep.customer_text import (
    ENGLISH_SENTENCE, INTERNAL_SERVICE_ACCOUNT, chinese_text, count_window_text, customer_prose, occurrence_peak, occurrence_period,
)
from vstacklens.reports.report_template import prepare_view
from vstacklens.reports.deep_plans import presentation_plan, maintenance_summary


LAYERS = {'current_risk': 'current', 'historical_health': 'history', 'trend': 'trend'}
TYPES = {'HostSystem': '主机', 'VirtualMachine': '虚拟机', 'ClusterComputeResource': '集群',
         'Datastore': '数据存储', 'vCenter': 'vCenter', 'Network': '网络', 'PhysicalNic': '网卡'}
STATUS = {'完整': 'ok', '部分': 'partial', '资料不足': 'missing', '不在本次范围': 'out'}
STATUS.update({'已读完主机当前保留的全部内容': 'ok', '接口不提供': 'out'})
UNITS = {'count': '次', 'percent': '%', 'ratio': '比例', 'seconds': '秒', 'minutes': '分钟'}
FIELDS = {
    'configured_guest_os': '配置操作系统', 'reported_guest_os': '客户机上报操作系统',
    'count': '次数', 'event_count': '事件数', 'line_count': '日志行数', 'occurrence_count': '报错轮数',
    'peak_latency_ms': '峰值延迟（毫秒）', 'occurrences_per_minute': '频率（轮/分钟）',
    'coverage_duration_seconds': '样本跨度（秒）', 'storage_or_device': '存储或设备', 'nic': '网卡', 'driver': '驱动',
    'driver_version': '驱动版本', 'firmware_version': '固件版本', 'link_down_count': '链路断开次数',
    'first_seen_utc': '首次记录时间', 'last_seen_utc': '最后记录时间',
    'first_seen_display': '首次记录时间', 'last_seen_display': '最后记录时间',
    'version': '版本', 'build': '构建号', 'state': '状态', 'enabled': '启用状态', 'value': '观测值',
    'used_percent': '使用率（%）', 'used': '已用量', 'total': '总量', 'capacity': '容量',
    'cpu_ready_pct': 'CPU 调度等待（%）', 'per_vcpu_ready_percent': '每虚拟 CPU 调度等待（%）',
    'resolved_event_count': '对象已识别事件数', 'unresolved_object_event_count': '对象未识别事件数',
    'cluster_count': '关联组数', 'days': '天数', 'sample_count': '样本数', 'expected_sample_count': '期望样本数',
}
APIS = {'pyVmomi': 'VMware 配置接口', 'PerformanceManager.QueryPerf': 'VMware 性能接口',
        'EventManager.QueryEvents': 'vCenter 事件接口', 'ESXi log decoding': 'ESXi 日志规则解析',
        'PCI evidence': '主机 PCI 资料', 'TaskManager.recentTask': 'vCenter 任务接口'}
EVENTS = {'HostFailedEvent': '主机异常事件', 'HostConnectionLostEvent': '主机连接丢失',
          'HostConnectedEvent': '主机连接恢复事件', 'DrsVmMigratedEvent': 'DRS 虚拟机迁移',
          'VmMigratedEvent': '虚拟机迁移', 'VmPoweredOnEvent': '虚拟机开机', 'VmPoweredOffEvent': '虚拟机关机',
          'VmResettingEvent': '虚拟机重置', 'AlarmStatusChangedEvent': '告警状态变化', 'TaskEvent': '任务事件'}
EVENTS.update({
    'esx.problem.net.vmnic.linkstate.down': '物理网卡链路断开', 'esx.clear.net.vmnic.linkstate.up': '物理网卡链路恢复事件',
    'esx.problem.storage.apd.start': '存储路径暂不可用事件', 'esx.clear.storage.apd.exit': '存储路径恢复事件',
    'esx.problem.scsi.device.state.permanentloss': '存储设备永久丢失事件',
    'esx.problem.vmfs.nfs.server.disconnect': 'NFS 存储断开事件', 'esx.clear.vmfs.nfs.server.reconnect': 'NFS 存储重新连接事件',
    'EnteredMaintenanceModeEvent': '主机进入维护模式', 'ExitMaintenanceModeEvent': '主机退出维护模式',
    'VmFailedMigrateEvent': '虚拟机迁移失败事件', 'VmRelocateFailedEvent': '虚拟机迁移失败事件',
    'NotAllHostAddrsPingable': 'HA 无法探测部分主机地址',
})
ISO = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})')
CHINESE_TIME = re.compile(r'(\d{4})年(\d{1,2})月(\d{1,2})日\s*(\d{2}:\d{2})(?::\d{2})?(?:（北京时间）)?')


def local_time(value, *, short=False):
    try:
        stamp = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if stamp.tzinfo is None:
            return '资料不足'
        return stamp.astimezone(ZoneInfo('Asia/Shanghai')).strftime('%m-%d %H:%M' if short else '%Y-%m-%d %H:%M')
    except (TypeError, ValueError):
        return '资料不足'


def text(value):
    result = ISO.sub(lambda match: local_time(match[0]), str('' if value is None else value))
    result = chinese_text(result).replace('未采集', '资料不足').replace('不适用', '不在本次判断范围')
    result = result.replace('configured and guest-reported operating system do not match', '配置的操作系统与客户机上报的操作系统不一致')
    result = re.sub(r'(?:VMware Tools|open-vm-tools|客户机状态上报)\s*上报状态', '客户机状态上报情况', result)
    result = result.replace('VMware Tools', '客户机状态上报').replace('open-vm-tools', '客户机状态上报')
    return CHINESE_TIME.sub(lambda m: f'{m[1]}-{int(m[2]):02}-{int(m[3]):02} {m[4]}', result)


def _dict(value):
    return value.model_dump(mode='json') if hasattr(value, 'model_dump') else dict(value or {})


def event_label(value):
    original = str(value or '')
    return EVENTS.get(original) or EVENTS.get(original.split('.')[-1]) or '其他已保存事件'


def _referenced_text(value, ids):
    result = str('' if value is None else value)
    for source, public in ids.items():
        result = result.replace(source, '发现 ' + public.rsplit('-', 1)[-1])
    return text(result)


GENERIC_FINDING_COPY = {
    '核对本项对象、记录时间与相关证据', '只读核对不影响业务',
    '可能影响性能或可用性，需要针对性复核', '结合原始证据只读核对本项',
    '业务影响资料不足，需要结合具体对象复核',
    '先只读复核；涉及变更或重启的部分须另行确认业务影响',
    '资料不足，无法确认最终根因或处理恢复结果',
    '配置、兼容性或早期异常线索，尚未确认业务影响',
}


def _specific_text(value, ids):
    value = _referenced_text(value, ids)
    parts = re.split(r'(?<=[。！？])', value)
    return customer_prose(''.join(part for part in parts if part.strip(' 。；，') not in GENERIC_FINDING_COPY))


class EntityNames:
    def __init__(self, dataset, findings=()):
        self.names, self.types = {}, Counter()
        self.name_types = {}
        entities = [record.entity for record in dataset.records]
        for finding in findings:
            entities.extend(finding.entities)
            entities.extend(row.entity for row in finding.occurrences)
        for entity in entities:
            if entity.display_ref:
                self.names[entity.stable_id] = entity.display_ref
                kind = TYPES.get(entity.type.removeprefix("vim."))
                if kind:
                    self.name_types.setdefault(entity.display_ref, set()).add(kind)

    def resolve(self, entity):
        item = _dict(entity)
        key = item.get('stable_id') or item.get('id') or item.get('name') or 'unknown'
        name = item.get('display_ref') or item.get('name') or self.names.get(key)
        kind = TYPES.get(str(item.get('type') or '').removeprefix("vim."), '对象')
        if not name:
            if key not in self.names:
                self.types[kind] += 1
                self.names[key] = f'{kind}{self.types[kind]}（名称资料不足）'
            name = self.names[key]
        if kind != '对象' and len(self.name_types.get(name, ())) > 1:
            name = f"{name} {kind}"
        return {'type': kind, 'name': str(name), 'source_id': str(key)}


def _value(value, unit=''):
    if value is None:
        return '资料不足'
    if isinstance(value, bool):
        return '是' if value else '否'
    suffix = UNITS.get(unit, unit)
    return text(value) + (' ' + suffix if suffix else '')


def _evidence(finding, names):
    steps = []
    for item in finding.evidence:
        summary, rows = item.value_summary or {}, []
        source = APIS.get(item.source.api, 'vSAN 接口' if 'vsan' in item.source.api.lower() else '已保存接口资料')
        rows.append(['资料来源', source])
        if recorded := _specific_text(summary.get('summary'), {}):
            rows.append(['记录摘要', recorded])
        value = summary.get('value')
        if isinstance(value, dict):
            for switch in value.get('unwired_switches') or ():
                rows.append(['未计入的交换机', f"{switch.get('name') or switch.get('key')}：{switch['reason']}"])
            for key, label in FIELDS.items():
                if key in value:
                    shown = _value(value[key])
                    if type(value[key]) in {int, float}:
                        if key in {"peak_latency_ms", "used_percent", "cpu_ready_pct", "per_vcpu_ready_percent"}:
                            shown = f"{value[key]:,.1f}"
                        elif type(value[key]) is int and (key == "count" or key.endswith("_count")):
                            shown = f"{value[key]:,}"
                    if key in {'configured_guest_os', 'reported_guest_os'}:
                        shown = shown.replace('Other 3.x or later Linux (64-bit)', '其他 Linux 3.x 或更新版本（64 位）')
                    rows.append([label, shown])
        elif isinstance(value, (str, int, float, bool)):
            rows.append(['事件数' if item.kind == 'event' else '观测值', _value(value, str(summary.get('unit') or ''))])
        rows.append(['证据记录的窗口', local_time(item.window.start) + ' 至 ' + local_time(item.window.end)])
        blocks = [{'kind': 'table', 'columns': ['资料', '内容'], 'rows': rows}]
        samples = summary.get('event_samples') or []
        if samples:
            event_rows = [[local_time(sample.get('timestamp')), sample.get('host') or sample.get('entity') or '对象资料不足',
                           event_label(sample.get('event_type_id') or sample.get('event_type')), _value(sample.get('event_key'))]
                          for sample in samples if isinstance(sample, dict)]
            blocks.append({'kind': 'table', 'columns': ['时间（北京时间）', '对象', '事件类型', '原事件编号'], 'rows': event_rows})
            total = summary.get('event_samples_count')
            if isinstance(total, int) and total > len(samples):
                blocks.append({'kind': 'note', 'text': f'原始样本 {total} 条；正文列出 {len(samples)} 条；其余 {total-len(samples)} 条见原始数据包'})
        for index, hit in enumerate(summary.get('raw_log_evidence') or [], 1):
            line = INTERNAL_SERVICE_ACCOUNT.sub('vCenter 内部服务', str(hit.get('line') or ''))
            if line:
                when = local_time(hit.get('timestamp_utc'))
                number = hit.get('source_line_number')
                blocks.append({'kind': 'log', 'title': f"日志样例 {index}；源行号 {number if number is not None else '资料不足'}",
                               'lines': [{'ts': when + '（北京时间）', 'src': '原日志', 'msg': line}]})
        sample_text = f'保留 {item.window.sample_count} 条样本' if item.window.sample_count else '样本数量资料不足'
        steps.append({'title': names.resolve(item.entity)['name'] + ' 的已保存证据',
                      'summary': sample_text + '；资料覆盖见下方来源范围',
                      'blocks': blocks, 'ref': item.ref, 'raw_pointer': item.raw_pointer})
    return steps


def _coverage(report, dataset):
    result = []
    for row in report.data_completeness:
        state = STATUS.get(row.get('status'), 'missing')
        start, end = text(row.get('actual_start')), text(row.get('actual_end'))
        scope = str(row.get('object') or '本次范围')
        if start and end and '无法判定' not in start + end:
            scope += '；实际记录 ' + start + ' 至 ' + end
        result.append({'name': str(row.get('data_type') or '检查资料'), 'range': scope, 'status': state,
                       'category': row.get('category'),
                       'text': text(row.get('reason')) or ('不在本次范围' if state == 'out' else '资料不足')})
    if result:
        return result
    labels = {'config': '配置资料', 'perf': '性能资料', 'log': '历史日志', 'event': '历史事件', 'hardware': '硬件资料', 'vsan': 'vSAN 资料'}
    for kind, label in labels.items():
        count = sum(record.kind == kind for record in dataset.records)
        result.append({'name': label, 'range': f'保留 {count} 条记录', 'status': 'partial' if count else 'missing',
                       'text': '旧资料未提供完整覆盖证明' if count else '资料不足'})
    from vstacklens.deep.report import _log_coverage_note
    log_note = _log_coverage_note(dataset)
    if log_note:
        result.append({'name': '历史日志读取说明', 'range': '原采集记录', 'status': 'partial', 'text': text(log_note)})
    return result


def _saved_trends(report):
    rows = []
    summaries = report.trend_summaries or ({'原记录': report.trend_summary} if report.trend_summary else {})
    for window, summary in summaries.items():
        if summary.get('state') != 'READY':
            continue
        unverified = summary.get('unverified_finding_count')
        rows.append([str(window) + (' 天' if str(window).isdigit() else ''),
                     _value(summary.get('dataset_count'), '次'), _value(summary.get('resolved_finding_count'), '条'),
                     '未核实 ' + _value(unverified, '条'), '未核实不计作已解决'])
    return [{'title': '原历史对比（保留保存口径）', 'columns': ['窗口', '巡检记录', '原记录称已解决', '未核实', '判断边界'],
             'rows': rows}] if rows else []


def _reviewed(report, analysis):
    rows = []
    normal = report.environment_statistics.get('normal_drs_migration_count')
    if isinstance(normal, int) and normal:
        rows.append(['正常 DRS 迁移', f'{normal} 次', '引擎已识别为正常迁移，不作为异常发现'])
    if analysis:
        for result in analysis.rule_results:
            if str(result.status) == 'PASS' and re.search(r'正常|噪声|不构成|排除', result.reason or ''):
                rows.append(['已完成的范围复核', '通过', text(result.reason)])
    return [{'title': '已复核、不构成问题的项', 'columns': ['复核事项', '记录', '结论'], 'rows': rows}] if rows else []


def _historical_verification(analysis):
    snapshot = getattr(getattr(analysis, 'diagnostic', None), 'finding_lifecycle_history', {}) or {}
    rows, verified, unverified = [], 0, 0
    for entry in snapshot.get('entries') or []:
        original = entry.get('last_observed_finding') or entry.get('original_finding') or {}
        if original.get('duplicates_standard') or original.get('rule_id') == 'VM-DEEP-003':
            continue
        status = entry.get('verification_status')
        if status == 'CONFIRMED':
            continue
        confirmed = status == 'CONFIRMED_RESOLVED' and bool(entry.get('resolution_evidence'))
        if confirmed:
            verified += 1
            label = '原对象已复检并确认解决'
        else:
            unverified += 1
            label = text(entry.get('verification_label')) or '未复检或复检依据资料不足，不能确认解决'
            if entry.get('status') == 'RESOLVED':
                label = '原记录称已解决；复检依据当前资料不足，本次不确认恢复'
        title = text(original.get('title')) or '原历史问题'
        objects = '、'.join(entity.get('display_ref') or '对象资料不足' for entity in original.get('entities') or []) or '对象资料不足'
        rows.append([title, objects, label])
    tables = [{'title': '历史问题复核边界', 'columns': ['原历史问题', '原对象', '本次复核情况'], 'rows': rows}] if rows else []
    return tables, {'verified_resolved': verified, 'unverified': unverified}


def _timeline(dataset, analysis, finding_ids, findings):
    events = []
    for event in dataset.raw_events:
        moment = local_time(event.get('timestamp'))
        if moment == '资料不足':
            continue
        lane = event.get('host') or next((obj.get('name') for obj in event.get('objects') or [] if obj.get('name')), None) or '对象资料不足'
        event_type = str(event.get('event_type') or '').split('.')[-1]
        label = event_label(event.get('event_type'))
        kind = 'alarm' if 'Alarm' in event_type else 'down' if any(s in event_type for s in ('Lost', 'Failed')) else 'event'
        events.append({'time': moment, 'lane': lane, 'type': kind, 'text': label, 'finding': '', 'major': False,
                       'source_id': {'time': event.get('timestamp'), 'key': event.get('event_key')}})
    for finding in findings:
        for evidence in finding.evidence:
            for hit in evidence.value_summary.get('raw_log_evidence') or []:
                moment = local_time(hit.get('timestamp_utc'))
                if moment != '资料不足':
                    events.append({'time': moment, 'lane': evidence.entity.display_ref or '对象资料不足', 'type': 'alarm',
                                   'text': text(finding.title), 'finding': finding_ids[finding.finding_id], 'major': True,
                                   'source_id': {'time': hit.get('timestamp_utc'), 'pointer': evidence.raw_pointer}})
    events.sort(key=lambda event: (event['time'], event['lane']))
    return {'start': events[0]['time'] if events else '', 'end': events[-1]['time'] if events else '',
            'lanes': sorted({event['lane'] for event in events}), 'events': events}


def _chains(findings, ids, names):
    chains = []
    for finding in findings:
        if finding.rule_id != 'HIST-DEEP-001':
            continue
        clusters = [cluster for evidence in finding.evidence if isinstance(evidence.value_summary.get('value'), dict)
                    for cluster in evidence.value_summary['value'].get('clusters') or [] if isinstance(cluster, dict)]
        related = finding.related_findings or []
        if not clusters and not related:
            continue
        nodes = []
        for cluster in clusters:
            count = cluster.get('event_count')
            nodes.append({'domain': '跨域事件', 'object': str(cluster.get('entity') or '对象资料不足'),
                          'what': f'引擎记录 {count} 条信号共现' if count is not None else '信号数资料不足',
                          'time': local_time(cluster.get('start')) + ' 至 ' + local_time(cluster.get('end')), 'standard': ''})
        for node in related:
            standard = node.get('label') == '巡检报告已列'
            nodes.append({'domain': '标准巡检' if standard else '相关发现', 'object': '原关联对象', 'what': text(node.get('title')),
                          'time': '时间见关联证据', 'standard': text(node.get('title')) if standard else ''})
        chains.append({'id': 'chain-' + str(len(chains) + 1), 'finding': ids[finding.finding_id],
                       'title': text(finding.title), 'nodes': nodes,
                       'conclusion': text(finding.fact or finding.finding) + '；证据共现不能直接确认因果关系。'})
    return chains


def _finding_objects(finding, names, *, uplink_notes_seen=None):
    entity_ids = {entity.stable_id for entity in finding.entities}
    occurrences = [row for row in finding.occurrences if not entity_ids or row.entity.stable_id in entity_ids]
    if not occurrences:
        entities = finding.entities or [item.entity for item in finding.evidence]
        return list({item.stable_id: names.resolve(item) for item in entities}.values()), []
    objects, records = {}, {}
    uplink_notes = {}
    if finding.rule_id == "NET-DEEP-003" and uplink_notes_seen is not None:
        for ref in finding.evidence:
            value = ref.value_summary.get("value")
            if not isinstance(value, dict):
                continue
            for switch in value.get("single_or_zero_uplink_switches") or ():
                services = {note["service"] for note in switch.get("storage_binding_notes") or () if note.get("service")}
                if services:
                    uplink_notes[ref.entity.stable_id, str(switch.get("key") or "")] = services
    for row in occurrences:
        entity = row.entity
        label = row.object_name or entity.display_ref or names.resolve(entity)['name']
        original_label = label
        if entity.display_ref and label == entity.display_ref:
            label = names.resolve(entity)['name']
        if finding.presentation_group and entity.display_ref and label.endswith(f"（{entity.display_ref}）"):
            rendered_name = names.resolve(entity)['name']
            if rendered_name != entity.display_ref:
                label = label.removesuffix(f"（{entity.display_ref}）") + f"（{rendered_name}）"
        host_target = entity.type.removeprefix("vim.") == 'HostSystem'
        host = row.host or (entity if host_target else None)
        if finding.presentation_group and host_target:
            host = None
        same_host = host and host.stable_id == entity.stable_id and original_label.casefold() == entity.display_ref.casefold()
        prefix = host.display_ref if host and not same_host else ''
        display = f'{prefix} / {label}' if prefix and prefix.casefold() != label.casefold() else label
        identifier = '|'.join((host.stable_id if host else '', entity.stable_id, row.subobject_id or label.casefold()))
        objects[identifier] = {'type': TYPES.get(entity.type, '对象'), 'name': display, 'source_id': identifier,
                               'host': prefix if display != label else '', 'object': label, 'level': row.display_priority or finding.display_priority,
                               'subject': {'name': entity.display_ref, 'host': prefix}}
        labels = {'driver': '驱动', 'driver_version': '驱动版本', 'firmware_version': '固件版本'}
        details = [f'{row.count:,} 次'] if row.count else []
        if row.count_window and row.count and row.count_window.get("count", 0) + row.count_window.get("older_count", 0) == row.count:
            details = [f"共 {row.count:,} 次，{count_window_text(row.count_window)}"]
        if details and row.task_same_name_objects:
            details[0] += f"（先后 {row.task_same_name_objects:,} 个同名对象）"
        if peak := occurrence_peak([row]):
            details.append(peak)
        if (len(occurrences) > 1 or finding.presentation_group) and finding.category == 'historical_health':
            period = occurrence_period(row.first_utc, row.last_utc)
            if period:
                details.append(period)
        details.extend(f'{labels[key]} {value}' for key, value in row.versions.items() if key in labels and value)
        detail = row.detail
        if services := uplink_notes.get((entity.stable_id, row.subobject_id)):
            owner = host.stable_id if host else entity.stable_id
            suffix = "，" + "、".join(sorted(services)) + " 流量用途未能核实"
            if detail.endswith(suffix):
                remaining = [service for service in sorted(services) if (owner, service) not in uplink_notes_seen]
                detail = detail.removesuffix(suffix)
                if remaining:
                    detail += "，" + "、".join(remaining) + " 流量用途未能核实"
                uplink_notes_seen.update((owner, service) for service in services)
        if detail:
            details.append(customer_prose(detail))
        details.extend(f"错误：{_task_error(error)}" for error in row.task_errors)
        if row.recovery_utc:
            details.append(f'{row.recovery_note}（{local_time(row.recovery_utc)}，北京时间）')
        elif row.recovery_note and len(occurrences) > 1:
            details.append(row.recovery_note)
        if details:
            records[identifier] = [display, '，'.join(details)]
        for index, comparison in enumerate(row.comparison_rows, 1):
            records[f"{identifier}|{index}"] = [display, comparison]
    return list(objects.values()), list(records.values())


def _task_error(error):
    from vstacklens.deep.migration_presence import failure_reason

    value = customer_prose(error)
    if ENGLISH_SENTENCE.search(value):
        return failure_reason({"message": value}) or "任务记录含错误详情，请在对应任务中核对。"
    return value


def _object_summary(objects, *, maximum=None, count_label="个对象"):
    groups = {}
    for item in objects:
        host = item.get("host")
        key = (True, host) if host else (False, item["source_id"])
        groups.setdefault(key, []).append(item.get("object") or item["name"])
    items = []
    for (grouped, host), labels in groups.items():
        if grouped and len(labels) >= 3 and all(re.fullmatch(r"vmnic\d+", label) for label in labels):
            numbers = sorted(int(label.removeprefix("vmnic")) for label in labels)
            if all(right == left + 1 for left, right in zip(numbers, numbers[1:])):
                labels = [f"vmnic{numbers[0]}～vmnic{numbers[-1]}"]
        items.append(f"{host} / {'、'.join(labels)}" if grouped else labels[0])
    if maximum is not None and len(items) > maximum:
        return "，".join(items[:maximum]) + f" 等 {len(objects):,} {count_label}"
    return "，".join(items) or "对象资料不足"


def _incident_rows(finding):
    rows = []
    for item in finding.related_occurrences:
        if not item.anchor_utc:
            continue
        if item.title == "HA 重新开机" and item.object_count:
            event = f"HA 重新开机 {item.object_count:,} 台虚拟机"
        else:
            event = f"{item.title} {item.count:,} 条记录"
        if item.object_names:
            event += "（" + "、".join(item.object_names) + "）"
        rows.append([local_time(item.anchor_utc), event, occurrence_period(item.first_utc, item.last_utc)])
    return rows


def _recovery_summary(finding, count):
    rows = finding.occurrences
    notes = {row.recovery_note for row in rows if row.recovery_note}
    if not notes:
        return "保存的记录缺少恢复依据"
    if count > 1 and finding.presentation_group == "manual" and all(row.task_failure_days == 1 for row in rows):
        return "每项失败都只发生在 1 天内，没有跨天重复。"
    if len(notes) == 1 and all(row.recovery_note for row in rows):
        note = next(iter(notes))
        if count > 1:
            return {
                "之后已成功迁移": "各虚拟机在最后一次失败后均有成功迁移记录。",
                "采集时同一对象的告警已停止触发": "采集时各对象的相关告警均已停止触发。",
                "采集时主机已连接": "采集时各主机均已连接。",
            }.get(note, note)
        return note
    return "各对象的恢复或结束依据见逐对象明细。"


def _historical_attention(report, names):
    rows = []
    for finding in report.historical_attention:
        if not finding.report_visible or finding.duplicates_standard:
            continue
        objects, records = _finding_objects(finding, names)
        meaning = _specific_text(finding.meaning, {})
        fact = _specific_text(finding.fact or finding.finding, {})
        rows.append({
            'key': finding.rule_id,
            'group': finding.presentation_group,
            'task_faults': list(dict.fromkeys(_task_error(error) for row in finding.occurrences for error in row.task_errors)),
            'title': text(finding.title), 'objects': objects,
            'objectsSummary': _object_summary(objects, maximum=6, count_label="项" if finding.presentation_group else "个对象"),
            'object_records': records,
            'incident_rows': _incident_rows(finding),
            'period': occurrence_period(finding.first_occurred_utc, finding.last_occurred_utc) or '发生时间资料不足',
            'state': finding.history_state or (
                '采集时已恢复' if finding.presence_method.startswith('state:') or finding.presence_method == 'migration_success_after_failure' else '历史记录'
            ),
            'recovery': _recovery_summary(finding, len(objects)),
            'symptom': fact, 'meaning': meaning, 'advice': _specific_text(finding.verification_guidance, {}),
        })
    return rows


def build_deep_view(report, dataset, *, analysis=None, title=None, customer='', environment='', standard_findings_count=None, plans=None):
    if hasattr(report, 'report'):
        analysis, report = report, report.report
    names = EntityNames(dataset, [*report.findings, *report.historical_attention])
    candidates = [finding for finding in report.findings if finding.report_visible and not finding.duplicates_standard
                  and finding.evidence_sufficiency == 'SUFFICIENT' and finding.rule_id != 'VM-DEEP-003'
                  and finding.display_priority in {'P1', 'P2', 'P3'}
                  and not re.search(r'VMware\s*Tools|open-vm-tools', finding.title, re.I)]
    ungraded = [finding for finding in candidates if 'display_priority' not in finding.model_fields_set]
    candidates = [finding for finding in candidates if finding not in ungraded]
    candidates.sort(key=lambda finding: ({'P1': 0, 'P2': 1, 'P3': 2}.get(finding.display_priority, 3),
                                         {'current_risk': 0, 'historical_health': 1, 'trend': 2}.get(str(finding.category), 3)))
    ids = {finding.finding_id: f'finding-{index}' for index, finding in enumerate(candidates, 1)}
    views = []
    uplink_notes_seen = set()
    for index, finding in enumerate(candidates, 1):
        if finding.display_priority not in {'P1', 'P2', 'P3'}:
            continue
        objects, records = _finding_objects(finding, names, uplink_notes_seen=uplink_notes_seen)
        verification = _specific_text(finding.verification_guidance, ids)
        symptom = _specific_text(finding.fact or finding.finding, ids)
        period = occurrence_period(finding.first_occurred_utc, finding.last_occurred_utc) if str(finding.category) == 'historical_health' else ''
        if finding.still_present is True and finding.presence_method.startswith('state:') and str(finding.category) == 'current_risk' and '采集时' not in symptom:
            symptom = (symptom.rstrip('。') + '。' if symptom else '') + '采集时仍存在。'
        impact = finding.impact if finding.impact in {'affected', 'possible', 'none', 'unknown'} else 'unknown'
        object_summary = _object_summary(objects, maximum=6, count_label="项" if finding.presentation_group else "个对象")
        views.append({'id': ids[finding.finding_id], 'source_id': finding.finding_id, 'no': index,
            'key': finding.rule_id,
            'group': finding.presentation_group,
            'task_faults': list(dict.fromkeys(_task_error(error) for row in finding.occurrences for error in row.task_errors)),
            'layer': LAYERS.get(str(finding.category), 'current'),
            'level': None if str(finding.category) == 'trend' else finding.display_priority, 'impact': impact,
            'title': text(finding.title), 'short': text(finding.title), 'rank': index, 'tags': [],
            'objects': objects, 'objectsSummary': object_summary or '对象资料不足',
            'object_records': records,
            'incident_rows': _incident_rows(finding),
            'symptom': symptom, 'period': period,
            'meaning': _specific_text(finding.meaning, ids),
            'effect': _specific_text(finding.impact_text, ids), 'advice': verification, 'steps': [],
            'plan': presentation_plan(finding, LAYERS.get(str(finding.category), 'current'), plans),
            'evidence': _evidence(finding, names),
            'verify': [],
            'boundary': {'can': [], 'cannot': [_specific_text(finding.diagnosis_boundary, ids)]}
                        if _specific_text(finding.diagnosis_boundary, ids) else None,
            'related': [ids[row['finding_id']] for row in finding.related_findings if row.get('finding_id') in ids]})
        supplied_steps = views[-1]['plan'].get('steps')
        if isinstance(supplied_steps, list) and supplied_steps:
            views[-1]['steps'] = [{'text': _specific_text(step.get('text'), ids), 'business': step.get('business') or 'unknown',
                                  'businessText': _specific_text(step.get('businessText'), ids)}
                                 for step in supplied_steps if isinstance(step, dict) and step.get('text')]
    historical_attention = _historical_attention(report, names)
    sources = _coverage(report, dataset)
    results = [result for result in (analysis.rule_results if analysis else []) if result.rule_id != 'VM-DEEP-003']
    statuses = Counter(str(result.status) for result in results)
    known_counts = analysis is not None or bool(report.pass_summary)
    passed = (statuses['PASS'] if results else sum(int(row.get('passed') or 0) for row in report.pass_summary)) if known_counts else None
    uncertain = sum(statuses[status] for status in ('NOT_EVALUATED', 'INSUFFICIENT_DATA', 'ERROR'))
    missing = sum(source['status'] in {'missing', 'partial'} for source in sources)
    has_data = bool(dataset.records or dataset.raw_events or views or historical_attention)
    checked = bool(views or historical_attention or passed or statuses['FINDING'])
    data_state = 'unavailable' if not has_data or not checked else 'partial' if missing or uncertain else 'complete'
    current = [finding for finding in views if finding['layer'] != 'trend']
    trends = [finding for finding in views if finding['layer'] == 'trend']
    levels = {level: sum(finding['level'] == level for finding in current) for level in ('P1', 'P2', 'P3')}
    grades = '、'.join(f'{level} {levels[level]:,} 项' for level in ('P1', 'P2', 'P3'))
    conclusion = f'需要处理 {len(current):,} 项（{grades}），趋势关注 {len(trends):,} 项。'
    connection_failure = any(entry.get('action') == 'connection' and entry.get('status') not in {'ok', 'connected'}
                             for entry in dataset.collection_log)
    if data_state == 'unavailable':
        conclusion = '本次连接 vCenter 失败，未形成巡检结论。' if connection_failure else '资料不足，尚不能形成巡检结论'
    if historical_attention:
        conclusion = conclusion.rstrip('。') + f'，历史关注 {len(historical_attention):,} 项。'
    stamp = dataset.manifest.created_at_utc
    requested = (dataset.manifest.time_windows.get('event') or {}).get('requested_days')
    try:
        parsed = datetime.fromisoformat(stamp.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            raise ValueError('Missing source timezone')
        end = parsed.astimezone(ZoneInfo('Asia/Shanghai'))
    except (ValueError, TypeError):
        end = None
    try:
        requested = int(requested) if requested is not None else None
        if requested is not None and requested <= 0:
            requested = None
        begin = end - timedelta(days=requested) if end and requested and requested > 0 else None
    except (ValueError, TypeError, OverflowError):
        requested, begin = None, None
    target = environment or str(dataset.manifest.target.get('environment_name') or dataset.manifest.target.get('vcenter_ref') or '环境资料不足')
    frozen = title or report_name(customer, target, kind='deep', now=end or datetime.now().astimezone())
    duplicates = (report.standard_duplicate_summary or {}).get('count', 0)
    linked_standard = type(standard_findings_count) is int and standard_findings_count >= 0
    standard = standard_findings_count if linked_standard else int(duplicates or 0)
    standard_text = (f'标准巡检另有 {standard} 项问题，见巡检报告。' if linked_standard else
                     f'与标准巡检重复的 {standard} 项发现已隐藏，见巡检报告。')
    affected = sum(finding['impact'] == 'affected' for finding in views)
    history_tables, history_counts = _historical_verification(analysis)
    legacy_tables = []
    from vstacklens.deep.uplink_redundancy import unknown_uplink_rows

    uplink_gaps = unknown_uplink_rows(dataset)
    if uplink_gaps:
        legacy_tables.append({'title': '上联数量资料不足', 'columns': ['对象', '状态'], 'rows': uplink_gaps})
    if ungraded:
        legacy_tables.append({'title': '等级依据资料不足的原记录', 'columns': ['原记录', '事实', '展示限制'],
                              'rows': [[text(finding.title), text(finding.fact or finding.finding),
                                        '原记录未提供明确等级，本次未按当前默认等级重新判断'] for finding in ungraded]})
    if history_counts['unverified']:
        data_state = 'partial' if data_state == 'complete' else data_state
    maintenance, maintenance_counts = maintenance_summary(views, data_state)
    limitations = []
    task_limit = ""
    if report.unidentified_task_failures:
        task_limit = f"{report.unidentified_task_failures:,} 条失败任务缺少可确认的类型、对象或时间，任务反复失败分析资料不足。"
        limitations.append(task_limit)
    network_limit = ""
    if report.unconfirmed_network_differences:
        network_limit = f"{report.unconfirmed_network_differences:,} 项网络配置核对缺少对象、服务绑定或逐主机取值，资料不足。"
        limitations.append(network_limit)
    if ungraded:
        limitations.append(f'{len(ungraded)} 条原记录缺少明确等级，保留事实，不作为本次分级问题。')
    if not report.standard_duplicate_summary and standard_findings_count is None:
        limitations.append('旧记录未提供标准巡检重复标记，是否重复资料不足。')
    if analysis is None:
        limitations.append('未提供当次逐项检查执行明细，未列出的范围不能作为通过。')
    if missing:
        limitations.append(f'{missing} 个资料范围缺失或部分覆盖')
    if history_counts['unverified']:
        limitations.append(f"{history_counts['unverified']} 条原历史问题未获可回查的复检确认，不能当作已解决。")
    customer = '' if customer in {'未指定', '未指定客户', '默认客户', 'Default Customer'} else customer
    view = {'schema': 'vstacklens.deep-report/1', 'meta': {'title': frozen, 'customer': customer, 'envName': target,
        'inspectedAt': local_time(stamp), 'banner': '', 'target': target, 'scopeText': '',
        'windowStart': begin.strftime('%Y-%m-%d') if begin else '资料不足', 'windowEnd': end.strftime('%Y-%m-%d') if end else '资料不足',
        'windowDays': requested},
        'summary': {'conclusion': conclusion,
                    'headline': conclusion,
                    'data_state': data_state,
                    'scope_note': ('资料不足，见巡检范围与资料。' if data_state == 'unavailable' else
                                   '部分资料不足，见巡检范围与资料。' if data_state != 'complete' else ''),
                    'affectedKnown': affected > 0, 'affectedDisplay': str(affected) if affected else '',
                    'affectedUnit': '项' if affected else '', 'affectedDetail': '',
                    'maintenance': maintenance,
                    'task_limit': task_limit,
                    'network_limit': network_limit,
                    'uplink_gaps': uplink_gaps,
                    'limitations': []},
        'standard_findings_count': standard, 'standard_count_basis': 'linked_standard' if linked_standard else 'duplicate_subset',
        'standard_count_text': standard_text, 'findings': views, 'chains': _chains(candidates, ids, names),
        'historical_attention': historical_attention,
        'timeline': _timeline(dataset, analysis, ids, candidates),
            'environment': {'limitations': limitations, 'kpis': [{'label': label, 'value': f"{dataset.manifest.scope[key]:,}" + unit
                                 if has_data and not connection_failure and dataset.manifest.scope.get(key) is not None else '资料不足',
                                 'detail': '保存的范围'}
                                for key, label, unit in [('hosts', '主机', ' 台'), ('vms', '虚拟机', ' 台'),
                                                         ('clusters', '集群', ' 个'), ('datastores', '数据存储', ' 个')]],
                        'tables': _reviewed(report, analysis) + history_tables + legacy_tables + _saved_trends(report), 'sources': sources},
        'statistics': {'handle': len(current), 'trend': len(trends), 'historical_attention': len(historical_attention), 'levels': levels, 'passed': passed,
                       'not_evaluated': statuses['NOT_EVALUATED'] if analysis else None,
                       'insufficient': statuses['INSUFFICIENT_DATA'] if analysis else None,
                       'errors': statuses['ERROR'] if analysis else None, 'standard_duplicates': standard,
                       'historical_verification': history_counts, 'maintenance': maintenance_counts}}
    from vstacklens.reports.deep_log_periods import log_period_view
    view['log_collection'] = log_period_view(report)
    host_logs = {'vmkernel', 'fdm', 'ha', 'hostd', 'vpxa', 'vobd', 'syslog', 'vmkwarning'}
    view['environment']['sources'] = [source for source in sources if source.get('category') not in host_logs]
    return prepare_view('deep', view)
