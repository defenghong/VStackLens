"""Evaluate declared product check policies only when a new check is created.

Reports read these saved judgments; they never apply today's policy to old data.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import date, datetime, timezone
import math


POLICY_VERSION = 'product-risk/4'
BAD = {'DOWN', 'STOPPED', 'FAILED', 'FAILURE', 'ERROR', 'UNSTABLE', 'UNAVAILABLE',
       'DISCONNECTED', 'NOT_CONNECTED', 'NOT_ESTABLISHED', 'DEGRADED', 'OFFLINE', 'UNHEALTHY', 'OPER_DOWN', 'OPER_FAILED', 'NOT_RUNNING', 'SERVICE_DOWN'}
CLUSTER_DOWN = {'CLUSTER_INACTIVE', 'CLUSTER_FAILED', 'CLUSTER_UNREACHABLE', 'CLUSTER_DOWN'}
BGP_DOWN = {'IDLE', 'ACTIVE', 'CONNECT', 'OPEN_SENT', 'OPEN_CONFIRM'}
GOOD = {'UP', 'RUNNING', 'STARTED', 'STABLE', 'SUCCESS', 'SUCCESSFUL', 'CONNECTED',
        'ESTABLISHED', 'NORMAL', 'HEALTHY', 'REALIZED', 'IN_SYNC', 'REGISTERED', 'OPER_UP',
        'CLUSTER_ACTIVE', 'SERVICE_UP', 'CLUSTER_UP', 'CLUSTER_UP_NO_HA', 'CLUSTER_UP_HA_ACTIVE', 'SERVICE_RUNNING'}
ERRORS = {'permission_denied', 'unsupported', 'collection_failed', 'cancelled'}


def rows(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) else None


def stamp(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(value / 1000 if value > 100_000_000_000 else value, timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    try:
        result = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        return result.astimezone(timezone.utc) if result.tzinfo else None
    except (ValueError, TypeError):
        return None


def calendar_date(value):
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value) if len(value) == 10 else None
    except ValueError:
        return None


def disabled(value):
    config = value.get('configuration') if isinstance(value.get('configuration'), dict) else {}
    return (value.get('enabled') is False or config.get('enabled') is False or value.get('pool_enabled') is False
            or str(config.get('enable_state', '')).upper() in {
                'SE_STATE_DISABLED_FOR_PLACEMENT', 'SE_STATE_DISABLED', 'SE_STATE_DISABLED_FORCE',
                'SE_STATE_DISABLED_WITH_SCALEIN', 'SE_STATE_DISABLED_NO_TRAFFIC', 'SE_STATE_DISABLED_FORCE_WITH_MIGRATE'}
            or str(value.get('admin_state', '')).upper() in {'DOWN', 'DISABLED'}
            or value.get('maintenance_mode') is True)


def states(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {'state', 'status', 'runtime_state', 'connection_status', 'link_status', 'admin_status',
                       'mgmt_connection_status', 'host_node_deployment_status', 'mpa_connectivity_status',
                       'lcp_connectivity_status', 'overall_status', 'health', 'consolidated_status'} and isinstance(item, str):
                yield item.upper()
            elif isinstance(item, (dict, list)):
                yield from states(item)
    elif isinstance(value, list):
        for item in value:
            yield from states(item)


class Assessment:
    def __init__(self, check, definition, owner):
        self.check, self.definition, self.owner = check, definition, owner
        self.policy = definition.get('risk_policy') or {}
        self.values = check.get('values') if isinstance(check.get('values'), dict) else {}
        self.now = stamp(check.get('collected_at'))
        self.findings, self.observed, self.missing = [], 0, []

    def add(self, value, level, fact, *, suffix='', advice=None, impact=None, steps=None):
        if disabled(value):
            return
        object_id = str(value.get('object_id') or value.get('uuid') or value.get('id') or value.get('node_id') or value.get('transport_id') or value.get('entity_uuid')
                        or value.get('certificate_id') or value.get('certificate_sha256')
                        or self.check.get('object_id') or self.owner.get('target_id') or '')
        name = str(value.get('object_name') or value.get('display_name') or value.get('name')
                   or value.get('node_id') or value.get('transport_id') or value.get('entity_uuid') or self.check.get('object_name') or self.owner.get('target_name') or '本次目标')
        if suffix:
            name += ' · ' + suffix
        recommendation = advice or self.check.get('recommendation') or '按该对象的已保存状态在管理页面复核，处理后重新巡检。'
        self.findings.append({'object_id': object_id, 'object_name': name, 'level': level,
                              'title': self.check['title'], 'fact': fact, 'evidence': deepcopy(value),
                              'impact': impact or '管理或业务能力可能受影响；实际范围需结合该对象核实。',
                              'recommendation': recommendation,
                              'steps': steps or ['先在管理页面核对该对象和当前状态，此步骤只读，不改变业务。',
                                        '按核实后的变更方案处理；涉及切换或重启时需先安排维护窗口，业务影响待确认。',
                                        '处理后重新执行该项检查，复检为只读，不改变业务。']})

    def runtime(self, values, level):
        for value in rows(values):
            if disabled(value):
                self.observed += 1
                continue
            observed = list(states(value))
            if any(state in GOOD or state in BAD or state.endswith('_DOWN') for state in observed):
                self.observed += 1
            if not observed or any(state not in GOOD | BAD and not state.endswith('_DOWN') for state in observed):
                self.missing.append('部分运行状态未取得，请在对象的运行状态页面核对。')
            if any(state in BAD or state.endswith('_DOWN') for state in observed):
                self.add(value, level, '设备显示运行异常，请核对该对象是否可用。')

    def certificate(self):
        candidates = rows(self.values.get('certificates')) or [self.values]
        for value in candidates:
            valid = value.get('x509_validity') or {}
            meta = value.get('metadata') or {}
            expires = stamp(valid.get('expires_at') or value.get('expires_at') or meta.get('not_after'))
            if expires and self.now:
                days = (expires - self.now).total_seconds() / 86400
                self.observed += 1
                if days <= self.policy['P2_days']:
                    self.add(value, 'P1' if days <= self.policy['P1_days'] else 'P2', f'按当次有效期计算，证书剩余 {math.floor(days)} 天。',
                             advice='核对证书绑定及完整证书链，按产品流程更新，并验证管理端或业务证书。')
            elif value.get('expired') is True or meta.get('expiry_status') == 'SSL_CERTIFICATE_EXPIRED':
                self.observed += 1
                self.add(value, 'P1', '设备显示证书已过期。')
            else:
                self.missing.append('未取得证书有效期，请在证书页面核对到期日期。')

    def resources(self):
        from .model import captured_node_names
        names = captured_node_names(self.owner)
        for node in rows(self.values.get('nodes')):
            name = names.get(str(node.get('node_id'))) or node.get('display_name') or node.get('name')
            name = name or self.check.get('object_name') or self.owner.get('target_name') or '管理设备'
            node = {**node, 'object_name': name}
            cpu = number(node.get('cpu_usage_percent'))
            if cpu is not None and 0 <= cpu <= 100:
                self.resource_percent(node, cpu, '设备 CPU 使用率')
            else:
                self.missing.append('未取得 CPU 使用率，请在节点资源页面核对。')
            used, total = number(node.get('mem_used')), number(node.get('mem_total'))
            if used is not None and total is not None and total > 0 and 0 <= used <= total:
                unit = (node.get('units') or {}).get('memory_disk_filesystems')
                scale = {'bytes': 1024**3, 'kilobytes': 1024**3 / 1000, 'megabytes': 1024**3 / 1000**2}.get(unit)
                quantity = f'（{used / scale:.2f} / {total / scale:.2f} GiB）' if scale else ''
                self.resource_percent(node, used / total * 100, 'Manager 内存使用率', quantity)
            else:
                self.missing.append('未取得完整的内存已用量和总容量，请在节点资源页面核对。')
            disks = rows(node.get('file_systems'))
            if not disks:
                self.missing.append('未取得各磁盘分区用量，请在节点资源页面核对。')
                used, total = number(node.get('disk_space_used')), number(node.get('disk_space_total'))
                if used is not None and total is not None and total > 0 and 0 <= used <= total:
                    self.resource_percent(node, used / total * 100, '内部磁盘使用率', disk=True)
            for disk in disks:
                used, total = number(disk.get('used')), number(disk.get('total'))
                if used is None or total is None or total <= 0 or not 0 <= used <= total:
                    self.missing.append('未取得分区已用量或总容量，请在磁盘分区页面核对。')
                    continue
                self.resource_percent({**node, 'partition': disk}, used / total * 100,
                                      f"分区 {disk.get('mount') or disk.get('file_system') or '名称资料不足'} 使用率", disk=True)
        names_by_metric = {'controller_stats.avg_cpu_usage': ('Controller CPU 使用率', False),
                           'controller_stats.avg_mem_usage': ('Controller 内存使用率', False),
                           'controller_stats.avg_disk_usage': ('Controller 磁盘使用率', True)}
        found_metrics = set()
        for metric in rows(self.values.get('metrics')):
            identifier = metric.get('metric_id')
            if identifier not in names_by_metric or metric.get('unit') != 'PERCENT':
                continue
            samples = [(stamp(sample.get('timestamp')), number(sample.get('value')))
                       for sample in rows(metric.get('samples'))]
            samples = [(time, value) for time, value in samples if time and value is not None
                       and 0 <= value <= 100 and self.now and time <= self.now]
            if not samples:
                continue
            moment, percent = max(samples, key=lambda sample: sample[0])
            found_metrics.add(identifier)
            label, disk = names_by_metric[identifier]
            self.resource_percent({**metric, 'sampled_at': moment.isoformat()}, percent, label, disk=disk)
        if 'metrics' in self.values:
            for identifier, (label, _) in names_by_metric.items():
                if identifier not in found_metrics:
                    self.missing.append(f'未取得{label}，请在节点资源页面核对。')
            if self.values.get('partitions') is None:
                self.missing.append('未取得各磁盘分区用量，请在节点资源页面核对。')

    def resource_percent(self, value, percent, label, quantity='', *, disk=False):
        self.observed += 1
        warning, critical = (80, 90) if disk else (85, 90)
        if percent >= warning:
            level = ('P2' if disk else 'P1') if percent >= critical else ('P3' if disk else 'P2')
            self.add({**value, 'used_percent': percent}, level, f'{label} {percent:.1f}%{quantity}。')

    def license(self):
        candidates = rows(self.values.get('licenses'))
        for row in rows(self.values.get('native_status')):
            native = row.get('saas_status') or {}
            if native.get('enabled') is True:
                candidates.append(native)
        if not candidates:
            self.missing.append('未取得许可记录，请在许可页面核对。')
        for value in candidates:
            expiry = next((value[key] for key in ('expiry', 'expires_at', 'expiration_time', 'expiration_date')
                           if value.get(key) is not None), None)
            if number(expiry) is not None and expiry <= 0:
                expiry = None
            expires, expiry_day = stamp(expiry), calendar_date(expiry)
            days = ((expires - self.now).total_seconds() / 86400 if expires else
                    (expiry_day - self.now.date()).days if expiry_day else None) if self.now else None
            expired = value.get('is_expired', value.get('expired'))
            trial = (value.get('is_eval') is True or
                     any(str(value.get(key, '')).upper() in {'EVALUATION', 'EVAL', 'TRIAL'}
                         for key in ('license_type', 'license_name', 'description')))
            # An explicitly unassigned or expired licence is still actionable if
            # an independent date or another licence record is unavailable.
            if value.get('assigned') is False:
                self.add(value, 'P1', '设备明确报告许可未分配。')
            elif expired is True or (days is not None and days < 0) or (expires and days == 0):
                self.add(value, 'P1', '许可已过期。')
            elif trial:
                self.add(value, 'P2', '设备使用评估许可。')
            elif days is not None and days <= 30:
                self.add(value, 'P2', f'许可剩余 {math.floor(days)} 天。')
            if days is None and expired is not True and value.get('assigned') is not False:
                self.missing.append('许可到期时间未取得，请在许可页面核对。')
            else:
                self.observed += 1

    def lifecycle(self):
        support = self.values.get('general_support') or {}
        end = calendar_date(support.get('end_date')) if support.get('source') else None
        if not end or not self.now:
            self.missing.append('未取得当前版本的一般支持截止日期，请在产品生命周期页面核对。')
            return
        self.observed += 1
        days = (end - self.now.date()).days
        if days < 0:
            self.add(self.values, 'P2', f'一般支持已于 {end.isoformat()} 结束。')
        elif days <= 365:
            self.add(self.values, 'P3', f'一般支持剩余 {days} 天，于 {end.isoformat()} 结束。')

    def alarms(self):
        from .management_scope import alarm_lifecycle_of
        from .native_alerts import alarm_identity, native_alert_display

        alerts = rows(self.values.get('native_alerts', self.owner.get('native_alerts')))
        product = self.owner.get('product')
        if not alerts and self.check.get('status') == 'normal':
            self.observed += 1
        for alert in alerts:
            lifecycle = alarm_lifecycle_of(product, alert)
            if lifecycle != 'active':
                if lifecycle != 'cleared':
                    self.missing.append('部分告警的当前状态未取得，请在告警页面核对。')
                continue
            severity = str(alert.get('severity') or alert.get('level') or '').upper().removeprefix('ALERT_')
            level = {'CRITICAL': 'P2', 'HIGH': 'P2', 'RED': 'P2',
                     'MEDIUM': 'P3', 'LOW': 'P3', 'WARNING': 'P3', 'YELLOW': 'P3'}.get(severity)
            if level is None and severity not in {'INFO', 'INFORMATIONAL'}:
                self.missing.append('部分告警的设备级别未取得，请在告警页面核对。')
                continue
            self.observed += 1
            if level:
                display = native_alert_display(self.owner, alert)
                self.add({**alert, 'object_id': alarm_identity(alert), 'object_name': display['object']},
                         level, f"{display['type']}仍待解决。")

    def backup(self):
        from .backup_schedule import avi_plan, nsx_plan
        value = self.values
        enabled = value.get('backup_enabled', value.get('automatic_backup_enabled'))
        absence_verified = type(value.get('backup_enabled')) is bool or value.get('backup_configuration_verified') is True
        if absence_verified:
            self.observed += 1
        else:
            self.missing.append('未取得自动备份是否启用，请在备份计划页面核对。')
        if absence_verified and (enabled is False or value.get('configuration') == [] or value.get('schedule_present') is False):
            from .backup_guidance import backup_guidance
            copy = backup_guidance(value, self.owner.get('product'))
            self.add(value, 'P3', '未配置自动备份。', advice=copy['recommendation'],
                     impact=copy['impact'], steps=copy['steps'])
        if str(value.get('native_overall_backup_status', '')).upper() == 'FAILED':
            self.add(value, 'P2', '设备报告最近备份失败。')

        evaluations = []
        value['backup_schedule_evaluation'] = evaluations

        def parse_plan(schedule):
            try:
                plan = (avi_plan(schedule) if self.owner.get('product') == 'avi'
                        else nsx_plan(schedule, value.get('schedule_timezone')))
                self.observed += 1
                if plan.note:
                    self.missing.append(plan.note)
                return plan
            except (ValueError, OverflowError) as error:
                self.missing.append(str(error))
                return None

        def grade_last(success, ended, label, plan, evidence):
            valid_result = type(success) is bool and ended and self.now and ended <= self.now
            if valid_result:
                self.observed += 1
                if success is False:
                    self.add(evidence, 'P2', f'{label}最近一次已记录备份失败。')
            else:
                self.missing.append(f'{label}最近一次任务的成功或失败结果未取得，请在备份页面核对。')
            if not plan:
                return
            if not self.now:
                self.missing.append('本次检查时间无法确认，请核对设备时间后重新巡检。')
                return
            try:
                result = plan.evaluate(self.now, ended if valid_result and success else None)
                description = plan.describe(result, self.now, label)
            except (ValueError, OverflowError):
                self.missing.append(f'{label}计划时间未能确认，请在备份计划页面核对。')
                return
            result.update(description=description, component=label)
            evaluations.append(result)
            if valid_result and success and enabled is True and result['overdue']:
                self.add({**evidence, 'schedule_evaluation': result}, 'P2', description)

        complete = value.get('backup_history_complete') is True or value.get('history_data_incomplete') is False
        applicability = value.get('component_applicability')
        if isinstance(applicability, dict):
            plan = parse_plan(value.get('schedule') or {})
            labels = {'cluster_backup_statuses': '管理集群备份', 'node_backup_statuses': '节点备份',
                      'inventory_backup_statuses': '清单备份'}
            component_complete = value.get('component_history_complete') or {}
            confirmed = False
            for key, item in applicability.items():
                if item.get('state') == 'applicable':
                    confirmed = True
                    latest = (value.get('latest_by_component') or {}).get(key) or {}
                    result_complete = component_complete.get(key, complete)
                    grade_last(latest.get('success') if result_complete else None,
                               stamp(latest.get('end_time')), labels.get(key, '适用备份'), plan, value)
                elif item.get('state') != 'not_applicable':
                    self.missing.append('部分备份内容是否需要执行及其最近任务结果尚待在备份页面核对。')
            if not confirmed:
                self.missing.append('未取得当前部署所需的备份结果，请在备份页面核对。')
            return

        def recent_result(schedule_id=None, single=True):
            def matching(result):
                if not isinstance(result, dict):
                    return result if single else None
                reference = result.get('scheduler') or {}
                identity = reference.get('uuid') if isinstance(reference, dict) else None
                if schedule_id and (identity != schedule_id if identity else not single):
                    return None
                return result
            success = matching(value.get('latest_success') or value.get('last_success'))
            failure = matching(value.get('latest_failure') or value.get('last_failure'))
            success_at = stamp(success.get('end_time') or success.get('timestamp')) if isinstance(success, dict) else stamp(success)
            failure_at = stamp(failure.get('end_time') or failure.get('timestamp')) if isinstance(failure, dict) else stamp(failure)
            if not complete or not (success_at or failure_at):
                return None, None
            success_is_latest = bool(success_at and (not failure_at or success_at > failure_at))
            return success_is_latest, success_at if success_is_latest else failure_at

        if self.owner.get('product') == 'avi':
            schedules = rows(value.get('backup_schedules'))
            active = [schedule for schedule in schedules if schedule.get('enabled') is True]
            for schedule in active:
                plan = parse_plan(schedule)
                success, ended = recent_result(schedule.get('uuid'), len(active) == 1)
                evidence = {**schedule, 'backup_configuration': value.get('configuration')}
                grade_last(success, ended, '自动备份', plan, evidence)
            if not active:
                self.missing.append('未取得已启用的自动备份计划，请在备份计划页面核对。')
                success, ended = recent_result()
                grade_last(success, ended, '备份', None, value)
        else:
            plan = parse_plan(value.get('schedule') or {})
            success, ended = recent_result()
            grade_last(success, ended, '备份', plan, value)

    def configuration(self, mode):
        keys = {'dns': ('name_servers',), 'ntp': ('servers',), 'syslog': ('exporters',),
                'operations': ('dns_servers', 'ntp_servers')}[mode]
        candidates = rows(self.values.get('configuration' if mode == 'operations' else 'nodes'))
        labels = {'name_servers': 'DNS 服务器', 'dns_servers': 'DNS 服务器',
                  'servers': 'NTP 服务器', 'ntp_servers': 'NTP 服务器', 'exporters': '远程日志目标'}
        for value in candidates:
            for name in keys:
                if value.get(name + '_present') is True and isinstance(value.get(name), list):
                    self.observed += 1
                    if not value[name]:
                        self.add(value, 'P3', f'未配置 {labels[name]}。')
                else:
                    self.missing.append(f'{labels[name]}设置未取得，请在系统设置页面核对。')
            if mode in {'ntp', 'operations'}:
                self.ntp_runtime(value)
        if mode == 'operations':
            if self.values.get('alert_syslog_configuration_verified') is True:
                logs = rows(self.values.get('alert_syslog_configuration'))
                if not logs or all(row.get('servers_present') is True for row in logs):
                    self.observed += 1
                    if not any(row.get('servers') for row in logs):
                        self.add(self.values, 'P3', '未配置远程告警日志目标。')
                else:
                    self.missing.append('未取得远程告警日志接收地址，请在远程日志页面核对。')
            else:
                self.missing.append('未取得远程告警日志设置，请在远程日志页面核对。')

    def ntp_runtime(self, value):
        status = str((value.get('status') or {}).get('runtime_state') or '').upper()
        if status in {'STOPPED', 'NOT_RUNNING', 'DOWN', 'FAILED'}:
            self.add(value, 'P3', 'NTP 服务未运行。')
        elif status in {'RUNNING', 'STARTED', 'UP'}:
            self.observed += 1
        offset = number(value.get('offset_seconds'))
        if offset is not None:
            self.observed += 1
            if abs(offset) >= 5:
                self.add(value, 'P2' if abs(offset) >= 60 else 'P3', f'时间偏差 {abs(offset):g} 秒。')
        elif value.get('synchronization_confirmed') is not True:
            self.missing.append('未取得设备时间偏差，请在时间同步页面核对。')

    def cluster(self):
        value = self.values
        nodes = rows(value.get('nodes'))
        is_nsx = self.owner.get('product') == 'nsx'
        count = value.get('actual_deployed_count' if is_nsx else 'nodes_count')
        count_verified = type(count) is int and count > 0 and (
            value.get('manager_membership_complete') is True if is_nsx else True)
        known = {}
        for node in nodes:
            identity = node.get('id') or node.get('uuid') or node.get('node_uuid')
            if not identity:
                continue
            if is_nsx:
                runtime = (node.get('runtime') or {}).get('mgmt_cluster_status') or {}
                state = str(runtime.get('mgmt_cluster_status') or runtime.get('status') or '').upper()
            else:
                state = str(node.get('state') or '').upper()
            known.setdefault(identity, []).append((node, state))
        good = GOOD | {'ACTIVE'}
        bad = (BAD - {'DEGRADED'}) | CLUSTER_DOWN
        failed = [samples[0][0] for samples in known.values() if all(state in bad for _, state in samples)]
        if count_verified and len(known) <= count and len(failed) >= (count + 1) // 2:
            self.add({**value, 'failed_manager_count': len(failed)}, 'P1', f'{count} 个管理成员中有 {len(failed)} 个不可用，集群失去多数。')
        else:
            for node in failed:
                self.add(node, 'P2', '管理集群成员不可用。')
        self.observed += sum(any(state in good | bad for _, state in samples) for samples in known.values())
        if not (count_verified and len(known) == count and
                all(all(state in good | bad for _, state in samples) for samples in known.values())):
            self.missing.append('部分管理节点状态未取得，请在管理集群页面核对节点是否在线。')

    def grouped_availability(self, value, states, label, *, coverage, good=GOOD, bad=BAD):
        down = sum(state in bad for state in states)
        complete = coverage and bool(states) and all(state in good | bad for state in states)
        if down:
            self.add(value, 'P1' if complete and down == len(states) else 'P2',
                     f'{label}中确认有 {down} 项不可用。' if not complete else
                     f'{label}共 {len(states)} 项，其中 {down} 项不可用。')
        if any(state in good | bad for state in states) or coverage and not states:
            self.observed += 1
        if not complete and (states or not coverage):
            self.missing.append(f'{label}的部分连接或成员状态未取得，请在对应列表中核对。')

    def edge(self):
        nodes = rows(self.values.get('nodes'))
        disabled_ids = {node.get('id') for node in nodes if disabled(node) and node.get('id')}
        covered = set()
        for cluster in rows(self.values.get('clusters')):
            members = rows(cluster.get('member_status'))
            configured = rows(cluster.get('members'))
            expected = [row.get('transport_node_id') for row in configured if row.get('transport_node_id') not in disabled_ids]
            observed = [row.get('transport_node_id') for row in members if row.get('transport_node_id') not in disabled_ids]
            if configured and not expected:
                continue
            comparable = set(expected) - {None, ''}
            states_by_member = {}
            for row in members:
                identity = row.get('transport_node_id')
                if identity in comparable:
                    state = str(row.get('status') or row.get('node_status') or '').upper()
                    states_by_member.setdefault(identity, []).append(state)
            states = [next(iter(set(group))) if len(set(group)) == 1 else '' for group in states_by_member.values()]
            complete = bool(expected) and all(expected) and len(set(expected)) == len(expected) and (
                len(set(observed)) == len(observed) and set(expected) == set(observed))
            self.grouped_availability(cluster, states, 'Edge 集群成员', coverage=complete, good=GOOD | {'ACTIVE', 'STANDBY'}, bad=BAD - {'DEGRADED'})
            covered.update(states_by_member)
        self.runtime([node for node in nodes if node.get('id') not in covered], 'P2')

    def gateways(self):
        for gateway in rows(self.values.get('gateways')):
            if gateway.get('standby_available') is False:
                self.add(gateway, 'P3', '当次网关高可用配置明确没有备用成员。')
            if gateway.get('tier') not in (None, 't0'):
                continue
            coverage = gateway.get('locales_complete') is True
            states = []
            for locale in rows(gateway.get('locales')):
                configured = rows(locale.get('bgp_neighbors'))
                active = {peer.get('neighbor_address') for peer in configured if not disabled(peer)}
                disabled_peers = {peer.get('neighbor_address') for peer in configured if disabled(peer)} - active
                observed = [peer for peer in rows(locale.get('bgp_status'))
                            if peer.get('neighbor_address') not in disabled_peers]
                states.extend(str(peer.get('connection_status') or '').upper() for peer in observed)
                addresses = {peer.get('neighbor_address') for peer in observed}
                coverage &= (locale.get('bgp_coverage_complete') is True and None not in active and
                             active <= addresses and (not observed or None not in addresses))
            self.grouped_availability(gateway, states, 'BGP 邻居会话', coverage=coverage, bad=(BAD - {'DEGRADED'}) | BGP_DOWN)

    def evaluate(self, mode, level):
        value = self.values
        if mode in {'certificate', 'resources', 'license', 'backup', 'lifecycle', 'alarms', 'cluster', 'edge', 'gateways'}:
            getattr(self, mode)()
        elif mode in {'dns', 'ntp', 'syslog', 'operations'}:
            self.configuration(mode)
        elif mode == 'services':
            services = [r for r in rows(value.get('services'))
                        if r.get('role_applicability') in {'confirmed_manager_appliance', 'confirmed_controller_role_on_same_record'}
                        or r.get('critical') is True]
            for service in services:
                runtime = str(service.get('runtime_state') or service.get('state') or '').upper()
                if service.get('start_on_boot') is not False and runtime in BAD - {'DEGRADED', 'UNHEALTHY'}:
                    self.add(service, level, '应运行的管理服务未运行。')
                elif runtime in GOOD:
                    self.observed += 1
                else:
                    self.missing.append('部分应运行的管理服务状态未取得，请在管理服务页面核对。')
            if not services or value.get('unobserved_expected_services') or len(services) != len(rows(value.get('services'))):
                self.missing.append('部分管理服务是否需要启用及其运行情况尚待在管理服务页面核对。')
        elif mode == 'interfaces':
            self.runtime([r for r in rows(value.get('interfaces')) if str(r.get('admin_status', '')).upper() not in {'DOWN', 'DISABLED'}], level)
        elif mode == 'hosts':
            modules = {}
            for host in rows(value.get('host_transport_nodes')):
                for module in rows(host.get('software_modules')):
                    if module.get('module_name') and module.get('module_version'):
                        modules.setdefault(module['module_name'], set()).add(module['module_version'])
                        self.observed += 1
                    else:
                        self.missing.append('部分接入节点的组件名称或版本未取得，请在传输节点页面核对。')
            drift = {name for name, versions in modules.items() if len(versions) > 1}
            for host in rows(value.get('host_transport_nodes')):
                if any(module.get('module_name') in drift for module in rows(host.get('software_modules'))):
                    self.add(host, 'P3', '部分主机上的同名 NSX 组件版本不一致，请核对升级或维护记录。')
        elif mode == 'tunnels':
            for node in rows(value.get('transport_nodes')):
                if disabled(node):
                    continue
                tunnel_states = [str(tunnel.get('status') or '').upper() for tunnel in rows(node.get('tunnels'))]
                self.grouped_availability(node, tunnel_states, '传输节点隧道',
                                          coverage=node.get('tunnel_inventory_complete') is True, bad=BAD - {'DEGRADED'})
        elif mode == 'segments':
            self.runtime([{**{k: row.get(k) for k in ('id', 'name', 'display_name', 'admin_state')},
                           'realization': row.get('realization')} for row in rows(value.get('segments'))], level)
        elif mode == 'security':
            for policy in rows(value.get('policies')):
                for rule in rows(policy.get('rules')):
                    self.observed += 1
                    if rule.get('manual_review') is True and rule.get('disabled') is not True:
                        self.add(rule, 'P3', '存在任意到任意的宽泛放行规则，需人工复核业务必要性；不能据此断言误配置。')
        elif mode == 'pool':
            counts = value.get('native_counts') or {}
            enabled, up = number(counts.get('num_servers_enabled')), number(counts.get('num_servers_up'))
            if enabled is not None and up is not None and enabled > 0 and 0 <= up <= enabled:
                self.observed += 1
                if up < enabled:
                    self.add(value, 'P1' if up == 0 else 'P2', f'启用成员 {enabled:g} 个，健康成员 {up:g} 个。')
            else:
                self.missing.append('未取得后端池的完整成员数和健康成员数，请在后端池页面核对。')
            if value.get('health_monitor_binding_observed') is True:
                self.observed += 1
                if value.get('health_monitors') == [] and not disabled(value):
                    self.add(value, 'P3', '该后端池明确没有配置健康检查。')
        elif mode == 'virtual_service':
            percent = number(value.get('percent_ses_up'))
            if any(state in {'OPER_DOWN', 'DOWN', 'OPER_FAILED', 'FAILED', 'DISCONNECTED'} for state in states(value)):
                self.add(value, level, '设备报告虚拟服务不可用。')
            elif percent is not None and 0 < percent < 100:
                self.observed += 1
                self.add(value, 'P2', f'承载此虚拟服务的 Service Engine 可用比例为 {percent:g}%，部分承载异常。')
            else:
                self.runtime([value], level)
        elif mode == 'tls':
            for profile in rows(value.get('profiles')):
                versions = {str(v.get('type') or '') for v in rows(profile.get('accepted_versions'))}
                if not versions or '' in versions:
                    self.missing.append('部分加密协议版本未取得，请在加密协议设置中核对。')
                if versions - {''}:
                    self.observed += 1
                if versions & {'SSL_VERSION_TLS1', 'SSL_VERSION_TLS1_1', 'TLS1.0', 'TLS1.1'}:
                    self.add(profile, 'P3', '业务引用的 TLS 配置仍允许 TLS 1.0 或 TLS 1.1，需核对客户端兼容需求。')
        elif mode == 'backend':
            if value.get('pool_availability_graded') is not True:
                self.runtime(value.get('observed_runtime'), level)
            else:
                self.observed += 1
        elif mode == 'runtime':
            self.runtime(value.get('registrations') if 'registrations' in value else [value], level)


def assess_check(check, definition, owner):
    """Attach an immutable, evidence-backed decision next to the new observation."""
    policy = deepcopy(definition.get('risk_policy') or {'mode': 'display'})
    assessment = Assessment(check, definition, owner)
    mode = policy['mode']
    applicable = check.get('status') not in {'not_deployed', 'not_applicable'} and not disabled(assessment.values)
    if mode not in {'display', 'hidden', 'native', 'ungraded'} and applicable and (
        check.get('status') not in ERRORS or bool(assessment.values) and check.get('status') != 'cancelled'
    ):
        assessment.evaluate(mode, policy.get('level', 'P3'))
    findings = assessment.findings
    # Combine same-grade facts for one object while retaining distinct grades.
    unique = {}
    for item in findings:
        key = (item['object_id'] or item['object_name'], item['level'])
        if key not in unique:
            unique[key] = item
        else:
            old = unique[key]
            old['related_observations'] = [*old.get('related_observations', [deepcopy(old['evidence'])]), deepcopy(item['evidence'])]
            old['fact'] = '；'.join(dict.fromkeys([old['fact'], item['fact']]))
    if check.get('completeness') != 'complete' and assessment.observed:
        assessment.missing.append('部分检查内容未取得，具体缺项见本条说明。')
    unreadable = check.get('status') in ERRORS | {'insufficient_data'}
    state = ('hidden' if mode == 'hidden' else 'problem' if unique
             else 'insufficient' if unreadable and mode in {'native', 'display', 'ungraded'}
             else 'ungraded' if mode == 'ungraded' and check.get('status') in {'abnormal', 'attention'}
             else 'not_in_scope' if mode == 'ungraded' and check.get('status') in {'not_deployed', 'not_applicable'}
             else 'display' if mode == 'ungraded'
             else 'insufficient' if mode == 'native' and check.get('completeness') != 'complete'
             else 'native' if mode == 'native' else 'display' if mode == 'display'
             else 'not_in_scope' if check.get('status') in {'not_deployed', 'not_applicable'}
             or disabled(assessment.values) else 'passed' if assessment.observed else 'insufficient')
    empty_gateways = (mode == 'gateways' and assessment.values.get('gateways') == []
                      and assessment.values.get('gateway_inventory_complete') is True
                      and check.get('completeness') == 'complete' and not check.get('errors')
                      and check.get('status') not in ERRORS | {'insufficient_data'})
    if mode == 'gateways' and not unique and assessment.values.get('gateways') == []:
        state = 'not_in_scope' if empty_gateways else 'insufficient'
    check['risk_assessment'] = {'version': POLICY_VERSION, 'evaluated_at': check.get('collected_at'),
                              'policy': policy, 'state': state, 'findings': list(unique.values()),
                              'aggregation': 'by_phenomenon', 'observed_count': assessment.observed + len(findings),
                              'limitations': list(dict.fromkeys(assessment.missing)), 'source_check_id': check['check_id']}
    if empty_gateways:
        check['risk_assessment']['applicability_note'] = '不涉及（未部署网关）'
    return check
