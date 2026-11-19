"""Present saved product judgments in the established integrated report sections."""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
import re

from .native_alerts import alarm_identity, native_alert_display, saved_alarm_grades
from .management_scope import scoped_checks, alarm_lifecycle_of
from .risk_summary import LEVELS, product_risk_view
from .customer_text import client_text


DEADLINES = {'P1': '本周内', 'P2': '本月内', 'P3': '下次维护窗口'}
GENERIC_RISK_COPY = {
    '管理或业务能力可能受影响；实际范围需结合该对象核实',
    '按该对象的已保存状态在管理页面复核，处理后重新巡检',
    '结合管理页面核实缺失字段与业务基线',
    '先在管理页面核对该对象和当前状态，此步骤只读，不改变业务',
    '按核实后的变更方案处理；涉及切换或重启时需先安排维护窗口，业务影响待确认',
    '处理后重新执行该项检查，复检为只读，不改变业务',
}
CHECK_GUIDANCE = {
    'nsx.hosts': '核对表中主机的 NSX 部署状态、管理连接、物理上联与已有隧道状态，再对照同期节点告警。',
    'AVI-C5': '核对该后端池 的成员列表、服务端口、关联健康检查及 Controller 返回的失败原因。',
    'AVI-C6': '按表中地址和端口核对成员的启停状态、已有健康检查结果及后端服务监听情况。',
}


def specific_risk_copy(values):
    return list(dict.fromkeys(str(value) for value in values if value and str(value).strip(' 。；') not in GENERIC_RISK_COPY))


def failure_reason(module):
    for check in module.get('checks') or []:
        if check.get('summary') == '不支持 NSX-V。' or check.get('check_id') == 'AVI-LOGIN':
            return check.get('summary') or '接口认证未通过。'
    messages = []
    labels = {'permission': '账号权限不足', 'authentication': '身份认证未通过', 'auth': '身份认证未通过',
              'timeout': '连接或接口读取超时', 'transport': '连接未建立', 'connection': '连接未建立',
              'unsupported': '接口明确不支持本项读取', 'budget': '本次读取数量达到上限，部分信息未取得', 'cancelled': '本次任务已取消'}
    for error in module.get('errors') or []:
        kind = str(error.get('kind') or error.get('type') or '')
        messages.append(labels.get(kind, '目标读取未完成'))
    return '、'.join(dict.fromkeys(messages)) or '请检查目标连接和账号权限后重新巡检'


def table(title, columns, rows, weights=None, **extra):
    return {'title': title, 'columns': columns, 'rows': rows, 'weights': weights or [1] * len(columns), **extra}


def concrete_limits(values):
    """Shorten known legacy policy copy; preserve every specific unknown limit."""
    result = []
    for value in values or []:
        value = str(value).strip()
        if value.startswith('实验能力／待真实业务验收；配置和已有状态不证明'):
            continue
        if value in {'没有客户业务基线，不设置统一资源、冗余数量或路由完整性阈值。', '客户业务基线资料不足'}:
            continue
        if value.startswith('本轮仅 Controller 管理范围'):
            continue
        elif value == '跨站点、WAF/入侵防护、容器网络与全面策略冲突分析未纳入完整专项判断。':
            value = '未覆盖：跨站点、WAF/入侵防护、容器网络、全面策略冲突分析'
        elif value == '离线人工样本；不能作为现场验收。':
            value = '离线人工样本'
        elif value == '仅采集显式选择的租户；其他可见租户未纳入本次检查。':
            value = '本次仅覆盖所选租户'
        if value and value not in result:
            result.append(value)
    generic = {"部分检查内容未取得，具体缺项见本条说明。",
               "部分检查资料未取得，结论仅覆盖已确认的数据。"}
    if len(result) > 1:
        result = [text for text in result if text not in generic]
    return result


def target_presentation(module):
    """Show one useful limitation per target from the captured checks."""
    collection, analysis = module.get('collection_state'), module.get('analysis_state')
    checks = list(scoped_checks(module))
    missing = []
    labels = {'permission_denied': '读取权限不足', 'unsupported': '接口不支持',
              'collection_failed': '读取失败', 'insufficient_data': '资料不足', 'cancelled': '已取消'}
    for check in checks:
        status = check.get('status')
        saved = check.get('risk_assessment') or {}
        if saved.get('state') == 'insufficient' or not saved and status in labels:
            missing.append(client_text(check.get('title') or '检查项') + labels.get(status, '资料不足'))
    if any(check.get('summary') == '不支持 NSX-V。' for check in checks):
        return '不支持 NSX-V', '请选择 NSX Manager。'
    if any(check.get('check_id') == 'AVI-LOGIN' for check in checks):
        return '认证未通过', ''
    if collection in {'completed', 'complete'} and analysis in {'completed', 'complete'}:
        execution = '完成'
    elif collection == 'cancelled' or analysis == 'cancelled':
        execution = '已取消'
    elif collection == 'failed' or analysis == 'failed':
        execution = '失败'
    elif collection == 'partial' or analysis == 'partial':
        execution = '部分完成'
    else:
        execution = {'running': '执行中', 'pending': '等待', 'not_run': '未执行'}.get(collection, '执行状态资料不足')
    label = {'vcenter': 'VC／vSAN', 'nsx': 'NSX', 'avi': 'AVI'}.get(module.get('product'), '产品')
    count = len(missing)
    for check in checks:
        if check.get('check_id') != 'vcenter.legacy_coverage':
            continue
        counts = (check.get('values') or {}).get('rule_result_status_summary') or {}
        if type(counts.get('unavailable')) is int:
            count = counts['unavailable'] + (counts['error'] if type(counts.get('error')) is int else 0)
            if count > 0:
                return execution, f'{count} 项检查资料不足，见 {label} 专项。'
    if count > 1:
        return execution, f'{count} 项检查资料不足，见 {label} 专项。'
    if missing:
        return execution, missing[0].rstrip('。') + '。'
    if module.get('errors') and execution in {'失败', '部分完成'}:
        return execution, failure_reason(module).rstrip('。') + '。'
    limits = concrete_limits(module.get('limitations'))
    sentence = '，'.join(re.split(r'[。；;！？]', limit, maxsplit=1)[0] for limit in limits)
    return execution, sentence + '。' if sentence else ''


def target_table(targets):
    has_limits = any(target.get('limits') for target in targets)
    rows = [[target['product_name'] + ' ' + target['name'] + '\n' + target['address'], target['execution'],
             *([target['limits']] if has_limits else [])] for target in targets]
    return table('本次选定目标与检查范围', ['产品与目标', '执行状态', *(['检查限制'] if has_limits else [])],
                 rows, [3, 2, 4] if has_limits else [3, 2])


def overall_summary(report):
    """Each vCenter retains its original caliber; products add saved judgments."""
    from vstacklens.reports.customer_caliber import ensure_report
    from vstacklens.reports.report_model import ReportData

    risk = product_risk_view(report.product_modules)
    counts = Counter(risk['counts'])
    affected, standard = risk['affected_total'], []
    for entry in report.integration_summary.get('legacy_assessments', []):
        original = ReportData.model_validate(entry['report'])
        caliber = ensure_report(original)
        standard.append({'target_id': entry['target_id'], 'counts': caliber['counts'], 'health': caliber['health'],
                         'problem_count': caliber['problem_count'], 'affected_total': caliber['affected_total'],
                         'categories': caliber['categories']})
        counts.update(caliber['counts'])
        affected += caliber['affected_total']
    limits = risk['checks'].get('insufficient', 0) + risk['checks'].get('legacy', 0)
    limited = bool(limits or risk['checks'].get('ungraded') or any(s['health'].get('assessment_limited') for s in standard)
                   or any(m.get('collection_state') in {'failed', 'partial', 'cancelled'} for m in report.product_modules))
    values = {level: counts[level] for level in LEVELS}
    label = '需优先处理' if values['P1'] else '需要处理' if values['P2'] else '建议关注' if values['P3'] else '评估受限' if limited else '已完成范围未发现问题'
    summary = (f"总体结论：{label}。需处理 {sum(values.values())} 类问题，涉及 {affected} 个对象；"
               f"P1 {values['P1']} 类、P2 {values['P2']} 类、P3 {values['P3']} 类。")
    if limits:
        products = '、'.join(dict.fromkeys(module['product'].upper() for module in report.product_modules
                                          if module.get('product') in {'nsx', 'avi'}))
        summary += f'{products} 有 {limits} 条检查资料不足。'
    elif risk['checks'].get('ungraded'):
        summary += '有设备状态需核对，详情见对应专项。'
    elif limited:
        summary += '部分资料不足。'
    return {'counts': values, 'problem_count': sum(values.values()), 'affected_total': affected,
            'health': label, 'limited': limited, 'summary': summary, 'products': risk, 'vcenters': standard}


def _check_fact(check):
    from .reporting import _status_text
    from .check_policy import rows
    cid = check['check_id']
    values = check['values'] if isinstance(check.get('values'), dict) else {}
    nodes = rows(values.get('nodes'))
    if cid in {'nsx.dns', 'nsx.ntp'}:
        key = 'name_servers' if cid == 'nsx.dns' else 'servers'
        servers = list(dict.fromkeys(address for node in nodes if isinstance(node.get(key), list)
                                     for address in node[key] if isinstance(address, str) and address))
        if not servers:
            return ''
        if cid == 'nsx.dns':
            return 'DNS ' + '、'.join(servers)
        synced = sum(node.get('synchronization_confirmed') is True for node in nodes)
        state = '已同步' if synced == len(nodes) else f'{synced} 个节点已确认同步' if synced else '同步状态资料不足'
        return 'NTP 服务器 ' + '、'.join(servers) + '，' + state
    if cid in {'nsx.version', 'AVI-A1'}:
        version = values.get('product_version') or values.get('version')
        return f'版本 {version}' if version else ''
    if cid == 'nsx.cluster' and type(values.get('actual_deployed_count')) is int:
        return f"已读取 {values['actual_deployed_count']} 个 Manager 节点"
    if cid == 'AVI-A2':
        state = (values.get('cluster') or {}).get('state')
        return _status_text(state) if state else ''
    if cid == 'nsx.services' and values.get('services'):
        services = rows(values['services'])
        stopped = sum(str(service.get('runtime_state') or '').casefold() in {'stopped', 'not_running'} for service in services)
        return f'已读取 {len(services)} 项服务' + (f'，{stopped} 项已停止' if stopped else '')
    if cid == 'nsx.interfaces' and values.get('interfaces'):
        return f"已读取 {len(values['interfaces'])} 个管理接口"
    if cid == 'nsx.vcenter' and check.get('status') == 'not_deployed':
        return '未登记 vCenter'
    if cid == 'AVI-C1' and type(values.get('configured_count')) is int:
        return f"已登记 {values['configured_count']} 个 Cloud"
    if cid == 'nsx.certificates' or cid.startswith('AVI-A5:'):
        return '到期日见证书表'
    return ''


MISSING_RESULTS = {
    'nsx.licenses': '缺少授权到期日，请在 NSX 授权页面核对。',
    'AVI-A2:services': '缺少应运行的服务清单，请核对 Controller 的服务配置。',
    'AVI-A3': '缺少设备资源或分区用量，请在 Controller 资源页面核对。',
    'AVI-A6': '缺少本地授权到期日，请在 Controller 授权页面核对。',
    'AVI-A6-LOCAL': '本地授权的到期时间资料不足，请在 Controller 授权页面核对。',
    'AVI-A8': 'DNS、NTP 或日志配置资料不足，请核对 Controller 系统设置。',
}


def _check_result(check, state):
    if state == 'ungraded':
        return check.get('summary') or '请在设备管理页面核对运行状态。'
    if state == 'insufficient' or state == 'legacy':
        if check.get('summary') == '不支持 NSX-V。' or check.get('check_id') == 'AVI-LOGIN':
            return check.get('summary')
        status = check.get('status')
        title = client_text(check.get('title') or '该项检查')
        if status == 'permission_denied':
            return f'{title}读取权限不足，请检查巡检账号授权。'
        if status in {'collection_failed', 'unsupported', 'cancelled'}:
            reason = {'collection_failed': '读取失败', 'unsupported': '接口不支持', 'cancelled': '已取消'}[status]
            return f'{title}{reason}，请核对设备管理页面。'
        if check['check_id'] in {'nsx.backup', 'AVI-A7'}:
            from .backup_guidance import backup_guidance
            product = 'nsx' if check['check_id'] == 'nsx.backup' else 'avi'
            history = backup_guidance(check.get('values') or {}, product)['history']
            return history.rstrip('。') + '，请在备份页面核对。'
        if check['check_id'] == 'AVI-A6' and (check.get('risk_assessment') or {}).get('aggregation') == 'by_phenomenon':
            return '云授权的到期时间资料不足，请在 Controller 授权页面核对。'
        if check['check_id'] in {'nsx.version', 'AVI-A1'}:
            facts = (_check_fact(check), '一般支持截止日期资料不足。')
            return '。'.join(part.rstrip('。') for part in facts if part) + '。'
        if check['check_id'] == 'nsx.ntp':
            return _check_fact(check) or check.get('summary') or '尚无法确认设备时间是否已同步。'
        if check.get('summary') == '当前设备没有提供此项所需的接口，无法完成检查。':
            return check['summary']
        if check['check_id'].startswith('AVI-C2:') and check['check_id'].endswith(':resources'):
            return '未取得 Service Engine 资源使用率，请在 Service Engine 资源页面核对。'
        if check['check_id'].split(':', 1)[0] == 'AVI-C3':
            return '未取得完整备用成员状态，请在 Service Engine 组页面核对备用能力。'
        if check['check_id'] in MISSING_RESULTS:
            return MISSING_RESULTS[check['check_id']]
        if check['check_id'].startswith(('nsx.', 'AVI-')):
            from .customer_text import check_advice
            product = 'nsx' if check['check_id'].startswith('nsx.') else 'avi'
            return f'未取得完整的{title}。' + check_advice(product, check['check_id'])
        return f'{title}资料不足，请在设备管理页面核对。'
    if state == 'passed' and check['check_id'] in {'nsx.backup', 'AVI-A7'}:
        values = check.get('values') or {}
        if values.get('backup_schedule_evaluation'):
            from .backup_guidance import backup_guidance
            return backup_guidance(values, 'nsx' if check['check_id'].startswith('nsx.') else 'avi')['history']
    fact = _check_fact(check)
    if state == 'passed' and not fact and (check.get('risk_assessment') or {}).get('limitations'):
        return '已核对的部分未发现问题。'
    if state == 'not_in_scope':
        return fact or (check.get('risk_assessment') or {}).get('applicability_note') or (
            '未部署' if check.get('status') == 'not_deployed' else '不在本次检查范围')
    return fact or ('正常' if state == 'passed' else '已读取')


def _problem_limits(check):
    if check['check_id'] in {'nsx.backup', 'AVI-A7'}:
        values = check.get('values') or {}
        if values.get('missing_applicable_results') or values.get('history_data_incomplete'):
            return ['最近备份结果资料不足，请在备份页面核对。']
        saved = check.get('risk_assessment') or {}
        return concrete_limits(saved.get('limitations', []))
    saved = check.get('risk_assessment') or {}
    return concrete_limits([*check.get('limitations', []), *saved.get('limitations', [])])


def _new_body(section, module, refs):
    from .model import captured_node_names
    from vstacklens.reports.customer_format import INTERNAL_UUID
    captured_names = captured_node_names(module)
    risk = product_risk_view([module])
    checks = list(scoped_checks(module))
    states = Counter(check.get('risk_assessment', {}).get('state', 'legacy') for check in checks)
    body = section['body']
    visible_total = sum(value for state, value in states.items() if state != 'hidden')
    version = next((c.get('values') or {} for c in checks if c.get('check_id') in {'nsx.version', 'AVI-A1'}), {})
    tenant = version.get('selected_tenant')
    tables = [table('概况与检查范围', ['项目', '本次记录'], [
        ['产品版本', section['version']], ['目标', section['name'] + '\n' + section['address']],
        ['检查时间', section['time']], *([['巡检租户', '默认租户' if tenant in {'admin', 'default'} else tenant]] if tenant else []),
        ['实际范围', '、'.join(dict.fromkeys(client_text(c.get('title') or '检查资料') for c in checks
                                  if c.get('risk_assessment', {}).get('state') != 'hidden'))]], [1, 4]),
        table('检查结果', ['项目', '本次结果'], [
            ['本报告覆盖的检查记录', f'{visible_total} 条'], ['通过', f"{states['passed']} 条"],
            ['有问题的检查记录', f"{states['problem']} 条"],
            ['问题类别 / 涉及对象 / 分级记录', f"{risk['problem_count']} 类 / {risk['affected_total']} 个 / {risk['result_count']} 条"],
            ['资料不足', f"{states['insufficient'] + states['legacy']} 条"],
            *[[label, f'{states[key]} 条'] for key, label in (
                ('display', '仅展示'), ('ungraded', '需核对'), ('native', '设备告警检查'), ('not_in_scope', '未部署或不适用')) if states[key]],
            ['等级统计（类别数）', '；'.join(f"{p} {risk['counts'][p]} 类" for p in LEVELS)]], [2, 3])]
    for category in risk['categories']:
        level = category['priority']
        group_refs, object_rows = [], []
        for obj in category['objects']:
            facts, evidence_refs = [], []
            for fact in obj['facts']:
                facts.append(fact['fact'])
                if fact['check_id'] in {'nsx.backup', 'AVI-A7'}:
                    from .backup_guidance import backup_guidance
                    copy = backup_guidance(fact['source_check'].get('values') or {}, module['product'])
                    if not fact['source_check'].get('values', {}).get('backup_schedule_evaluation'):
                        facts.append(copy['history'])
                for index, check in enumerate(checks):
                    if check['check_id'] == fact['check_id']:
                        evidence_refs.append(refs.get((str(module['target_id']), 'check', index), ''))
            evidence_refs = list(dict.fromkeys(evidence_refs))
            group_refs.extend(evidence_refs)
            shown_name = obj['object_name']
            if INTERNAL_UUID.fullmatch(str(shown_name)):
                shown_name = captured_names.get(str(shown_name)) or section['name']
            object_rows.append([shown_name, obj['level'], '\n'.join(dict.fromkeys(facts)), '、'.join(evidence_refs)])
        advice = specific_risk_copy(obj['recommendation'] for obj in category['objects'])
        if not advice:
            advice = specific_risk_copy(fact['source_check'].get('recommendation')
                                       for obj in category['objects'] for fact in obj['facts'])
        if not advice:
            advice = list(dict.fromkeys(CHECK_GUIDANCE[base] for identifier in category['source_rule_ids']
                                        if (base := identifier.split(':', 1)[0]) in CHECK_GUIDANCE))
        impacts = specific_risk_copy(obj['impact'] for obj in category['objects'])
        steps = specific_risk_copy(step for obj in category['objects'] for step in obj['steps'])
        for obj in category['objects']:
            for fact in obj['facts']:
                if fact['check_id'] in {'nsx.backup', 'AVI-A7'}:
                    from .backup_guidance import backup_guidance
                    copy = backup_guidance(fact['source_check'].get('values') or {}, module['product'])
                    advice = list(dict.fromkeys([*advice, copy['recommendation']]))
                    impacts = list(dict.fromkeys([*impacts, *([copy['impact']] if copy['impact'] else [])]))
                    steps = list(dict.fromkeys([*steps, *copy['steps']]))
        limits = list(dict.fromkeys(line for obj in category['objects'] for fact in obj['facts']
                                    for line in _problem_limits(fact['source_check'])))
        name = f"问题明细 · {level} · {client_text(category['title'])}"
        descriptions = [['处理时限', DEADLINES[level]]]
        descriptions += [[label, value] for label, value in [('影响', '；'.join(impacts)), ('建议', '；'.join(advice)),
                         ('处理步骤与业务影响', '\n'.join(f'{i+1}. {s}' for i, s in enumerate(steps))),
                         ('检查限制', '\n'.join(limits))] if value]
        tables.append(table(name, ['说明', '内容'], descriptions, [1, 4]))
        tables.append(table(name + ' · 对象证据', ['对象', '等级', '判断依据', '资料'], object_rows,
                            [1.8, .5, 3.2, .8], role='graded_objects', evidence_ids=group_refs,
                            object_total=len(object_rows)))
    observed = []
    for index, check in enumerate(checks):
        saved = check.get('risk_assessment') or {}
        state = saved.get('state', 'legacy')
        if state in {'hidden', 'native', 'problem'} or check.get('check_id') == 'AVI-LOGIN':
            continue
        label = {'passed': '通过', 'insufficient': '资料不足', 'legacy': '资料不足',
                 'display': '仅展示', 'ungraded': '需核对', 'not_in_scope': '不适用'}.get(state, '资料不足')
        if check.get('status') == 'not_deployed':
            label = '未部署'
        label = saved.get('applicability_note') or label
        result = _check_result(check, state)
        if state == 'passed' and saved.get('limitations'):
            label = '已读部分通过'
            details = concrete_limits(saved['limitations'])
            result = ' '.join(dict.fromkeys([result, *details]))
        observed.append([check.get('title') or '检查资料', check.get('object_name') or section['name'],
                         label, result,
                         refs.get((str(module['target_id']), 'check', index), '')])
    if observed:
        tables.append(table('其他检查', ['检查项', '对象', '判断', '结果', '资料'], observed,
                            [1.4, 1.2, 1, 3, .8]))
    # Keep the incumbent factual tables and all original records. Common advice
    # and native alerts have dedicated sections instead of duplicate issue rows.
    tables.extend(t for t in body['tables'] if t.get('role') != 'native_alerts' and t['title'] not in {
        '异常与需复核事项', '正常读取摘要', '已清除告警历史'})
    from .reporting import native_alert_table
    tables.append(native_alert_table(module, refs))
    body.update(tables=tables, graded=True, product_risks=risk, empty_business_text='',
                conclusion=f"本产品需处理 {risk['problem_count']} 类问题，涉及 {risk['affected_total']} 个对象；资料不足 {states['insufficient'] + states['legacy']} 条。")
    if module.get('collection_state') == 'failed':
        kinds = {e.get('kind') for e in module.get('errors') or []}
        reason = failure_reason(module)
        opening = '未能读取' if kinds == {'permission'} else '未能完成巡检'
        body['empty_business_text'] = ''
        login_index = next((index for index, check in enumerate(checks) if check.get('check_id') == 'AVI-LOGIN'), None)
        if login_index is not None:
            body['conclusion'] = 'AVI 认证未通过，本次缺少设备数据。'
            login_ref = refs[(str(module['target_id']), 'check', login_index)]
            body['tables'].insert(0, table('本次未完成原因', ['情况与下一步', '资料'], [[reason, login_ref]],
                                          [4, 1], evidence_ids=[login_ref]))
        else:
            body['conclusion'] = reason if reason.endswith('。') else opening + '，以下检查资料不足。' + reason + '。'
            body['tables'].insert(0, table('本次未完成原因', ['情况', '下一步'], [
                [reason, '核对该环境连接及账号授权后重新巡检。']], [3, 2]))



def enrich_product_view(report, view, refs, *, modules=None):
    modules = {m['target_id']: m for m in (report.product_modules if modules is None else modules)}
    if not any('risk_assessment' in c for m in modules.values() for c in m.get('checks', [])) and not any(
            m.get('product') in {'nsx', 'avi'} and m.get('collection_state') == 'failed' for m in modules.values()):
        return view
    overall = overall_summary(report)
    view['overall'] = {k: deepcopy(overall[k]) for k in ('counts', 'problem_count', 'affected_total', 'health', 'limited')}
    view['summary'] = overall['summary']
    from .customer_text import client_text
    priorities = [(category['priority'], category['product'].upper() + ' · ' + client_text(category['title']),
                   category['affected_object_count']) for category in overall['products']['categories']]
    priorities += [(category['priority'], 'vCenter · ' + client_text(category.get('title') or category.get('name')),
                    category.get('affected_object_count')) for original in overall['vcenters'] for category in original['categories']
                   if category.get('priority') in DEADLINES]
    priorities.sort(key=lambda item: (item[0], item[1]))
    view['priority_rows'] = [[level, title, str(count) + ' 个' if count is not None else '资料不足', DEADLINES[level]]
                             for level, title, count in priorities[:5]]
    for section in view['sections']:
        module = modules[section['target_id']]
        if module.get('product') in {'nsx', 'avi'}:
            _new_body(section, module, refs)
    from .customer_text import normalize_view
    return normalize_view(view)
