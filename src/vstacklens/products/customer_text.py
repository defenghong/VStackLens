"""Chinese presentation of product observations; raw evidence is never altered."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime
import re
from zoneinfo import ZoneInfo

from vstacklens.reports.customer_format import INTERNAL_UUID


ISO = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})')
METRIC_NAMES = {
    "controller_stats.avg_cpu_usage": "Controller CPU 使用率",
    "controller_stats.avg_mem_usage": "Controller 内存使用率",
    "controller_stats.avg_disk_usage": "Controller 磁盘使用率",
    "se_stats.avg_cpu_usage": "Service Engine CPU 使用率",
    "se_stats.avg_mem_usage": "Service Engine 内存使用率",
    "se_stats.avg_disk1_usage": "Service Engine 磁盘使用率",
    "l4_client.max_open_conns": "当前连接数",
    "l4_client.avg_bandwidth": "业务吞吐率",
    "l7_server.avg_application_response_time": "应用响应时间",
    "l7_client.avg_error_responses": "错误响应速率",
}
NAMES = {
    'CLUSTER_UP_NO_HA': '集群可用（当前无高可用）', 'CLUSTER_UP_HA_ACTIVE': '集群及高可用正常',
    'CLUSTER_ACTIVE': '已激活', 'CLUSTER_UP': '集群可用', 'CLUSTER_DOWN': '集群停止',
    'CLUSTER_FAILED': '集群异常', 'CLUSTER_UNREACHABLE': '集群不可达', 'CLUSTER_INACTIVE': '集群未激活',
    'OPER_UP': '运行中', 'OPER_DOWN': '运行异常', 'OPER_DISABLED': '手动停用',
    'SSL_CERTIFICATE_GOOD': '原生证书状态正常', 'SSL_CERTIFICATE_EXPIRED': '证书过期',
    'SSL_CERTIFICATE_EXPIRY_WARNING': '原生到期提醒', 'SSL_CERTIFICATE_PENDING': '证书生成待完成',
    'ALERT_STATE_ON': '待解决', 'ALERT_STATE_OFF': '已清除',
    'ALERT_STATE_THROTTLED': '已限流，待解决', 'ALERT_STATE_DISMISSED': '已关闭提醒，恢复待确认',
    'SUPPRESSED': '已屏蔽，待解决', 'NOT_CONNECTED': '未连接',
    'NOT_ESTABLISHED': '未建立', 'IN_PROGRESS': '进行中', 'IN_SYNC': '同步', 'OUT_OF_SYNC': '未同步',
    'DISCONNECTED': '已断开', 'CONNECTED': '已连接', 'ESTABLISHED': '已建立', 'UNAVAILABLE': '资料不足',
    'UNHEALTHY': '健康异常', 'HEALTHY': '健康', 'UNSTABLE': '不稳定', 'STABLE': '稳定',
    'STOPPED': '已停止', 'RUNNING': '运行中', 'STARTED': '已启动', 'SERVICE_UP': '服务运行中',
    'DEGRADED': '能力受损', 'UNKNOWN': '资料不足', 'UP': '运行中', 'DOWN': '停止',
    'FAILURE': '失败', 'FAILED': '失败', 'ERROR': '异常', 'SUCCESSFUL': '成功', 'SUCCESS': '成功',
    'ENABLED': '启用', 'DISABLED': '停用', 'CRITICAL': '严重', 'HIGH': '高', 'MEDIUM': '中',
    'LOW': '低', 'WARNING': '警告', 'INFO': '提示', 'OPEN': '活动', 'ACKNOWLEDGED': '已确认',
    'RESOLVED': '已清除', 'REALIZED': '已实现', 'NORMAL': '正常',
    'days_until_expire': '原生剩余天数读数', 'not_after': '原生有效期结束', 'not_before': '原生有效期开始',
    'expiry_status': '原生到期状态', 'service_states': '服务状态列表', 'criticality': '关键性',
    'runtime_state': '运行状态', 'native_state_counts': '原生状态分布',
    'successful_checks': '配置的成功次数', 'failed_checks': '配置的失败次数', 'record_index': '资料索引',
    'live_observed': '现场读取', 'live_compared': '现场逐项对照', 'offline_sample': '离线样本',
    'offline_replay': '离线重放', 'unverified': '待验证', 'not_applicable': '不在本次范围',
}


def client_text(value, *, identifier=False):
    text = str('资料不足' if value is None or value == '' else value)
    if identifier:
        return text.strip()
    paths = []

    def protect_path(match):
        paths.append(match[0])
        return f'\ue000{len(paths) - 1}\ue001'

    text = re.sub(r'''(?:[A-Za-z]:[\\/]|/)[^\s；，。<>"']+|\[[^\]\r\n]+\](?:[ \t]+[^\s；，。<>"']+)?''', protect_path, text)
    def local(match):
        try:
            return datetime.fromisoformat(match[0].replace('Z', '+00:00')).astimezone(ZoneInfo('Asia/Shanghai')).strftime('%Y-%m-%d %H:%M')
        except ValueError:
            return '资料不足（原始时间无法解释）'
    text = ISO.sub(local, text)
    for original, readable in METRIC_NAMES.items():
        text = text.replace(original, readable)
    text = INTERNAL_UUID.sub('对象标识见详细资料', text)
    text = re.sub(r'\b[0-9a-fA-F]{32,64}\b', '对象标识见详细资料', text)
    text = text.replace('本次完整已读范围未发现原生告警', '未发现待解决的设备告警')
    text = text.replace('未登记不作为 Manager 故障', '尚未登记 vCenter').replace('未登记不作为Manager故障', '尚未登记 vCenter')
    text = text.replace('未采集', '资料不足').replace('数据不足', '资料不足').replace('不适用', '不在本次范围')
    if not identifier:
        text = re.sub(r'\b(?:NSX|AVI)-[ABC]\d+(?::[^\s；。，]+)?\b|\bVSL-[A-Z0-9-]+|\b[A-Z]+-DEEP-\d+', '该项检查', text)
        text = re.sub(r'^\s*[ABC][1-9](?=\s)', '', text)
    if not identifier:
        for original in sorted(NAMES, key=len, reverse=True):
            text = re.sub(r'(?<![A-Za-z0-9_])' + re.escape(original) + r'(?![A-Za-z0-9_])', NAMES[original], text)
        text = re.sub(r'\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b', '具体项目见详细资料', text)
    from vstacklens.reports.customer_format import sentence_punctuation
    text = sentence_punctuation(text)
    for index, path in enumerate(paths):
        text = text.replace(f'\ue000{index}\ue001', path)
    return text.strip()


def normalize_view(view):
    """Only fields rendered as customer prose are translated, never identifiers."""
    selected = '、'.join(str(s['product_name']) for s in view['sections'] if s.get('product') in {'nsx', 'avi'})

    def clean(value, identifier=False):
        if value in ('未采集', '数据不足', '不适用'):
            identifier = False
        result = client_text(value, identifier=identifier)
        return result.replace('NSX／AVI', selected or '所选产品').replace('NSX、AVI', selected or '所选产品')

    for name in ('title', 'customer', 'site', 'scope', 'generated_at', 'summary', 'deduplication'):
        view[name] = '' if name in {'deduplication', 'site'} and not view[name] else clean(view[name], name in {'title', 'customer', 'site'})
    if view.get('priority_rows'):
        view['priority_rows'] = [[clean(value) for value in row] for row in view['priority_rows']]
    view['limitations'] = [clean(text).replace('正文 E 编号', '表中资料编号') for text in view['limitations']]
    view['navigation'] = [clean(text) for text in view['navigation']]
    for item in view['constraints']:
        for field in ('title', 'text'):
            item[field] = clean(item[field])
    for target in view['targets']:
        for field in ('name', 'address', 'collection', 'analysis', 'delivery', 'limits', 'execution'):
            optional_empty = field in {'delivery', 'limits'} and not target[field]
            target[field] = '' if optional_empty else clean(target[field], field in {'name', 'address'})
    for section in view['sections']:
        for field in ('name', 'address', 'version', 'build', 'time', 'collection', 'analysis', 'delivery'):
            section[field] = clean(section[field], field in {'name', 'address', 'version', 'build'})
        section['limits'] = [clean(text) for text in section['limits']]
        body = section['body']
        labels = {entry['evidence_id']: entry.get('display_ref') for entry in view['evidence_index']}
        refs = {ref: labels[ref] for ref in body['evidence_ids']}
        body['display_refs'] = refs
        for field in ('conclusion', 'empty_business_text'):
            body[field] = clean(body[field]) if body[field] else ''
            for original, replacement in refs.items():
                body[field] = body[field].replace(original, replacement)
        for table in body['tables']:
            table['title'] = clean(table['title'])
            table['columns'] = [clean(c) for c in table['columns']]
            for row in table['rows']:
                for index, value in enumerate(row):
                    optional_empty = table['columns'][index] in {'适用性说明', '检查限制'} and not value
                    identifier = table['columns'][index] == '告警类型' or index == 0 and table['columns'][0] in {'对象', '主机', '证书', '服务'}
                    shown = '' if optional_empty else clean(value, identifier)
                    for original, replacement in refs.items():
                        shown = shown.replace(original, replacement)
                    row[index] = shown
    view['client_contract_version'] = 'integrated-customer/1'
    return view


def visible_contract(view):
    contract = {key: deepcopy(view[key]) for key in ('title', 'customer', 'site', 'scope', 'generated_at', 'summary', 'limitations', 'constraints')}
    contract['sections'] = []
    contract['priority_rows'] = deepcopy(view.get('priority_rows') or [])
    targets = view.get('target_table') or {}
    contract['target_table'] = {'columns': targets.get('columns', []),
                                'rows': [[{'object': row[0]}, *row[1:]] for row in targets.get('rows', [])]}
    for section in view['sections']:
        body = section['body']
        projected = {key: section[key] for key in ('name', 'address', 'version', 'build', 'time', 'limits')}
        projected.update(conclusion=body['conclusion'], scope_text=body['empty_business_text'])
        projected['tables'] = [{'title': table['title'], 'columns': table['columns'],
                                'rows': [[{'object' if table['columns'][index] == '告警类型'
                                          or index == 0 and table['columns'][0] in {'对象', '主机', '证书', '服务'} else 'text': value}
                                          for index, value in enumerate(row)] for row in table['rows']]}
                               for table in body['tables']]
        contract['sections'].append(projected)
    return contract


def audit_customer_view(view, *, html_path=None, pdf_path=None):
    import hashlib
    import json
    from pathlib import Path
    from vstacklens.reports.report_check import audit_view, delivered_counts
    contract = visible_contract(view)
    counts, sources, states, errors = {}, {}, {}, []
    for medium, path in (('html', html_path), ('pdf', pdf_path)):
        counts[medium] = None
        states[medium] = medium.upper() + ' 未生成'
        if path is None or not Path(path).is_file():
            continue
        try:
            counts[medium] = delivered_counts(Path(path), medium)
            sources[medium] = {'file': Path(path).name, 'sha256': hashlib.sha256(Path(path).read_bytes()).hexdigest(),
                               'basis': '实际文件的客户结论文案' if medium == 'html' else '实际文件逐页提取的客户结论'}
            states[medium] = '已从实际文件读取'
        except Exception:
            states[medium] = medium.upper() + ' 计数读取失败'
            errors.append({'code': 'count_unreadable', 'path': medium + '_counts', 'text': states[medium]})
    record = audit_view(contract, html_counts=counts['html'], pdf_counts=counts['pdf'])
    record['issues'].extend(errors)
    record.update(count_sources=sources, html_state=states['html'], pdf_state=states['pdf'],
                  contract_fingerprint=hashlib.sha256(json.dumps(contract, ensure_ascii=False, sort_keys=True).encode('utf-8')).hexdigest())
    return record



_CHECK_AREAS = {
    "nsx.version": ("版本信息", "产品版本、构建号和一般支持截止日期"),
    "nsx.cluster": ("管理集群", "节点在线情况和集群状态"),
    "nsx.services": ("管理服务", "各项服务是否运行，以及停止的服务是否需要启用"),
    "nsx.resources": ("节点资源", "CPU、内存和各磁盘分区用量"),
    "nsx.alarms": ("告警", "具体原因和涉及的节点"),
    "nsx.certificates": ("证书", "管理接口使用的证书及到期日期"),
    "nsx.licenses": ("许可", "许可类型、状态和到期日期"),
    "nsx.backup": ("备份", "自动备份计划和最近一次任务结果"),
    "nsx.dns": ("DNS 设置", "DNS 服务器地址和解析情况"),
    "nsx.ntp": ("时间同步", "时间服务器设置、同步状态和时间偏差"),
    "nsx.syslog": ("远程日志", "日志接收地址及接收端是否收到日志"),
    "nsx.interfaces": ("管理网卡", "地址、最大传输单元和连接状态"),
    "nsx.vcenter": ("计算管理器", "登记的 vCenter 和连接状态"),
    "nsx.hosts": ("传输节点", "主机接入状态及组件版本"),
    "nsx.uplink_tunnels": ("传输节点", "上联连接和各条隧道的状态"),
    "nsx.edge": ("Edge 集群", "节点、成员连接和高可用情况"),
    "nsx.gateways": ("网关", "路由、邻居会话和备用成员"),
    "nsx.segments": ("网络分段", "端口连接和下发情况"),
    "nsx.nat": ("地址转换规则", "启用状态、转换地址及关联对象"),
    "nsx.security": ("安全策略", "规则用途、作用范围和下发情况"),
    "AVI-A1": ("版本信息", "产品版本、构建号和一般支持截止日期"),
    "AVI-A2": ("管理集群", "节点在线情况和集群状态"),
    "AVI-A3": ("节点资源", "CPU、内存和各磁盘分区用量"),
    "AVI-A4": ("告警", "具体原因和涉及的对象"),
    "AVI-A5": ("证书", "管理接口和虚拟服务使用的证书及到期日期"),
    "AVI-A6": ("许可", "云授权状态、容量和到期信息"),
    "AVI-A6-LOCAL": ("许可", "本地许可的类型、状态和到期日期"),
    "AVI-A7": ("备份", "自动备份计划和最近一次任务结果"),
    "AVI-A8": ("系统设置", "DNS、时间同步和远程日志设置"),
    "AVI-C1": ("Cloud", "登记设置和连接状态"),
    "AVI-C2": ("Service Engine", "运行情况和已分配的资源"),
    "AVI-C3": ("Service Engine 组", "成员状态和高可用设置"),
    "AVI-C4": ("虚拟服务", "启用状态、业务入口、承载节点和后端池"),
    "AVI-C5": ("后端池", "成员、服务端口和健康检查结果"),
    "AVI-C6": ("后端服务器", "启停状态、端口及各 Service Engine 的健康检查结果"),
    "AVI-C7": ("健康检查", "检查类型、端口、间隔及超时时间"),
    "AVI-C8": ("证书和加密协议", "证书有效期、域名及协议版本"),
    "AVI-C9": ("业务监控", "连接数、吞吐、响应时间和错误情况"),
}


def check_advice(product, check_id):
    base = str(check_id).split(":", 1)[0]
    if check_id == "AVI-A2:services":
        area, detail = "管理服务", "各项服务是否运行，以及停止的服务是否需要启用"
    else:
        area, detail = _CHECK_AREAS.get(base, ("对应对象", "当前状态及本条未取得的检查内容"))
    component = "NSX Manager" if product == "nsx" else "AVI Controller"
    return f"请在 {component} 的{area}页面核对{detail}。"



def check_basis(product, check_id):
    base = str(check_id).split(":", 1)[0]
    if check_id == "AVI-A2:services":
        return "本项核对各项管理服务是否运行，哪些服务需要启用尚待核对。"
    if base in {"nsx.resources", "AVI-A3"}:
        return "CPU 或内存使用率达到 85% 为 P2、90% 为 P1；磁盘使用率达到 80% 为 P3、90% 为 P2。"
    if base in {"nsx.certificates", "AVI-A5"}:
        return "证书已过期或剩余不超过 30 天为 P1，剩余不超过 90 天为 P2。"
    if base in {"nsx.licenses", "AVI-A6", "AVI-A6-LOCAL"}:
        return "许可未分配或已过期为 P1，评估许可或剩余不超过 30 天为 P2。"
    if base in {"nsx.backup", "AVI-A7"}:
        return "未配置自动备份为 P3，最近任务失败或超过计划及完成余量未见成功结果为 P2。"
    area, detail = _CHECK_AREAS.get(base, ("本项设置", "当前状态和本条未取得的内容"))
    return f"本项核对{detail}，未取得的部分另列。"
