"""Structured desktop adapter for the existing Deep collector/report transaction."""
from __future__ import annotations
from collections import Counter
from dataclasses import dataclass,field
from datetime import datetime,timezone
from pathlib import Path
import json
import sqlite3
import math
import re
from vstacklens.application.logging_config import get_logger
from uuid import uuid4
from vstacklens.application.connection_probe import normalize_vcenter_address,format_connection_diagnostic
from vstacklens.application.desktop_deliveries import write_delivery
from vstacklens.application.report_names import archive_address, read_identity, report_environment, report_name
from vstacklens.deep.connection import VCenterConnectionInfo,EsxiHostConnectionInfo
from vstacklens.deep.interfaces import DeepCollectionPolicy,StandardInventorySnapshot
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector
from vstacklens.deep.redaction import literal_passwords, redact_dataset_credentials
from vstacklens.deep.service import DeepInspectionService
from vstacklens.deep.model_assistant import load_configured_model
from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES


LOGGER = get_logger(__name__)
RESOURCE_STOPS = {'memory_limit_exceeded', 'cpu_limit_exceeded', 'budget_exceeded'}


def _desktop_rss_bytes():
    sample = PyVmomiDeepCollector._resource_snapshot(include_network=False)
    return int(sample['rss_bytes']) if sample.get('status') == 'ok' else None


def _desktop_memory_limit_mb():
    try:
        rss = _desktop_rss_bytes()
    except (AttributeError, OSError, TypeError, ValueError, KeyError):
        rss = None
    if rss is None or rss < 0:
        LOGGER.warning('深度巡检基线内存不可读取，保留原有资源保护上限')
        return 768
    return math.ceil(rss / (1024 * 1024)) + 768


def _resource_stop(entry):
    details = entry.get('failure_details') or {}
    return next((value for value in (entry.get('reason'), entry.get('status'), details.get('reason'))
                 if value in RESOURCE_STOPS), None)


class DeepDesktopCancelled(Exception):pass


@dataclass(slots=True,repr=False)
class DeepDesktopRequest:
    db_path:Path
    environment_id:str
    standard_run_id:str
    connection:VCenterConnectionInfo=field(repr=False)
    report_root:Path
    config_path:Path
    host_connections:list[EsxiHostConnectionInfo]=field(default_factory=list,repr=False)
    log_days:int|None=None
    event_days:int=30
    model_enabled:bool=False
    direct_concurrency:int=8
    vcenter_concurrency:int=4


def read_deep_base(db_path,environment_id):
    """Read-only; valid processed inventory is independent of delivery success."""
    result={'eligible':False,'reason':'请先完成当前环境的标准巡检','hosts':[]}
    if not environment_id or not Path(db_path).is_file():return result
    with sqlite3.connect(Path(db_path).resolve().as_uri()+'?mode=ro',uri=True) as conn:
        conn.row_factory=sqlite3.Row
        env=conn.execute('SELECT v.*,c.customer_name FROM vcenters v JOIN customers c ON c.customer_id=v.customer_id WHERE vcenter_id=?',(environment_id,)).fetchone()
        if not env or env['status']!='active':return result
        task=conn.execute("""SELECT r.*,COALESCE(r.finished_at,r.updated_at,r.created_at) stamp FROM inspection_runs r
            WHERE r.vcenter_id=? AND r.customer_id=?
            AND (r.run_status='success' OR (r.run_status='failed' AND r.current_stage='delivery_failed'))
            AND EXISTS(SELECT 1 FROM inventory_snapshots s WHERE s.run_id=r.run_id AND s.object_count>0)
            AND EXISTS(SELECT 1 FROM rule_results t WHERE t.run_id=r.run_id AND t.result_status IN ('passed','failed'))
            AND NOT EXISTS(SELECT 1 FROM inventory_objects o WHERE o.run_id=r.run_id AND o.object_type='vCenter'
                AND (COALESCE(json_extract(o.properties_json,'$.properties.connected'),json_extract(o.properties_json,'$.connected'),1)=0
                OR COALESCE(json_extract(o.properties_json,'$.properties.collection_mode'),json_extract(o.properties_json,'$.collection_mode'),'')='connection_failed'))
            ORDER BY COALESCE(r.finished_at,r.updated_at,r.created_at) DESC LIMIT 1""",(environment_id,env['customer_id'])).fetchone()
        if not task:return result
        vc=conn.execute("SELECT object_name,object_key,properties_json FROM inventory_objects WHERE run_id=? AND object_type='vCenter' LIMIT 1",(task['run_id'],)).fetchone()
        if not vc:return result
        props=json.loads(vc['properties_json']);props=props.get('properties',props)
        current=normalize_vcenter_address(env['host'],env['port'] or 443)
        try:historic=normalize_vcenter_address(vc['object_name'])
        except ValueError:return result
        if current.host.casefold()!=historic.host.casefold() or props.get('connected') is False or props.get('collection_mode')=='connection_failed':
            result['reason']='当前地址与标准结果不一致，请重新标准巡检';return result
        historical_port=443
        if conn.execute("SELECT 1 FROM sqlite_master WHERE name='integrated_target_runs'").fetchone():
            frozen=conn.execute("SELECT target_json FROM integrated_target_runs WHERE legacy_run_id=? AND product='vcenter' AND target_id=? LIMIT 1",(task['run_id'],environment_id)).fetchone()
            if frozen:historical_port=int(json.loads(frozen[0]).get('port') or 443)
        if current.port!=historical_port:
            result['reason']='标准结果缺少匹配的端口记录，请重新标准巡检';return result
        hosts=[]
        for entry in conn.execute("SELECT object_key,object_name,properties_json FROM inventory_objects WHERE run_id=? AND object_type='HostSystem'",(task['run_id'],)):
            p=json.loads(entry['properties_json']);p=p.get('properties',p)
            address = p.get('management_ip') or entry['object_name']
            hosts.append({'key':entry['object_key'], 'host_id':entry['object_key'], 'name':entry['object_name'],
                          'address':address, 'management_ip':p.get('management_ip'),
                          'management_ips':p.get('management_ips') or ([p['management_ip']] if p.get('management_ip') else [])})
        identity = read_identity(task['asset_summary_json']) if 'asset_summary_json' in task.keys() else None
        customer = env['customer_name']
        return dict(eligible=True,reason='',environment_id=environment_id,customer_id=env['customer_id'],
            customer_name=customer,environment_name=env['name'] or env['host'],host=current.host,port=current.port,
            standard_run_id=task['run_id'],timestamp=task['stamp'],hosts=hosts)


STATUS_TEXT={'PASS':'通过','FINDING':'需人工复核','NOT_APPLICABLE':'不在本次范围','NOT_EVALUATED':'资料不足','INSUFFICIENT_DATA':'资料不足','ERROR':'资料不足'}


def result_projection(result):
    view = getattr(result, 'report_view', None)
    visible_ids = {f['source_id'] for f in view['findings']} if view else None
    definitions={r.rule_id:r.title for r in BUILTIN_DEEP_RULES}
    findings={f.finding_id:f for f in result.analysis.report.findings
              if f.rule_id != 'VM-DEEP-003' and (visible_ids is None or f.finding_id in visible_ids)}
    statuses=Counter(str(r.status) for r in result.analysis.rule_results);rows=[]
    for rule in result.analysis.rule_results:
        if rule.rule_id == 'VM-DEEP-003':
            continue
        related=[findings[fid] for fid in rule.finding_ids if fid in findings]
        if str(rule.status) == 'FINDING' and not related:
            continue
        objects=list(dict.fromkeys(e.display_ref for f in related for e in f.entities if e.display_ref))
        rows.append({'status':STATUS_TEXT.get(str(rule.status),'资料不足'),'title':related[0].title if related else definitions.get(rule.rule_id,'深度检查'),
            'object':'、'.join(objects) or '—','finding':'；'.join(f.fact or f.finding for f in related) or STATUS_TEXT.get(str(rule.status),'资料不足')})
    visible = len(view['findings']) if view else statuses['FINDING']
    errors = [str(value) for value in (getattr(result, 'pdf_error', None), *(getattr(result, 'report_warnings', None) or [])) if value]
    return {'total':len(result.analysis.rule_results),'passed':statuses['PASS'],'review':visible,
        'insufficient':sum(statuses[k] for k in ('NOT_EVALUATED','INSUFFICIENT_DATA','ERROR')),'not_applicable':statuses['NOT_APPLICABLE'],'rows':rows,
        'warnings': errors,
        'standard_duplicates': view['standard_findings_count'] if view else None,
        'formats':{name:path for name,path in (('HTML',result.html_path),('PDF',getattr(result,'pdf_path',None))) if path is not None and path.is_file()}}


def collect_structured(request,**kwargs):
    from contextlib import closing
    from vstacklens.application.execution_guard import acquire,lease_keys,release_owner
    from vstacklens.db.connection import connect
    owner='deep-'+uuid4().hex
    with closing(connect(request.db_path)) as conn,conn:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='inspection_execution_leases'").fetchone():
            raise ValueError('执行保护记录不可用，未开始深度巡检')
        conn.execute('BEGIN IMMEDIATE')
        acquire(conn,lease_keys(request.environment_id,request.connection.host,request.connection.port),owner)
    try:return _collect_structured(request,**kwargs)
    finally:release_owner(request.db_path,owner)


def _publish_deep_delivery(request, base, folder, state, projection):
    from contextlib import closing

    root = (Path(request.report_root) / 'deep').resolve()
    # A single writer allocates a title across archives sharing this database/output.
    with closing(sqlite3.connect(request.db_path)) as conn, conn:
        conn.row_factory = sqlite3.Row
        conn.execute('BEGIN IMMEDIATE')
        row = conn.execute(
            'SELECT * FROM inspection_runs WHERE run_id=? AND vcenter_id=?',
            (request.standard_run_id, request.environment_id),
        ).fetchone()
        if row is None:
            raise ValueError('关联标准任务已不存在')
        identity = read_identity(row['asset_summary_json']) if 'asset_summary_json' in row.keys() else None
        customer = base['customer_name']
        write_delivery(folder, {
            'kind': 'deep',
            'environment_id': request.environment_id,
            'standard_run_id': request.standard_run_id,
            'environment_name': base['environment_name'],
            'customer_name': customer,
            'title': folder.name,
            'status': state,
            'formats': {key: str(value) for key, value in projection['formats'].items()},
            'summary': {key: value for key, value in projection.items() if key not in {'rows', 'formats'}},
        })


def _collect_structured(request, *, service=None, cancel_requested=lambda: False, progress=lambda phase: None,
                        collection_progress=None):
    base = read_deep_base(request.db_path, request.environment_id)
    if not base['eligible'] or base['standard_run_id'] != request.standard_run_id:
        raise ValueError(base['reason'] or '标准任务已更新，请重新确认')
    conn = request.connection
    if conn.host.casefold() != base['host'].casefold() or conn.port != base['port']:
        raise ValueError('连接资料与当前环境不一致')
    if request.event_days not in (7, 14, 30):
        raise ValueError('请选择有效的日志和事件范围')
    allowed = {host['address'] for host in base['hosts']}
    if any(host.host not in allowed for host in request.host_connections):
        raise ValueError('主机账号不属于当前环境')
    passwords = [conn.password, *(host.password for host in request.host_connections)]
    if cancel_requested():
        raise DeepDesktopCancelled()
    started = datetime.now().astimezone()
    deep_root = Path(request.report_root) / 'deep'
    title = _deep_report_title(request, base, started)
    progress('连接与采集')
    dataset = PyVmomiDeepCollector(
        conn.host, conn.username, conn.password, conn.port, False,
        cancel_requested=cancel_requested, host_log_credentials=request.host_connections,
        progress=collection_progress,
    ).collect(
        snapshot=StandardInventorySnapshot(
            snapshot_id=base['standard_run_id'], environment_id=request.environment_id,
            collected_at_utc=base['timestamp'], host_scope=base['hosts'],
        ),
        policy=DeepCollectionPolicy(event_history_days=request.event_days,
                                    resource_memory_limit_mb=_desktop_memory_limit_mb(),
                                    direct_concurrency=request.direct_concurrency, vcenter_concurrency=request.vcenter_concurrency),
    )
    dataset = redact_dataset_credentials(dataset, passwords=passwords)
    stopped_by_user = bool(cancel_requested())
    folder = deep_root / request.environment_id / title
    failed = next((
        entry for entry in dataset.collection_log
        if entry.get('action') in {'connection', 'session.content'} and entry.get('status') not in {'ok', 'connected'}
    ), None)
    if stopped_by_user and (failed or not getattr(dataset, 'records', [])):
        raise DeepDesktopCancelled()
    message = ''
    category = ''
    resource_stops = [reason for entry in dataset.collection_log if (reason := _resource_stop(entry))]
    if failed and _resource_stop(failed):
        state = '本机资源不足'
        category = _resource_stop(failed)
        message = '本机资源保护已阻止深度巡检开始，请释放本机资源后重试。'
        projection = {'rows': [], 'formats': {}, 'warnings': [message]}
        folder.mkdir(parents=True, exist_ok=True)
        result = None
    elif failed:
        from vstacklens.application.connection_diagnostic_html import publish_connection_html

        details = failed.get('failure_details') or {}
        category = str(details.get('category') or failed.get('status') or 'other')
        labels = {'authentication_failed':'认证失败', 'invalid_login':'认证失败', 'permission_denied':'权限不足',
                  'timeout':'连接超时', 'connection_error':'网络不通', 'port_unreachable':'网络不通',
                  'certificate_verification_failed':'证书握手失败', 'tls_handshake_failed':'证书握手失败', 'dns_failure':'网络不通'}
        label = labels.get(category, '其他连接错误')
        category = category if category in labels else 'other'
        error_type = str(details.get('error_type') or details.get('exception_type') or failed.get('error_type') or '')
        if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.]{0,127}', error_type):
            error_type = '采集器未提供异常类型'
        message = label + '，请检查连接资料后重试。'
        diagnostic = {
            'address': base['host'], 'port_number': base['port'],
            'category': 'tls_handshake_failed' if category.startswith('certificate_') else category, 'message': message,
            'detail': label + '；异常类型：' + error_type,
            'suggested_actions': ['检查地址、账号和网络后重新执行。'],
        }
        html = publish_connection_html(folder, diagnostic, secrets=literal_passwords(passwords))
        projection = {'rows': [], 'formats': {'HTML': html}}
        state = '连接失败'
        result = None
    else:
        config, model_state = load_configured_model(enabled=request.model_enabled, config_path=request.config_path)
        progress('分析与生成报告')
        result = (service or DeepInspectionService())._analyze_dataset_object(
            dataset, folder, dataset_json_out=folder.parent / (folder.name + '.dataset.json'),
            report_title=title, model_config=config, model_enabled=request.model_enabled,
            report_customer=base['customer_name'],
            report_environment=report_environment(base['environment_name'], archive_address(base['host'], base['port']), host=base['host']),
            standard_findings_count=_matching_standard_count(request, base, dataset),
            model_unavailable_reason=model_state, known_secrets=passwords,
            **({"progress": collection_progress} if collection_progress is not None else {}),
        )
        projection = result_projection(result)
        state = '完成' if 'PDF' in projection['formats'] else '部分交付'
        if state == '部分交付':
            message = '深度分析已结束，部分报告未成功交付，请查看交付说明。'
        if resource_stops:
            message = '部分项目因本机资源保护未采集'
            projection.setdefault('warnings', []).append(message)
            if state == '完成': state = '部分完成'
            category = ','.join(sorted(set(resource_stops)))
    if result is not None and (stopped_by_user or cancel_requested()):
        state = '部分完成'
        message = '深度巡检已取消，已保留本次已取得的结果。'
    LOGGER.info('深度巡检结果 状态=%s 分类=%s', state, category or 'completed')
    _publish_deep_delivery(request, base, folder, state, projection)
    return {'result': result, 'projection': projection, 'state': state, 'folder': folder, 'base': base,
            'message': message, 'stopped_by_user': stopped_by_user or bool(cancel_requested())}


def _deep_report_title(request, base, started):
    root = Path(request.report_root) / 'deep'
    environment = report_environment(base['environment_name'], archive_address(base['host'], base['port']), host=base['host'])
    return report_name(base['customer_name'], environment, kind='deep', now=started,
                       existing=(p.name for p in root.glob('*/*') if p.is_dir()))


def _matching_standard_count(request, base, dataset):
    from zoneinfo import ZoneInfo
    from vstacklens.application.caliber_reader import load_run
    try:
        standard = datetime.fromisoformat(str(base['timestamp']).replace('Z', '+00:00'))
        deep = datetime.fromisoformat(dataset.manifest.created_at_utc.replace('Z', '+00:00'))
        if not standard.tzinfo or not deep.tzinfo:
            return None
        zone = ZoneInfo('Asia/Shanghai')
        if standard.astimezone(zone).date() != deep.astimezone(zone).date():
            return None
        caliber = load_run(request.db_path, request.standard_run_id)
        count = caliber.get('problem_count')
        return count if isinstance(count, int) and not isinstance(count, bool) and count >= 0 else None
    except (ValueError, TypeError, KeyError, AttributeError):
        return None
