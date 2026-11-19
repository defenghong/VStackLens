from types import SimpleNamespace as N
import json
import pytest
from test_ui_20261104_deep import request
from vstacklens.application import deep_desktop as deep
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector as RealCollector
from test_stage3_batch_inspection import setup
from test_stage4_scheduled_inspection import scheduled, authorize_due


@pytest.mark.parametrize('category,label,kind', [
    ('authentication_failed','认证失败','InvalidLogin'), ('timeout','连接超时','TimeoutError'),
    ('connection_error','网络不通','ConnectionError'),
    ('certificate_verification_failed','证书握手失败','SSLError'), ('api_error','其他连接错误','RuntimeError')])
def test_connection_diagnostic_has_safe_category_and_type(tmp_path,monkeypatch,caplog,category,label,kind):
    caplog.set_level('INFO')
    req=request(tmp_path)
    fake_dataset(monkeypatch,[{'action':'connection','status':category,
        'failure_details':{'category':category,'error_type':kind,'message':req.connection.password}}])
    result=deep.collect_structured(req)
    text=result['projection']['formats']['HTML'].read_text('utf-8')
    assert label in text and kind in text and '未记录' not in text
    assert result['state']=='连接失败' and result['message']
    assert req.connection.password not in text + caplog.text
    assert '深度巡检结果' in caplog.text and '连接失败' in caplog.text


@pytest.mark.parametrize('guard,pdf,cancel',[(True,True,False),(False,True,False),(False,False,False),(False,True,True)])
def test_mid_collection_guard_keeps_reports_and_warns(tmp_path,monkeypatch,guard,pdf,cancel):
    entries=[{'action':'connection','status':'ok'}]
    if guard:entries.append({'action':'logs.history','status':'memory_limit_exceeded'})
    fake_dataset(monkeypatch,entries)
    cancelled=[False]
    monkeypatch.setattr(deep,'load_configured_model',lambda **kw:(None,''))
    def analyze(data,folder,**kw):
        folder.mkdir(parents=True)
        (folder/'report.pdf').write_bytes(b'offline synthetic')
        cancelled[0]=cancel
        return N(pdf=folder/'report.pdf')
    monkeypatch.setattr(deep,'result_projection',lambda r:{'rows':[],'formats':{'PDF':r.pdf} if pdf else {},'warnings':[]})
    result=deep.collect_structured(request(tmp_path),service=N(_analyze_dataset_object=analyze),cancel_requested=lambda:cancelled[0])
    assert result['stopped_by_user']==cancel
    if guard:
        assert result['state']=='部分完成'
        assert '部分项目因本机资源保护未采集' in result['projection']['warnings']
    elif cancel:assert result['state']=='部分完成' and result['message']
    elif pdf:assert result['state']=='完成' and result['message']==''
    else:assert result['state']=='部分交付' and result['message']


def test_schedule_provider_uses_current_directory(scheduled,tmp_path):
    service,plan,_,_,settings,*_=scheduled
    current=[tmp_path/'old-setting']
    service.report_dir_provider=lambda:current[0]
    current[0]=tmp_path/'new-setting'
    trigger=authorize_due(scheduled)
    assert trigger is not None
    result=service.run_trigger(trigger)
    assert result['counts']['completed']==2
    assert list(current[0].rglob('*.pdf'))
    assert not list(settings.report_output_dir.rglob('*.pdf'))


def test_schedule_provider_error_never_falls_back(scheduled):
    service,plan,*_=scheduled
    def unavailable():raise PermissionError('not public configuration detail')
    service.report_dir_provider=unavailable
    assert authorize_due(scheduled) is None
    item=service.store.occurrences(plan['schedule_id'])[0]
    assert item['state']=='failed' and '当前报告目录' in item['reason']
    assert 'not public' not in item['reason']


def test_batch_settings_never_override_target_customer(setup):
    from dataclasses import replace
    from vstacklens.db.connection import connect
    single,batch,settings,ids,credentials,_=setup
    job=batch.submit(ids,credentials,replace(settings,customer_name='别的环境旧客户'))
    result=batch.run(job)
    assert result['counts']['completed']==2
    with connect(settings.db_path) as conn:
        for i,item in enumerate(result['items']):
            stored=json.loads(conn.execute('SELECT asset_summary_json FROM inspection_runs WHERE run_id=?',(item['run_id'],)).fetchone()[0])
            assert stored['report_identity']['customer_name']==f'离线客户{i}'


@pytest.mark.parametrize('customer',['','  ','未指定客户','默认客户'])
@pytest.mark.parametrize('kind,suffix',[('standard',''),('deep','（深度）'),('upgrade','（兼容性）')])
def test_empty_customer_uses_canonical_report_name(customer,kind,suffix):
    from datetime import datetime
    from vstacklens.application.report_names import report_name,report_filename
    name=report_name(customer,'192.0.2.111',kind=kind,now=datetime(2026,11,15,17,9))
    assert name==f'虚拟化巡检报告-192.0.2.111{suffix}-20261115-1709'
    assert report_filename(name,'.html')==name+'.html'
    assert report_name(customer,'192.0.2.111',kind=kind,now=datetime(2026,11,15,17,9),existing=[name])==name+'-2'


def test_empty_specialist_customer_stays_empty():
    from vstacklens.application.log_analysis_service import LogAnalysisConfig
    from vstacklens.application.upgrade_compat_service import UpgradeCompatConfig
    assert LogAnalysisConfig(customer_name=' ').normalized().customer_name==''
    assert UpgradeCompatConfig(customer_name=' ').normalized().customer_name==''


@pytest.mark.parametrize('kind',['log_check','model_triage','problem_diagnosis','snapshot_diagnosis'])
@pytest.mark.parametrize('customer',['','未指定客户','默认客户'])
def test_log_variants_omit_empty_customer_line(tmp_path,kind,customer):
    from docx import Document
    from vstacklens.reports import log_analysis_report as report
    payload={'metadata':{'customer_name':customer},'summary':{},'diagnosis':{}}
    html_name={'log_check':'_log_check_html_document','model_triage':'_model_triage_html_document',
               'problem_diagnosis':'_problem_html_document','snapshot_diagnosis':'_snapshot_html_document'}[kind]
    text=getattr(report,html_name)(payload)
    assert '客户名称：' not in text and '未指定客户' not in text and '默认客户' not in text
    doc=Document()
    getattr(report,'_render_'+kind+'_docx')(payload,tmp_path/'sample.docx',doc)
    assert doc.paragraphs[0].text and '未指定客户' not in '\n'.join(p.text for p in doc.paragraphs)


def test_typed_diagnostic_preserves_class_without_weakening_credentials(tmp_path):
    from vstacklens.application.artifact_safety import scan_artifacts,sanitize_text
    clean=tmp_path/'safe.html'
    clean.write_text('技术详情：连接超时；异常类型：TimeoutError','utf-8')
    assert 'TimeoutError' in sanitize_text(clean.read_text('utf-8'))
    assert not scan_artifacts([clean])
    clean.write_text('TimeoutError','utf-8')
    assert scan_artifacts([clean])
    clean.write_text('异常类型：TimeoutError api_key=synthetic-credential','utf-8')
    assert scan_artifacts([clean])


def test_deep_uses_current_archive_customer_not_prior_report_identity(tmp_path,monkeypatch):
    import sqlite3
    req=request(tmp_path)
    with sqlite3.connect(req.db_path) as conn:
        conn.execute('ALTER TABLE inspection_runs ADD COLUMN asset_summary_json')
        conn.execute("UPDATE inspection_runs SET asset_summary_json='{}'")
    monkeypatch.setattr(deep,'read_identity',lambda value:{'customer_name':'其他环境旧客户'})
    fake_dataset(monkeypatch,[{'action':'connection','status':'timeout','failure_details':{'error_type':'TimeoutError'}}])
    result=deep.collect_structured(req)
    assert result['base']['customer_name']=='客户'
    assert result['folder'].name.startswith('客户虚拟化巡检-')
    assert json.loads((result['folder']/'desktop-task.json').read_text('utf-8'))['customer_name']=='客户'


@pytest.mark.parametrize('placeholder',['未指定客户','默认客户'])
def test_product_customer_placeholder_is_displayed_as_empty_without_mutating_input(placeholder):
    from dataclasses import replace
    from test_product_reports import target,module,legacy_report
    from vstacklens.products.reporting import build_integrated_report,legacy_assessment_reports,product_report_view
    t=replace(target(),customer_name='')
    old=legacy_report()
    old.customer_info.customer_name=placeholder
    before=old.model_dump()
    combined=build_integrated_report('offline-new',[t],[module(t)],'离线合成报告',legacy_report=old)
    assert combined.customer_info.customer_name==''
    assert product_report_view(combined)['customer']==''
    assert all(report.customer_info.customer_name=='' for _,report in legacy_assessment_reports(combined))
    assert old.model_dump()==before


def fake_dataset(monkeypatch, entries):
    monkeypatch.setattr(deep, 'redact_dataset_credentials', lambda d, **kw: d)
    monkeypatch.setattr(deep, 'PyVmomiDeepCollector', lambda *a, **k: N(collect=lambda **kw: N(collection_log=entries, records=[])))


def test_desktop_700mb_baseline_keeps_768mb_for_deep(tmp_path, monkeypatch):
    captured = {}
    monkeypatch.setattr(deep, '_desktop_rss_bytes', lambda: 700 * 1024**2, raising=False)
    def collect(**kw):
        policy = kw['policy']
        status = RealCollector._resource_guard_status(1, {'status':'ok', 'rss_bytes':1115*1024**2,'cpu_percent_of_machine':1}, policy)
        captured.update(limit=policy.resource_memory_limit_mb, connected=status is None)
        return N(collection_log=[{'action':'connection','status':status or 'timeout', 'reason':status,
                   'failure_details':{'category':'timeout','error_type':'TimeoutError'} if status is None else None}],records=[])
    monkeypatch.setattr(deep,'PyVmomiDeepCollector',lambda *a,**kw:N(collect=collect))
    monkeypatch.setattr(deep,'redact_dataset_credentials',lambda d,**kw:d)
    deep.collect_structured(request(tmp_path))
    assert captured['connected'] and captured['limit'] == 1468


@pytest.mark.parametrize('reason',['memory_limit_exceeded','cpu_limit_exceeded','budget_exceeded'])
def test_before_connection_resource_guard_is_not_connection_failure(tmp_path, monkeypatch, reason):
    fake_dataset(monkeypatch,[{'action':'connection','status':'not_requested','reason':reason,'failure_details':None}])
    result=deep.collect_structured(request(tmp_path))
    assert result['state']=='本机资源不足'
    assert result['message'] and not result['projection']['formats']
    assert not list(tmp_path.rglob('*.html'))
    assert json.loads((result['folder']/'desktop-task.json').read_text('utf-8'))['status']=='本机资源不足'
