from pathlib import Path
import json
import sqlite3
from types import SimpleNamespace as N
import pytest
from vstacklens.application import deep_desktop as deep
from vstacklens.deep.connection import VCenterConnectionInfo


def base_db(path):
    with sqlite3.connect(path) as c:
        c.executescript('''CREATE TABLE customers(customer_id,customer_name);
        CREATE TABLE vcenters(vcenter_id,customer_id,name,host,port,status);
        CREATE TABLE inspection_runs(run_id,customer_id,vcenter_id,run_status,current_stage,finished_at,updated_at,created_at);
        CREATE TABLE inventory_snapshots(run_id,object_count);
        CREATE TABLE rule_results(run_id,result_status);
        CREATE TABLE inventory_objects(run_id,object_type,object_name,object_key,properties_json);
        CREATE TABLE inspection_execution_leases(lease_key PRIMARY KEY,owner,owner_pid,owner_identity);
        INSERT INTO customers VALUES('c','客户');
        INSERT INTO vcenters VALUES('a','c','同名环境','vc.invalid',443,'active');
        INSERT INTO vcenters VALUES('b','c','同名环境','vc.invalid',443,'active');
        INSERT INTO inspection_runs VALUES('r','c','a','failed','delivery_failed','2026-11-04T00:00:00Z',NULL,NULL);
        INSERT INTO inventory_snapshots VALUES('r',2);
        INSERT INTO rule_results VALUES('r','failed');
        INSERT INTO inventory_objects VALUES('r','vCenter','vc.invalid','vc','{"properties":{"connected":true}}');
        INSERT INTO inventory_objects VALUES('r','HostSystem','host.invalid','h','{}');''')
    return path


def test_deep_base_uses_stable_id_and_accepts_report_failure(tmp_path):
    db=base_db(tmp_path/'isolated.db')
    assert deep.read_deep_base(db,'a')['standard_run_id']=='r'
    assert not deep.read_deep_base(db,'b')['eligible']
    with sqlite3.connect(db) as c:c.execute("UPDATE inspection_runs SET run_status='cancelled'")
    assert not deep.read_deep_base(db,'a')['eligible']


def test_changed_target_cannot_borrow_old_standard(tmp_path):
    db=base_db(tmp_path/'isolated.db')
    with sqlite3.connect(db) as c:c.execute("UPDATE vcenters SET host='new.invalid' WHERE vcenter_id='a'")
    assert not deep.read_deep_base(db,'a')['eligible']


def request(tmp_path):
    return deep.DeepDesktopRequest(base_db(tmp_path/'isolated.db'),'a','r',VCenterConnectionInfo('vc.invalid','fake-user','fake-test-secret'),tmp_path/'reports',tmp_path/'config.json')


def test_deep_failure_only_html_and_no_model_or_analysis(tmp_path,monkeypatch):
    req=request(tmp_path)
    data=N(collection_log=[{'action':'connection','status':'timeout','failure_details':{'message':'timed out'}}])
    monkeypatch.setattr(deep,'PyVmomiDeepCollector',lambda *a,**k:N(collect=lambda **kw:data))
    monkeypatch.setattr(deep,'redact_dataset_credentials',lambda value,**kw:value)
    monkeypatch.setattr(deep,'load_configured_model',lambda **kw:pytest.fail('must not load a model on failure'))
    result=deep.collect_structured(req,service=N(_analyze_dataset_object=lambda *a,**k:pytest.fail('must not analyze connection failure')))
    assert result['state']=='连接失败' and set(result['projection']['formats'])=={'HTML'}
    files=list(req.report_root.rglob('*'))
    assert not any(p.suffix=='.docx' for p in files)
    assert req.connection.password not in result['projection']['formats']['HTML'].read_text(encoding='utf-8')
    assert result['folder'].parent.name=='a'


def test_deep_cancel_does_not_publish_completed_task(tmp_path,monkeypatch):
    req=request(tmp_path)
    monkeypatch.setattr(deep,'PyVmomiDeepCollector',lambda *a,**k:pytest.fail('must not connect after cancellation'))
    with pytest.raises(deep.DeepDesktopCancelled):deep.collect_structured(req,cancel_requested=lambda:True)
    assert not req.report_root.exists()


def test_deep_status_not_applicable_is_not_pass_or_insufficient(tmp_path):
    html=tmp_path/'index.html';html.write_text('ok')
    result=N(html_path=html,docx_path=None,analysis=N(rule_results=[N(status=s,rule_id='missing',finding_ids=[]) for s in ['PASS','NOT_APPLICABLE','NOT_EVALUATED']],report=N(findings=[])))
    projection=deep.result_projection(result)
    assert (projection['passed'],projection['not_applicable'],projection['insufficient'])==(1,1,1)
    assert projection['rows'][1]['status']=='不在本次范围'


def test_deep_worker_clears_owned_credentials_on_error(tmp_path,monkeypatch):
    import vstacklens.desktop.november_deep as ui
    req=request(tmp_path);captured=[]
    monkeypatch.setattr(ui,'collect_structured',lambda *a,**k:(_ for _ in ()).throw(ValueError('fake-test-secret')))
    worker=ui.DeepDesktopWorker(req);worker.failed.connect(captured.append);worker.run()
    assert req.connection.password=='' and worker.request is None
    assert all('fake-test-secret' not in text for text in captured)


def test_deep_lease_rejects_conflicting_schedule_and_releases_on_cancel(tmp_path):
    from vstacklens.application.execution_guard import acquire,lease_keys,release_owner
    from vstacklens.db.connection import connect
    req=request(tmp_path)
    with connect(req.db_path) as c,c:acquire(c,lease_keys('a','vc.invalid',443),'other-task')
    with pytest.raises(ValueError,match='排队/执行'):deep.collect_structured(req,cancel_requested=lambda:True)
    release_owner(req.db_path,'other-task')
    with pytest.raises(deep.DeepDesktopCancelled):deep.collect_structured(req,cancel_requested=lambda:True)
    with sqlite3.connect(req.db_path) as c:assert c.execute('SELECT COUNT(*) FROM inspection_execution_leases').fetchone()[0]==0


def test_unpublished_deep_files_are_not_discovered_as_standard_reports(tmp_path):
    from test_desktop_theme_switch import make_service
    service=make_service(tmp_path/'profile');config=service.load_config()
    folder=config.report_output_dir/'deep'/'stable-environment'/'cancelled';folder.mkdir(parents=True)
    (folder/'index.html').write_text('cancelled output',encoding='utf-8')
    rows=service.list_report_packages(config.db_path,report_root=config.report_output_dir,compat_db_path=config.db_path)
    assert not any(item.report_dir==folder for item in rows)
