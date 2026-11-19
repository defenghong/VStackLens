"""Normal program writes invalidate only their owning tasks; no schema changes."""
import ast
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
from types import SimpleNamespace

import pytest

from vstacklens.application import InspectionService,caliber_cache,caliber_reader
from vstacklens.application.caliber_index import light_run_bases,prepare_fingerprint_guard
from vstacklens.application.caliber_index import validate_fingerprint_guard
from vstacklens.db.connection import connect
from vstacklens.db.repositories import insert_rule,insert_report
from vstacklens.application.inspection_runner import InspectionRunner
from vstacklens.application.inspection_runner import MockRunRequest
from vstacklens.reports.customer_caliber import public_summary
from test_history_compare import (_prepare_db,_add_run,_add_vcenter_object,_add_rule_result,
                                  CUSTOMER_ID,SITE_ID,NOW,UUID_A,UUID_B)


@pytest.fixture
def scopes(tmp_path,monkeypatch):
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path/'local'))
    monkeypatch.setenv('APPDATA',str(tmp_path/'roaming'))
    db=_prepare_db(tmp_path)
    registry=InspectionRunner().load_registry(Path(__file__).parents[1]/'rulepacks/builtin-vsphere-v1')
    with closing(connect(db)) as conn,conn:
        for rule in registry.rules:
            insert_rule(conn,rule)
        for run,vc,rule,uuid in (('a','vc-vc-a.example','VSL-CL-001',UUID_A),('b','vc-vc-b.example','VSL-CL-002',UUID_B)):
            _add_run(conn,run,vc,NOW);_add_vcenter_object(conn,run,vc,uuid)
            _add_rule_result(conn,run,vc,rule,'ClusterComputeResource','cluster','cluster')
            insert_report(conn,run,CUSTOMER_ID,SITE_ID,vc,str(tmp_path/(run+'.json')),report_type='json')
            values={'finding_id':'f-'+run,'finding_key':'key-'+run,'customer_id':CUSTOMER_ID,'site_id':SITE_ID,
                    'vcenter_id':vc,'rule_id':rule,'latest_result_id':f'res-{run}-{rule}-cluster',
                    'object_type':'ClusterComputeResource','object_key':'cluster','object_name':'cluster',
                    'title':'HA','risk_level':'P1','confidence_level':'high','status':'open',
                    'occurrence_count':1,'remediation_status':'open','first_seen_run_id':run,'first_seen_at':NOW,
                    'last_seen_run_id':run,'last_seen_at':NOW,'created_at':NOW,'updated_at':NOW}
            conn.execute(f"INSERT INTO findings ({','.join(values)}) VALUES ({','.join('?' for _ in values)})",tuple(values.values()))
        conn.execute('INSERT INTO customers VALUES (?,?,?,?,?)',('customer-b','B','active',NOW,NOW))
        conn.execute('INSERT INTO sites VALUES (?,?,?,?,?,?)',('site-b','customer-b','B','active',NOW,NOW))
        conn.execute("UPDATE inspection_runs SET customer_id='customer-b',site_id='site-b' WHERE run_id='b'")
        conn.execute("UPDATE vcenters SET customer_id='customer-b',site_id='site-b' WHERE vcenter_id='vc-vc-b.example'")
    return db


def read(db,tmp_path):
    service=InspectionService(config_path=tmp_path/'configuration.json')
    assert service.begin_fingerprint_guard(db,batch=True)
    level=service._fingerprint_guard['level'];changed=service._fingerprint_guard['changed_runs']
    values={run:service.get_customer_caliber_summary(db,run) for run in ('a','b')}
    assert service.validate_fingerprint_guard(publish=True)
    service.end_fingerprint_guard()
    return values,level,changed


OWNERS={
    'inspection_runs':"run_id='a'",'inventory_objects':"run_id='a'",'rule_results':"run_id='a'",
    'inventory_snapshots':"run_id='a'",'customers':"customer_id='cust-env'",'sites':"site_id='site-env'",
    'vcenters':"vcenter_id='vc-vc-a.example'",'rules':"rule_id='VSL-CL-001'",
    'findings':"finding_id='f-a'",'reports':"run_id='a'"}


@pytest.mark.parametrize('table',OWNERS)
@pytest.mark.parametrize('operation',['insert','delete'])
def test_every_read_table_insert_delete_invalidates_owner_only(scopes,tmp_path,monkeypatch,table,operation):
    db=scopes
    # Missing-parent fixtures deliberately test recovery as well as valid data.
    # Foreign keys are disabled only in this disposable mutation connection.
    with sqlite3.connect(db) as conn:
        cursor=conn.execute(f'SELECT rowid,* FROM {table} WHERE {OWNERS[table]} LIMIT 1')
        columns=[item[0] for item in cursor.description];row=cursor.fetchone()
        assert row is not None
        if operation=='insert':conn.execute(f'DELETE FROM {table} WHERE rowid=?',(row[0],))
    before,_,_=read(db,tmp_path)
    with sqlite3.connect(db) as conn:
        if operation=='insert':
            conn.execute(f"INSERT INTO {table} ({','.join(columns)}) VALUES ({','.join('?' for _ in columns)})",row)
        else:conn.execute(f'DELETE FROM {table} WHERE rowid=?',(row[0],))
    loads=[];original=caliber_reader.load_run
    monkeypatch.setattr(caliber_reader,'load_run',lambda *args:(loads.append(args[1]),original(*args))[1])
    after,level,changed=read(db,tmp_path)
    assert level==2 and loads==['a']
    assert after['b']==before['b'] and 'b' not in changed
    assert after['a']==public_summary(original(db,'a'))


@pytest.mark.parametrize('table,column',[('inspection_runs','error_message'),('vcenters','name'),
    ('reports','report_name'),('findings','exception_reason'),('rules','rule_name'),
    ('customers','customer_name'),('sites','site_name')])
def test_small_mutable_rows_are_hashed_in_full(scopes,tmp_path,monkeypatch,table,column):
    read(scopes,tmp_path)
    with sqlite3.connect(scopes) as conn:
        conn.execute(f"UPDATE {table} SET {column}='changed' WHERE {OWNERS[table]}")
    calls=[];original=caliber_cache.run_fingerprints
    monkeypatch.setattr(caliber_cache,'run_fingerprints',lambda db,states:(calls.append(set(states)),original(db,states))[1])
    values,_,changed=read(scopes,tmp_path)
    assert changed==['a'] and calls==[{'a'}]
    assert values['a']==public_summary(caliber_reader.load_run(scopes,'a'))


def test_level_one_does_not_query_sql_or_open_any_source_file(scopes,tmp_path,monkeypatch):
    expected,_,_=read(scopes,tmp_path)
    original_open=Path.open
    def guarded_open(path,*args,**kwargs):
        assert path.name=='_fingerprints.json','Level one opened a source file'
        return original_open(path,*args,**kwargs)
    with monkeypatch.context() as scoped_patch:
        scoped_patch.setattr(Path,'open',guarded_open)
        scoped_patch.setattr(sqlite3,'connect',lambda *a,**k:pytest.fail('Level one queried SQLite'))
        guard=prepare_fingerprint_guard(scopes)
        assert validate_fingerprint_guard(guard)
    assert guard['level']==1 and guard['changed_runs']==[]


def test_hcl_only_change_needs_no_full_fingerprint(scopes,tmp_path,monkeypatch):
    expected,_,_=read(scopes,tmp_path)
    with sqlite3.connect(scopes) as conn:
        conn.execute('PRAGMA user_version=17')
        conn.execute("INSERT INTO hcl_devices (hcl_device_id,data_version_id,category,external_id,model,vendor,vid,did,svid,ssid,created_at) "
                     "VALUES ('offline-device','offline','network','offline','offline','offline','1','2','3','4',?)",(NOW,))
    original=caliber_cache.run_fingerprints;calls=[]
    monkeypatch.setattr(caliber_cache,'run_fingerprints',lambda db,states:(calls.append(set(states)),original(db,states))[1])
    actual,level,changed=read(scopes,tmp_path)
    assert actual==expected and level==2 and changed==[] and calls==[set()]


def test_normal_snapshot_write_invalidates_only_owner(scopes,tmp_path):
    read(scopes,tmp_path)
    path=tmp_path/'a.json';path.write_text('{"offline":1}',encoding='utf-8')
    values,level,changed=read(scopes,tmp_path)
    assert level==2 and changed==['a']
    assert values['a']==public_summary(caliber_reader.load_run(scopes,'a'))


def test_unchanged_catalog_write_preserves_rows_and_fingerprints(scopes,tmp_path):
    read(scopes,tmp_path)
    registry=InspectionRunner().load_registry(Path(__file__).parents[1]/'rulepacks/builtin-vsphere-v1')
    with closing(connect(scopes)) as conn,conn:
        before=conn.execute('SELECT rowid,* FROM rules ORDER BY rowid').fetchall()
        for rule in registry.rules:insert_rule(conn,rule)
        assert conn.execute('SELECT rowid,* FROM rules ORDER BY rowid').fetchall()==before
        assert conn.total_changes==0
    _,_,changed=read(scopes,tmp_path)
    assert changed==[]


def test_full_evidence_cache_is_bounded_without_dropping_summaries(tmp_path):
    service=InspectionService(config_path=tmp_path/'config.json')
    for index in range(12):
        value={'run_id':str(index),'counts':{},'state':'legacy','health':{'label':'旧口径'}}
        service._remember_full_caliber(('db',str(index),('v','p','r'),'fp'),value)
    assert len(service._customer_caliber_cache)==4
    assert len(service._customer_caliber_summary_cache)==12


def test_deferred_writer_keeps_active_views_last(tmp_path):
    service=InspectionService(config_path=tmp_path/'config.json');db=tmp_path/'data.db';version=('v','p','r')
    for run in ('current','old-a','baseline','old-b'):
        service._pending_disk_cache_writes[(str(db),run)]=(db,run,version,'fp',b'captured',{})
    for run in ('baseline','current'):
        service._remember_full_caliber((str(db),run,version,'fp'),{'run_id':run,'counts':{}})
    assert [entry[1] for entry in service.pending_caliber_writes()]==['old-a','old-b','baseline','current']


def test_report_payload_is_read_once_per_revision_and_visibility_is_preserved(tmp_path,monkeypatch):
    path=tmp_path/'payload.json';path.write_text('{"metadata":{"target":"one"}}',encoding='utf-8')
    service=InspectionService(config_path=tmp_path/'config.json');service._report_payload_cache={}
    original=Path.read_text;calls=[]
    def record(candidate,*args,**kwargs):
        if candidate==path:calls.append(candidate)
        return original(candidate,*args,**kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(Path,'read_text',record)
        assert service._read_report_payload(path)['metadata']['target']=='one'
        assert service._report_center_item_visible(SimpleNamespace(payload_path=path))
        assert len(calls)==1
        path.write_text('{"metadata":{"target":"two"},"bad":"source_path"}',encoding='utf-8')
        assert service._read_report_payload(path)['metadata']['target']=='two'
        assert not service._report_center_item_visible(SimpleNamespace(payload_path=path))
        assert len(calls)==2


def test_absent_object_is_not_reassigned_or_needlessly_invalidated(scopes,tmp_path,monkeypatch):
    expected,_,_=read(scopes,tmp_path)
    result=InspectionRunner().run_mock(MockRunRequest(
        db_path=scopes,rulepack_path=Path(__file__).parents[1]/'rulepacks/builtin-vsphere-v1',
        report_dir=tmp_path/'new-report',fixture_path=Path(__file__).parent/'fixtures/sample_inventory.json',
        vcenter='vc-a.example',environment_id='vc-vc-a.example'))
    assert not result.html_error and not result.delivery_error
    calls=[];original=caliber_cache.run_fingerprints
    monkeypatch.setattr(caliber_cache,'run_fingerprints',lambda db,states:(calls.append(set(states)),original(db,states))[1])
    service=InspectionService(config_path=tmp_path/'after.json')
    assert service.begin_fingerprint_guard(scopes,batch=True)
    assert set(service._fingerprint_guard['changed_runs'])=={result.run_id}
    assert calls==[{result.run_id}]
    for run in ('a','b',result.run_id):
        assert service.get_customer_caliber_summary(scopes,run)==public_summary(caliber_reader.load_run(scopes,run))
    assert service.get_customer_caliber_summary(scopes,'b')==expected['b']
    assert service.validate_fingerprint_guard(publish=True)
    service.end_fingerprint_guard()


def test_normal_offline_inspection_recomputes_only_new_and_reassigned_owner(tmp_path,monkeypatch):
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path/'local'))
    monkeypatch.setenv('APPDATA',str(tmp_path/'roaming'))
    repo=Path(__file__).parents[1];db=tmp_path/'normal.db'
    raw=json.loads((Path(__file__).parent/'fixtures/sample_inventory.json').read_text(encoding='utf-8'))
    for obj in raw['objects']:
        if obj['object_type']=='ClusterComputeResource':obj['properties']['ha_enabled']=False
    fixture=tmp_path/'input.json';fixture.write_text(json.dumps(raw),encoding='utf-8')
    def inspect(host,name):
        result=InspectionRunner().run_mock(MockRunRequest(db_path=db,rulepack_path=repo/'rulepacks/builtin-vsphere-v1',
            report_dir=tmp_path/name,fixture_path=fixture,vcenter=host))
        assert not result.html_error and not result.delivery_error
        return result.run_id
    first=inspect('a.example','a-first');other=inspect('b.example','b-first')
    service=InspectionService(config_path=tmp_path/'before.json')
    assert service.begin_fingerprint_guard(db,batch=True)
    old_other=service.get_customer_caliber_summary(db,other)
    assert service.validate_fingerprint_guard(publish=True)
    service.end_fingerprint_guard()
    newest=inspect('a.example','a-second')
    with sqlite3.connect(db) as conn:
        assert conn.execute('SELECT COUNT(*) FROM findings WHERE last_seen_run_id=? AND first_seen_run_id=?',(newest,first)).fetchone()[0]>0
    assert service.begin_fingerprint_guard(db,batch=True)
    assert set(service._fingerprint_guard['changed_runs'])=={first,newest}
    for run in (first,other,newest):
        assert service.get_customer_caliber_summary(db,run)==public_summary(caliber_reader.load_run(db,run))
    assert service.get_customer_caliber_summary(db,other)==old_other
    assert service.validate_fingerprint_guard(publish=True)
    service.end_fingerprint_guard()


def test_snapshot_change_during_refresh_is_not_published(scopes,tmp_path):
    service=InspectionService(config_path=tmp_path/'cfg.json')
    assert service.begin_fingerprint_guard(scopes,batch=True)
    (tmp_path/'a.json').write_text('{}',encoding='utf-8')
    assert not service.validate_fingerprint_guard(publish=True)
    service.end_fingerprint_guard()


def test_normal_rule_metadata_change_during_refresh_is_not_published(scopes,tmp_path,monkeypatch):
    directory=tmp_path/'isolated-rules';directory.mkdir()
    rule=directory/'one.yaml';rule.write_text('rule_id: A\n',encoding='utf-8')
    monkeypatch.setattr('vstacklens.resources.bundled_builtin_rulepack_path',lambda:directory)
    service=InspectionService(config_path=tmp_path/'cfg.json')
    assert service.begin_fingerprint_guard(scopes,batch=True)
    stamp=rule.stat();rule.write_text('rule_id: B\n',encoding='utf-8')
    os.utime(rule,ns=(stamp.st_atime_ns,stamp.st_mtime_ns+1_000_000_000))
    assert not service.validate_fingerprint_guard(publish=True)
    service.end_fingerprint_guard()


def _sql_text(node):
    if isinstance(node,ast.Constant) and isinstance(node.value,str):return node.value
    if isinstance(node,ast.JoinedStr):return ''.join(_sql_text(item) if isinstance(item,ast.Constant) else '{dynamic}' for item in node.values)
    if isinstance(node,ast.BinOp) and isinstance(node.op,ast.Add):return _sql_text(node.left)+_sql_text(node.right)
    return '{dynamic}'


def forbidden_capture_mutations(text):
    name=r'(?:(?:main|temp)\.)?["`\[]?([\w{}]+)["`\]]?'
    writes=re.findall(r'\b(UPDATE(?:\s+OR\s+\w+)?|REPLACE\s+INTO|INSERT\s+OR\s+REPLACE\s+INTO)\s+'+name,text,re.I)
    invalid=[(kind,table) for kind,table in writes if table.lower() in {'rule_results','inventory_objects','inventory_snapshots'} or '{' in table]
    inserted=re.search(r'\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+'+name,text,re.I)
    if inserted and re.search(r'\bON\s+CONFLICT\b.*\bDO\s+UPDATE\b',text,re.I|re.S):
        if inserted[1].lower() in {'rule_results','inventory_objects','inventory_snapshots'} or '{' in inserted[1]:invalid.append(('UPSERT',inserted[1]))
    return invalid


def test_source_large_captured_tables_never_update_replace_or_upsert():
    violations=[]
    for path in (Path(__file__).parents[1]/'src').rglob('*.py'):
        tree=ast.parse(path.read_text(encoding='utf-8-sig'))
        docs={id(node.body[0].value) for node in ast.walk(tree)
              if isinstance(node,(ast.Module,ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef)) and node.body
              and isinstance(node.body[0],ast.Expr) and isinstance(node.body[0].value,ast.Constant)}
        for node in ast.walk(tree):
            if not isinstance(node,(ast.Constant,ast.JoinedStr,ast.BinOp)) or id(node) in docs:continue
            text=_sql_text(node)
            if re.match(r'\s*(?:UPDATE|INSERT|REPLACE|WITH)\b',text,re.I):
                violations.extend((str(path),node.lineno,item) for item in forbidden_capture_mutations(text))
    assert not violations,violations
    for path in (Path(__file__).parents[1]/'src').rglob('*.sql'):
        text=re.sub(r'--[^\n]*|/\*.*?\*/','',path.read_text(encoding='utf-8-sig'),flags=re.S)
        assert not forbidden_capture_mutations(text),str(path)


@pytest.mark.parametrize('sql',["UPDATE rule_results SET raw_json='{}'",'REPLACE INTO inventory_objects VALUES (?)',
    'INSERT OR REPLACE INTO inventory_snapshots VALUES (?)',
    'INSERT INTO rule_results VALUES (?) ON CONFLICT DO UPDATE SET raw_json=excluded.raw_json',
    'UPDATE "rule_results" SET observed_value=?'])
def test_source_invariant_guard_recognizes_forbidden_sql(sql):
    assert forbidden_capture_mutations(sql)
