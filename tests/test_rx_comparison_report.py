from copy import deepcopy
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from vstacklens.reports.comparison_report import build_comparison_view, render_comparison_html, export_comparison_report


def database(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript('''
    CREATE TABLE customers(customer_id TEXT,customer_name TEXT);
    CREATE TABLE vcenters(vcenter_id TEXT,name TEXT,host TEXT);
    CREATE TABLE inspection_runs(run_id TEXT,customer_id TEXT,vcenter_id TEXT,run_status TEXT,current_stage TEXT,
      finished_at TEXT,updated_at TEXT,created_at TEXT);
    CREATE TABLE inventory_objects(run_id TEXT,object_type TEXT,object_key TEXT,object_name TEXT,path TEXT,properties_json TEXT);
    INSERT INTO customers VALUES('customer','样本客户');
    INSERT INTO vcenters VALUES('vc','实验环境','192.0.2.1');
    INSERT INTO inspection_runs VALUES('old','customer','vc','success','success','2026-11-10T00:00:00Z',NULL,NULL);
    INSERT INTO inspection_runs VALUES('new','customer','vc','success','success','2026-11-11T00:00:00Z',NULL,NULL);
    ''')
    objects = [('old','HostSystem','host-a','保留主机',{}), ('new','HostSystem','host-a','保留主机',{}),
               ('old','HostSystem','host-old','移除主机',{}), ('new','HostSystem','host-new','新增主机',{}),
               ('old','VirtualMachine','same','同名虚拟机',{}), ('new','VirtualMachine','other','同名虚拟机',{}),
               ('new','VirtualMachine','template','模板',{'is_template':True}),
               ('old','Datastore','ds-old','旧存储',{}), ('new','Datastore','ds-new','新存储',{})]
    for run,kind,key,name,properties in objects:
        conn.execute('INSERT INTO inventory_objects VALUES(?,?,?,?,?,?)',
                     (run,kind,key,name,'数据中心/'+name,json.dumps({'properties':properties})))
    conn.commit()
    return conn


@pytest.fixture
def calibers(monkeypatch):
    def category(key,count):
        return {'category_id':key,'title':'问题'+key,'priority':'P2','affected_object_count':count}
    values = {'old':{'state':'complete','categories':[category('加重',1),category('改善',4),category('不变',2),category('解决',1)]},
              'new':{'state':'complete','categories':[category('加重',3),category('改善',2),category('不变',2),category('新增',1)]}}
    monkeypatch.setattr('vstacklens.application.caliber_reader.load_connection',lambda conn,run:deepcopy(values[run]))
    return values


def test_frozen_category_and_stable_identity_asset_changes_match_page(tmp_path,calibers):
    from vstacklens.application.home_view import category_changes
    from vstacklens.desktop.november_history import _inventory, _fill_asset_changes
    from vstacklens.application.home_view import date_value
    with database(tmp_path/'data.db') as conn:
        view=build_comparison_view(conn,'old','new',environment_id='vc')
        page_assets={'asset_rows':[],'asset_numbers':{}}
        _fill_asset_changes(page_assets,_inventory(conn,'old'),_inventory(conn,'new'),date_value('2026-11-10T00:00:00Z'))
    assert {key:view['category'][key] for key in ('new','resolved','worse','better','unchanged')} == {
        'new':1,'resolved':1,'worse':1,'better':1,'unchanged':1}
    assert view['category']==category_changes(calibers['new'],calibers['old'])
    assert view['asset_rows']==page_assets['asset_rows']
    assert view['asset_numbers']==page_assets['asset_numbers']
    assert [(x['name'],x['added'],x['removed']) for x in view['asset_summary']] == [
        ('ESXi 主机',1,1),('虚拟机',1,1),('数据存储',1,1)]
    assert view['asset_summary'][1]['after']==1  # a saved template stays excluded like the page
    assert 'NSX' not in view['title'] and 'AVI' not in view['title']


def test_html_contains_both_scopes_and_corresponding_category_rows(tmp_path,calibers):
    with database(tmp_path/'data.db') as conn:
        view=build_comparison_view(conn,'old','new',environment_id='vc')
    html=render_comparison_html(view,tmp_path/'report')
    from html.parser import HTMLParser
    class Sections(HTMLParser):
        def __init__(self):super().__init__();self.active='';self.sections={};self.stack=[]
        def handle_starttag(self,tag,attrs):
            if tag=='section': self.stack.append(self.active);self.active=dict(attrs).get('id',self.active)
        def handle_endtag(self,tag):
            if tag=='section':self.active=self.stack.pop()
        def handle_data(self,text):self.sections[self.active]=self.sections.get(self.active,'')+text
    parser=Sections();text=html.read_text(encoding='utf-8');parser.feed(text)
    assert '2026-11-10 08:00' in parser.sections['scope'] and '2026-11-11 08:00' in parser.sections['scope']
    assert 'vCenter / vSAN' in parser.sections['scope']
    for key,label in [('new','新增'),('worse','加重'),('better','改善'),('unchanged','不变'),('resolved','解决')]:
        assert '问题'+label in parser.sections[key]
    assert '1 → 3 个' in parser.sections['worse'] and '4 → 2 个' in parser.sections['better']
    assert '同名虚拟机' in parser.sections['assets'] and '新增主机' in parser.sections['assets']
    assert 'VSL-' not in text and 'script src=' not in text and 'https://' not in text


@pytest.mark.parametrize('condition',['wrong_environment','failed','diagnostic','same_run','uuid_mismatch','legacy'])
def test_uncomparable_runs_are_rejected(tmp_path,calibers,condition):
    with database(tmp_path/'data.db') as conn:
        owner='vc';before='old'
        if condition=='wrong_environment':owner='other'
        elif condition=='failed':conn.execute("UPDATE inspection_runs SET run_status='failed' WHERE run_id='old'")
        elif condition=='diagnostic':conn.execute("UPDATE inspection_runs SET current_stage='connection_failed' WHERE run_id='old'")
        elif condition=='same_run':before='new'
        elif condition=='uuid_mismatch':
            for run,key in [('old','11111111-1111-1111-1111-111111111111'),('new','22222222-2222-2222-2222-222222222222')]:
                conn.execute('INSERT INTO inventory_objects VALUES(?,?,?,?,?,?)',(run,'vCenter',key,'环境','', '{}'))
        elif condition=='legacy':calibers['old']['state']='legacy'
        with pytest.raises(ValueError):build_comparison_view(conn,before,'new',environment_id=owner)


def test_missing_count_remains_unknown_and_markup_is_escaped(tmp_path,calibers):
    calibers['new']['categories'][0]['affected_object_count']=None
    calibers['new']['categories'][0]['title']='<script>不可执行</script>'
    with database(tmp_path/'data.db') as conn:view=build_comparison_view(conn,'old','new',environment_id='vc')
    html=render_comparison_html(view,tmp_path/'report').read_text(encoding='utf-8')
    assert '&lt;script&gt;' in html and '<script>' not in html
    assert '资料不足' in html


def test_credentials_block_publication(tmp_path,calibers):
    from vstacklens.application.artifact_safety import UnsafeArtifactError
    with database(tmp_path/'data.db') as conn:view=build_comparison_view(conn,'old','new',environment_id='vc')
    view['category']['rows'][0]['title']='api_key=synthetic-credential'
    with pytest.raises(UnsafeArtifactError):render_comparison_html(view,tmp_path/'report')
    assert not (tmp_path/'report').exists()


def test_missing_scope_metadata_is_rejected_not_reassigned(tmp_path,calibers):
    with database(tmp_path/'data.db') as conn:
        conn.execute("DELETE FROM customers")
        with pytest.raises(ValueError,match='归属资料'):
            build_comparison_view(conn,'old','new',environment_id='vc')


def test_group_requires_same_database_members_and_runs(tmp_path,calibers):
    db=tmp_path/'data.db'
    group=SimpleNamespace(db_path=db.resolve(),member_ids=('vc',),contains=lambda run:run in {'old','new'},
                          display_name='实验环境分组')
    with database(db) as conn:
        view=build_comparison_view(conn,'old','new',environment_id='vc',group=group)
        assert view['environment_name']=='实验环境分组'
        group.contains=lambda run:run=='new'
        with pytest.raises(ValueError):build_comparison_view(conn,'old','new',environment_id='vc',group=group)
        group.contains=lambda run:True;group.db_path=tmp_path/'other.db'
        with pytest.raises(ValueError):build_comparison_view(conn,'old','new',environment_id='vc',group=group)


def test_cli_entrypoint_and_worker_share_export_contract(tmp_path,calibers,monkeypatch):
    db=tmp_path/'data.db';database(db).close()
    def raw_json(self,conn,old,new,folder):
        folder.mkdir();p=folder/'run_comparison.json';p.write_text('{}',encoding='utf-8');return p
    monkeypatch.setattr('vstacklens.reports.run_compare.RunComparisonBuilder.write_json',raw_json)
    result=export_comparison_report(db,'vc','old','new',tmp_path/'report')
    manifest=json.loads((result['folder']/'desktop-task.json').read_text(encoding='utf-8'))
    assert manifest['kind']=='comparison' and manifest['formats']=={'HTML':str(result['html'])}
    assert result['baseline_run_id']=='old' and result['comparison_run_id']=='new'
    from vstacklens.desktop.november_history import ComparisonExportWorker
    calls=[]
    monkeypatch.setattr('vstacklens.reports.comparison_report.export_comparison_report',
                        lambda *args,**kwargs:calls.append((args,kwargs)) or result)
    worker=ComparisonExportWorker(db,'vc','old','new',tmp_path/'exports')
    outputs=[];worker.completed.connect(outputs.append);worker.run()
    assert outputs==[result] and len(calls)==1
    assert calls[0][0][1:4]==('vc','old','new')
