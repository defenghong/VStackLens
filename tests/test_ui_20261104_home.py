from pathlib import Path
import json
from copy import deepcopy
from PySide6.QtWidgets import QLabel
from vstacklens.application.home_view import build_from_records, _home_sections, category_changes
from vstacklens.desktop.app import MainWindow
from test_desktop_theme_switch import make_service

ROOT=Path(__file__).resolve().parents[1]


def test_home_consumes_one_model_and_preserves_unknown_columns(tmp_path,qt_application_lifetime):
    source=json.loads((ROOT/'tests/fixtures/inventory_pass.json').read_text(encoding='utf-8'))
    model=_home_sections(build_from_records(source['objects'],caliber={'state':'complete','categories':[],'counts':{'P1':0,'P2':0,'P3':0},'problem_count':0,'affected_total':0,'health':{'label':'评估受限'}}))
    model.update(has_data=True,environment_name='样本环境',timestamp='2026-11-04T00:00:00Z',run_id='sample')
    original=deepcopy(model['caliber'])
    service=make_service(tmp_path/'profile','light');w=MainWindow(service=service,auth_service=service.theme_test_auth);w.show();qt_application_lifetime.processEvents()
    w.home_page.set_model(model);w.home_page.apply_band('wide');qt_application_lifetime.processEvents()
    assert w.home_page.name.text()=='样本环境 · 环境态势'
    assert not w.home_page.host_table.isColumnHidden(3)
    w.home_page.apply_band('narrow');assert w.home_page.host_table.horizontalHeaderItem(3).text() == 'CPU'
    assert w.home_page.model['caliber']==original
    w.home_page.set_model({'has_data':False,'environment_name':'新环境','environment_id':'other'});assert '新环境' in w.home_page.empty_title.text()
    w._begin_exit();qt_application_lifetime.processEvents()


def test_category_deltas_do_not_mutate_saved_judgments():
    old={'categories':[{'category_id':'a','title':'问题甲','priority':'P2','affected_object_count':2},{'category_id':'b','title':'问题乙','priority':'P3','affected_object_count':1}]}
    new={'categories':[{'category_id':'a','title':'问题甲','priority':'P2','affected_object_count':3}]}
    saved=deepcopy((new,old));delta=category_changes(new,old)
    assert delta['worse']==1 and delta['resolved']==1
    assert delta['rows'][-1]['resolved']
    assert (new,old)==saved


def test_missing_vm_facts_do_not_become_zero_in_overview():
    model=build_from_records([{'object_type':'VirtualMachine','object_name':'vm','object_key':'vm','properties':{}}])
    assert model['vm_stats']['iso'] is None and model['vm_stats']['snapshots'] is None
    assert model['vm_stats']['running'] is None

def test_home_model_skips_null_and_empty_inventory_paths():
    entries = [
        {"object_type": "vCenter", "object_key": "vc", "object_name": "vc", "path": None, "properties": {}},
        {"object_type": "VirtualMachine", "object_key": "vm", "object_name": "vm", "path": "", "properties": {}},
        {"object_type": "HostSystem", "object_key": "host", "object_name": "host",
         "path": "root / existing-dc / host", "properties": {}},
    ]
    model = _home_sections(build_from_records(entries))
    assert model["facts"]["datacenters"] == "existing-dc"
    assert len(model["records"]) == 3
