from copy import deepcopy
from datetime import datetime
import json
from pathlib import Path

from vstacklens.reports.compatibility import build_compatibility_view, render_compatibility_html
from vstacklens.reports.report_check import audit_view
from vstacklens.upgrade_compat.classification import normalized_server_model


FIXTURES = Path(__file__).parent / 'fixtures'


def compatibility_payload():
    device_rows = json.loads((FIXTURES / 'compatibility_version_slice.json').read_text('utf-8'))
    hosts = json.loads((FIXTURES / 'compatibility_host_slice.json').read_text('utf-8'))
    servers = []
    for row in device_rows:
        server = deepcopy(next(host for host in hosts if normalized_server_model(host['model']) == normalized_server_model(row['server_model'])))
        server['host'] = row['device']['host']
        servers.append(server)
    return {'metadata': {'customer_name': '离线客户', 'environment_name': '验收环境', 'vcenter_address': '192.0.2.10',
                         'target_release': 'ESXi 8.0 U3', 'vcenter_version': '8.0.3', 'vcenter_build': '24853646',
                         'started_at': '2026-11-05T05:10:00Z'},
            'device_results': [row['device'] for row in device_rows], 'server_results': servers,
            'data_versions': {'vcg': {'json_updated_time': 'August 22, 2026'}, 'vsan_hcl': {'json_updated_time': '2026-08-22'}}}


def test_c06_projection_uses_actual_evidence_all_objects_and_shared_customer_text():
    payload = compatibility_payload()
    original = deepcopy(payload)
    view = build_compatibility_view(payload)
    assert sum(view['statistics']['classification'].values()) == len(payload['device_results'])
    assert view['meta']['scenario'] == 'post' and view['scope']['hosts'] == len(payload['server_results'])
    assert len(view['devices']) == len(payload['device_results'])
    assert audit_view(view)['issues'] == []
    actions = [item for item in view['items'] if item['kind'] == 'driver_below_min']
    assert len(actions) == 1 and len(actions[0]['entries']) == 2
    assert {row['min'] for row in actions[0]['entries']} == {'1.14.1.0', '2.4.1.0'}
    assert not any('只读核对不影响业务' in step['business'] for item in view['items'] for step in item['presentation']['steps'])
    assert payload == original


def test_partial_prerequisites_and_orphaned_device_never_create_a_confirmed_healthy_host():
    payload = compatibility_payload()
    payload['server_results'] = []
    payload['metadata']['vcenter_version'] = None
    view = build_compatibility_view(payload)
    assert view['meta']['scenario'] == 'unknown'
    assert all(host['verdict'] != 'ok' for host in view['hosts'])
    assert view['statistics']['missing_prerequisites'] > 0
    assert all(row['level'] is None for section in ('cpu', 'path') for row in view['prereq'][section]['rows'])


def test_single_file_html_keeps_saved_view_and_clean_audit(tmp_path):
    payload = compatibility_payload()
    path = render_compatibility_html(payload, tmp_path / 'customer-report')
    page = path.read_text('utf-8')
    view = json.loads((path.parent / 'data/report_view.json').read_text('utf-8'))
    assert view['meta']['title'] == path.stem
    assert '<script src=' not in page and 'assets/report.css' not in page
    assert json.loads((path.parent / 'data/report_check.json').read_text('utf-8'))['issues'] == []
    assert len(view['devices']) == len(payload['device_results'])


def test_empty_saved_data_is_explicitly_insufficient_and_not_all_clear():
    view = build_compatibility_view({}, started_at=datetime(2026, 11, 5, 13, 10).astimezone().isoformat())
    assert view['meta']['scenario'] == 'unknown'
    assert '资料不足' in view['summary']['conclusion'] and '均符合' not in view['summary']['conclusion']
    assert view['summary']['progress_label'] != '可以升级'


def test_review_items_use_their_actual_models_readings_and_confirmation_commands():
    payload = compatibility_payload()
    row = next(row for row in payload['device_results'] if '9500' in row['model'])
    row['driver_observations'] = [
        {'source': 'KernelModuleSystem.QueryModules', 'version': '17.00.13.00', 'kind': 'module', 'loaded': True},
        {'source': 'storage.san.sas.list', 'version': '12.00.00.00', 'kind': 'adapter'},
    ]
    payload['collection_warnings'] = [{'status': 'permission_denied'}]
    view = build_compatibility_view(payload)
    readings = next(item['presentation'] for item in view['items'] if item['kind'] == 'driver_conflict')
    assert {'17.00.13.00', '12.00.00.00'} <= {version['value'] for version in readings['versions']}
    assert any('已加载模块接口' in version['label'] for version in readings['versions'])
    assert any('SAS适配器查询' in version['label'] for version in readings['versions'])
    assert any(step['text'] == 'esxcli system module get -m ' + row['driver_name'] for step in readings['steps'])
    vsan = next(item['presentation'] for item in view['items'] if item['kind'] == 'vsan_combo')
    assert 'vSAN 兼容性列表' in vsan['advice'] and any(model in vsan['advice'] for model in ['9500-16i', '9560-8i'])
    assert readings['impact'] == '' and vsan['impact'] == '' and readings['advice'] != vsan['advice']
    assert view['summary']['limitations'] == [] and '权限不足' in str(view['scope']['limitations'])
    assert '具体原因保留' not in view['summary']['conclusion'] and '不能据此' not in view['summary']['conclusion']
