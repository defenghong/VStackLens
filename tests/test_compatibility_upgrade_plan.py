from copy import deepcopy

from test_compatibility_report import compatibility_payload
from vstacklens.reports.compatibility import build_compatibility_view
from vstacklens.reports.specialist_pdf import pdf_view
from vstacklens.upgrade_compat.recommendations import recommend_driver
from test_compatibility_recommendations import _device


def test_known_driver_packages_group_by_server_and_optional_rows_stay_separate():
    original = compatibility_payload()
    view = build_compatibility_view(original)
    rows = view['upgrade_plan']
    x710 = [r for r in rows if 'X710' in r['model'] and r['priority'].startswith('P2')]
    assert {row['destination'] for row in x710} == {'2.11.1.0-1OEM', '2.5.2.0-1OEM'}
    assert {row['model'].split(' / ')[-1] for row in x710} == {'2288H V6', 'PowerEdge R740'}
    assert all(row['host_count'] and ' 台' in row['scope'] for row in rows)
    assert pdf_view('compatibility', view)['optional'] == view['optional']


def test_saved_multimatch_resolves_both_catalogue_models_without_choosing_one():
    payload = compatibility_payload()
    sample = deepcopy(payload['device_results'][0])
    sample.update(category='nic', model='X710', driver_name='i40en', driver_version='1.11.4.6')
    ids = ['39234', '44167']
    sample['matches']['vcg'] = {'status': 'AMBIGUOUS_DEVICE', 'target_release': 'ESXi 8.0 U3', 'driver_name': 'i40en',
        'device_quadruple': ['8086', '1572', '8086', '000a'], 'detail': '多个候选条目',
        'candidate_links': ['https://compatibilityguide.broadcom.com/detail?program=io&productId=' + key for key in ids]}
    payload['device_results'] = [sample]
    payload['data_versions']['vcg']['json_updated_time'] = 'August 22, 2026, 12:43 PM PDT'
    original = deepcopy(payload)
    view = build_compatibility_view(payload)
    assert payload == original
    rows = view['upgrade_plan']
    assert len(rows) == 2 and all(row['priority'] == '需核对' for row in rows)
    assert any('01DA900' in row['model'] and '2.8.4.0-1OEM' in row['destination'] for row in rows)
    assert any('7ZT7A00537' in row['model'] and '2.11.1.0-1OEM' in row['destination'] for row in rows)
    assert not any(item['kind'] == 'multi_entry' for item in view['items'])
    payload['data_versions']['vcg']['json_updated_time'] = 'different catalogue'
    assert not build_compatibility_view(payload)['upgrade_plan']


def test_pre_upgrade_places_vcenter_first_and_names_checked_intermediate_path():
    payload = compatibility_payload()
    payload['metadata'].update(target_release='ESXi 8.0 U1', target_build=21495797, vcenter_version='6.5.0')
    payload['server_results'][0]['host_context'].update(esxi_version='6.5.0', esxi_build=19092475)
    view = build_compatibility_view(payload)
    assert view['meta']['scenario'] == 'pre' and view['meta']['target']['label'] == 'ESXi 8.0 U1 Build 21495797'
    first = view['upgrade_plan'][0]
    assert first['component'] == 'vCenter' and first['destination'] == '先升级到 vCenter 8.0 U1'
    assert any(row['component'] == 'ESXi' and '7.0 U3m' in row['destination'] for row in view['upgrade_plan'])


def test_same_cluster_certified_package_precedes_cross_cluster_peer():
    target = _device('198.51.100.1', '1.0', status='DRIVER_VERSION_BELOW_MINIMUM')
    remote = _device('198.51.100.2', '2.5.2.0-1OEM')
    local = _device('198.51.100.9', '2.11.1.0-1OEM')
    models = {row['host']: 'PowerEdge R740' for row in (target, remote, local)}
    clusters = {row['host']: row['cluster'] for row in (target, remote, local)}
    result = recommend_driver(target, [remote, local], models, host_clusters=clusters)
    assert result['peer'] == local['host']
