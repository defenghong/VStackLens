"""Current compatibility policy replaces legacy one-card-per-host output."""
from copy import deepcopy
import json

from test_compatibility_report import compatibility_payload
from vstacklens.reports.compatibility import build_compatibility_view
from vstacklens.reports.upgrade_compat_report import REMEDIATIONS, render_upgrade_compat_html


def _view(path):
    return json.loads((path.parent / 'data/report_view.json').read_text('utf-8'))


def test_html_report_keeps_dual_source_results_and_all_ambiguous_links(tmp_path):
    payload = compatibility_payload()
    device = payload['device_results'][0]
    device['candidate_links'] = ['https://example.test/first', 'https://example.test/second']
    payload['server_results'].append({'model': 'Server', 'status': 'SERVER_MODEL_AMBIGUOUS',
                                     'candidate_links': ['https://example.test/server-first', 'https://example.test/server-second']})
    path = render_upgrade_compat_html(payload, tmp_path / 'report')
    view = _view(path)
    assert set(device['candidate_links']) <= set(view['links'])
    assert view['unassigned_servers'][0]['links'] == payload['server_results'][-1]['candidate_links']
    assert '缺少地址' in view['summary']['conclusion']
    assert '<script src=' not in path.read_text('utf-8')


def test_required_unknown_statuses_have_distinct_remediations():
    assert len(REMEDIATIONS) >= 10
    assert len(set(REMEDIATIONS.values())) == len(REMEDIATIONS)


def test_missing_host_context_stays_insufficient_and_collection_reasons_are_preserved(tmp_path):
    payload = compatibility_payload()
    for host in payload['server_results']:
        host['host_context'] = {}
    payload['collection_warnings'] = [{'status': 'esxcli_command_failed', 'error': 'NoPermission'}]
    original = deepcopy(payload)
    path = render_upgrade_compat_html(payload, tmp_path / 'report')
    view = _view(path)
    assert view['meta']['scenario'] == 'unknown'
    assert '权限不足' in '；'.join(view['scope']['limitations'])
    assert json.loads((path.parent / 'data/customer_report_payload.json').read_text('utf-8')) == original
    assert all(host['verdict'] != 'ok' for host in view['hosts'])


def test_vib_suffix_never_becomes_an_inferred_esxi_version(tmp_path):
    payload = compatibility_payload()
    payload['device_results'][0]['driver_version'] = '1.5.2.0-1vmw.803.0.0.24022510'
    for host in payload['server_results']:
        host['host_context'] = {}
    view = _view(render_upgrade_compat_html(payload, tmp_path / 'report'))
    assert view['meta']['scenario'] == 'unknown' and not any(h['on_target'] for h in view['hosts'])
    assert all(h['esxi'] == '资料不足' for h in view['hosts'])


def test_same_driver_does_not_borrow_another_host_configuration_minimum(tmp_path):
    payload = compatibility_payload()
    payload['server_results'] = []
    view = _view(render_upgrade_compat_html(payload, tmp_path / 'report'))
    actions = [i for i in view['items'] if i['kind'] == 'driver_below_min']
    assert actions and all(i['recommended'] is None for i in actions)
    assert all(not i['peers'] for i in actions)


def test_uncertain_legacy_disk_associations_keep_both_records_and_the_limit(tmp_path):
    payload = {'metadata': {'target_release': 'ESXi 8.0 U3'}, 'server_results': [], 'device_results': [
        {'host': '198.51.100.1', 'model': 'Disk-A', 'category': 'ssd', 'driver_name': driver,
         'driver_version': '1.0', 'firmware_version': 'DWF8', 'matches': {'vcg': {'status': 'MODEL_NOT_MATCHED'}}}
        for driver in ['lsi_msgpt3', 'vmw_ahci']]}
    view = _view(render_upgrade_compat_html(payload, tmp_path / 'report'))
    assert len(view['devices']) == 2 and view['statistics']['classification']['N'] == 2
    assert '物理磁盘数量资料不足' in '；'.join(view['scope']['limitations'])


def test_new_counts_follow_records_and_original_summary_is_untouched(tmp_path):
    payload = compatibility_payload()
    payload['summary'] = {'total': 58, 'passed': 17, 'failed': 8, 'unknown': 33}
    original = deepcopy(payload)
    view = _view(render_upgrade_compat_html(payload, tmp_path / 'report'))
    assert sum(view['statistics']['classification'].values()) == len(payload['device_results'])
    assert view['meta']['derivation_policy'] == 'compatibility/4'
    assert payload == original
    assert all('fw' not in str(row[5]).lower() or '固件' in row[5] for row in view['devices'])
