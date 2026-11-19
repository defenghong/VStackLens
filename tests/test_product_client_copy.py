from copy import deepcopy

from vstacklens.products.customer_report import _check_result
from vstacklens.products.reporting import _attention_objects, _module_collection_time, _status_text


def test_report_dns_and_ntp_use_capture_facts_without_assuming_synchronization():
    dns = {'check_id': 'nsx.dns', 'values': {'nodes': [{'name_servers': ['192.0.2.10', '192.0.2.11']}]}}
    assert _check_result(dns, 'passed') == 'DNS 192.0.2.10、192.0.2.11'
    ntp = {'check_id': 'nsx.ntp', 'values': {'nodes': [{'servers': ['192.0.2.2'], 'synchronization_confirmed': False}]}}
    assert _check_result(ntp, 'passed') == 'NTP 服务器 192.0.2.2，同步状态资料不足'
    ntp['values']['nodes'][0]['synchronization_confirmed'] = True
    assert _check_result(ntp, 'passed').endswith('已同步')


def test_known_missing_item_gets_a_specific_next_step():
    item = {'check_id': 'AVI-A6', 'status': 'insufficient_data', 'title': '授权'}
    assert _check_result(item, 'insufficient') == '缺少本地授权到期日，请在 Controller 授权页面核对。'


def test_saved_certificate_row_does_not_repeat_an_obsolete_threshold_note():
    saved = {'check_id': 'nsx.certificates',
             'summary': '仅展示证书用途和有效期；未设置临近到期阈值。',
             'values': {'certificates': [{'expires_at': '2027-01-01T00:00:00Z'}]}}
    before = deepcopy(saved)
    assert _check_result(saved, 'passed') == '到期日见证书表'
    assert saved == before


def test_stopped_service_retains_readable_state_and_action():
    raw = {'name': 'nsx-message-bus', 'runtime_state': 'stopped', 'role_applicability': 'requires_role_review'}
    before = deepcopy(raw)
    row, = _attention_objects(raw, '环境', '资料 1')
    assert row['object'] == 'nsx-message-bus' and row['state'] == '已停止'
    assert row['note'] == '该服务已停止，请确认是否为有意停用。'
    assert _status_text('CLUSTER_ACTIVE') == '已激活'
    assert raw == before


def test_capture_time_is_short_while_supplemented_source_times_remain_available():
    raw = {'completed_at': '2026-11-06T15:49:41Z', 'coverage': {'targeted_overlay': {
        'supplement_sources': [{'collected_at': '2026-11-07T05:49:00Z'}]}}}
    before = deepcopy(raw)
    assert _module_collection_time(raw) == '2026-11-06 23:49'
    assert raw == before
