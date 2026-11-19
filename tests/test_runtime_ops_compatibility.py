from copy import deepcopy
from datetime import datetime, timezone

from vstacklens.hcl.freshness import assess_freshness
from vstacklens.reports.compatibility import _collection_limits, _optional_upgrades, _date
from vstacklens.upgrade_compat.recommendations import recommend_driver


def test_pacific_time_and_stale_boundary_are_correct():
    updated = 'August 22, 2026, 12:43 PM PDT'
    parsed = assess_freshness(updated, now=datetime(2026, 8, 23, tzinfo=timezone.utc))
    assert parsed.updated_at.hour == 19
    assert assess_freshness('2026-01-01T00:00:00Z', now=datetime(2026, 4, 2, tzinfo=timezone.utc)).critical
    assert _date({'json_updated_time': updated, 'downloaded_at': '2026-11-08'}) == '2026-08-22'
    assert _date({'downloaded_at': '2026-11-08'}) == '资料不足'


def test_unknown_source_date_never_confuses_import_date_with_update_date():
    from test_compatibility_report import compatibility_payload
    from vstacklens.reports.compatibility import build_compatibility_view
    payload = compatibility_payload()
    payload['data_versions']['vcg'] = {'available': True, 'json_updated_time': None,
                                       'downloaded_at': '2026-11-08T18:21:22+00:00'}
    view = build_compatibility_view(payload)
    assert view['meta']['data_dates']['vcg'] == '资料不足'
    assert any('记录的导入日期为 2026-11-08' in line and '不代表数据更新时间' in line
               for line in view['scope']['limitations'])
    payload['data_versions']['vcg']['downloaded_at'] = '2026-99-99'
    view = build_compatibility_view(payload)
    assert any('无法确认数据新旧' in line for line in view['scope']['limitations'])


def test_source_conflict_warning_is_not_claimed_as_verified():
    result = _collection_limits({'collection_warnings': [{'status': 'field_source_conflict'}]})
    assert '不等同已确认冲突' in result[0]


def test_ambiguous_catalog_version_is_retained_without_numeric_upgrade_claim():
    versions = ['4.1.14.0-4vmw', '4.1.15.0-4vmw', '34.1.15.0-4vmw']
    device = {'category': 'nic', 'model': 'BCM5720', 'host': 'host-a', 'driver_name': 'ntg3',
              'driver_version': '4.1.15.0', 'matches': {'vcg': {'certified_driver_versions': versions}}}
    second = deepcopy(device)
    second['host'] = 'host-b'
    rows = _optional_upgrades([device, second], [{'code': 'O'}, {'code': 'O'}], {'host-a': 'Server A', 'host-b': 'Server B'})
    assert len(rows) == 2 and {row['server'] for row in rows} == {'Server A', 'Server B'}
    assert all(row['latest'] == '34.1.15.0-4vmw' and '按兼容性数据原文' in row['note'] for row in rows)
    assert recommend_driver(device, [device], {'host-a': 'Server A'})['version'] != '34.1.15.0-4vmw'


def test_stale_catalog_changes_judgment_wording_without_changing_model_identity():
    from test_compatibility_report import compatibility_payload
    from vstacklens.reports.compatibility import build_compatibility_view
    payload = compatibility_payload()
    payload['data_versions']['vcg']['json_updated_time'] = '2025-01-01T00:00:00Z'
    device = payload['device_results'][0]
    device['model'] = '离线设备 未认证 特殊名称'
    device['matches']['vcg']['status'] = 'NOT_CERTIFIED'
    original = deepcopy(payload)
    view = build_compatibility_view(payload)
    assert payload == original
    assert view['devices'][0][2] == '离线设备 未认证 特殊名称'
    assert any('需按最新兼容性数据复核' in value for value in view['notes'])
    assert any('2025-01-01' in value for value in view['scope']['limitations'])
