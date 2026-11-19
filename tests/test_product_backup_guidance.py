from copy import deepcopy

import pytest

from vstacklens.products.backup_guidance import backup_guidance
from test_product_risk_policy import assessed, grades


@pytest.mark.parametrize('product,cid,values', [
    ('nsx', 'nsx.backup', {'backup_enabled': False}),
    ('avi', 'AVI-A7', {'automatic_backup_enabled': False, 'backup_configuration_verified': True}),
])
def test_verified_unconfigured_backup_has_concrete_impact_and_safe_steps(product, cid, values):
    before = deepcopy(values)
    result = assessed(cid, values)
    finding, = result['risk_assessment']['findings']
    assert finding['level'] == 'P3'
    assert '无法从备份恢复配置' in finding['impact']
    assert '手动执行一次备份' in finding['recommendation']
    assert '自动备份计划' in ' '.join(finding['steps'])
    assert '配置备份不影响业务' in finding['steps'][-1]
    assert values == before


def test_nsx_backup_location_and_sftp_are_specific():
    copy = backup_guidance({'backup_enabled': False}, 'nsx')
    assert 'SFTP' in copy['recommendation']
    assert '系统 > 备份和还原' in copy['steps'][0]


@pytest.mark.parametrize('values,history', [
    ({'backup_enabled': True, 'latest_success': {'end_time': '2026-11-01T12:30:00Z'}}, '2026-11-01 12:30'),
    ({'backup_enabled': True, 'backup_history_complete': True}, '没有成功记录'),
    ({'backup_enabled': True}, '未取得成功记录'),
    ({'automatic_backup_enabled': False, 'backup_configuration_verified': False}, '未取得成功记录'),
])
def test_configured_or_unverified_backup_is_not_described_as_unconfigured(values, history):
    copy = backup_guidance(values, 'avi')
    assert copy['unconfigured'] is False and history in copy['history']
    assert '无法从备份恢复' not in copy['impact']
    assert '配置SFTP' not in copy['recommendation']


def test_backup_without_success_evidence_does_not_acquire_a_new_grade():
    assert grades(assessed('AVI-A7', {'automatic_backup_enabled': True}, 'insufficient_data')) == []
