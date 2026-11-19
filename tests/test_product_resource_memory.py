from copy import deepcopy

import pytest

from vstacklens.products.avi import CHECK_MATRIX as AVI
from vstacklens.products.check_policy import assess_check
from vstacklens.products.nsx import CHECK_MATRIX as NSX


def evaluate(values, product='nsx', complete=True, status='normal', owner=None):
    cid = 'nsx.resources' if product == 'nsx' else 'AVI-A3'
    definition = next(row for row in (NSX if product == 'nsx' else AVI) if row['id'] == cid)
    check = {'check_id': cid, 'title': '设备内部资源', 'status': status, 'values': values,
             'completeness': 'complete' if complete else 'partial', 'collected_at': '2026-11-07T00:00:00Z'}
    return assess_check(check, definition, {'product': product, 'target_id': 'node-1', **(owner or {})})['risk_assessment']


@pytest.mark.parametrize('percent,grade', [(80, None), (84.9, None), (85, 'P2'), (89.9, 'P2'), (90, 'P1'), (100, 'P1')])
def test_nsx_memory_uses_cpu_memory_boundaries(percent, grade):
    values = {'nodes': [{'node_id': 'node-1', 'mem_used': percent, 'mem_total': 100,
                         'file_systems': [{'mount': '/', 'used': 1, 'total': 100}]}]}
    before = deepcopy(values)
    result = evaluate(values)
    assert [f['level'] for f in result['findings']] == ([grade] if grade else [])
    assert result['state'] == ('problem' if grade else 'passed')
    assert '未取得 CPU 使用率，请在节点资源页面核对。' in result['limitations']
    assert values == before


def test_saved_nsx_memory_quantity_and_partition_evidence_are_both_preserved():
    result = evaluate({'nodes': [{'node_id': 'node-1', 'mem_used': 15606832, 'mem_total': 16349824,
                                 'units': {'memory_disk_filesystems': 'kilobytes'},
                                 'file_systems': [{'mount': '/var', 'used': 96, 'total': 100}]}]})
    memory, partition = result['findings']
    assert memory['level'] == 'P1'
    assert '95.5%（14.53 / 15.23 GiB）' in memory['fact']
    assert partition['level'] == 'P2' and '分区 /var 使用率 96.0%' in partition['fact']
    assert memory['object_id'] == partition['object_id'] == 'node-1'


@pytest.mark.parametrize('used,total', [(None, 100), (1, None), (1, 0), (-1, 100), (101, 100), (float('nan'), 100)])
def test_invalid_memory_does_not_pass_or_acquire_a_grade(used, total):
    result = evaluate({'nodes': [{'mem_used': used, 'mem_total': total}]})
    assert result['state'] == 'insufficient' and result['findings'] == []


def test_avi_cpu_memory_and_disk_use_their_own_boundaries():
    def metric(name, value, unit='PERCENT'):
        return {'metric_id': 'controller_stats.' + name, 'unit': unit, 'object_id': 'node-1',
                'samples': [{'timestamp': '2026-11-06T23:59:00Z', 'value': value}]}
    values = {'metrics': [metric('avg_cpu_usage', 100), metric('avg_disk_usage', 100), metric('avg_mem_usage', 95)]}
    result = evaluate(values, 'avi', complete=False, status='insufficient_data')
    compute, disk = result['findings']
    assert [compute['level'], disk['level']] == ['P1', 'P2']
    assert '内存使用率 95.0%' in compute['fact']
    assert 'CPU 使用率 100.0%' in compute['fact']
    assert '磁盘使用率 100.0%' in disk['fact']
    disk_only = evaluate({'metrics': [values['metrics'][1]]}, 'avi')
    assert [f['level'] for f in disk_only['findings']] == ['P2']
    assert evaluate({'metrics': [metric('avg_mem_usage', 95, 'UNKNOWN')]}, 'avi')['state'] == 'insufficient'


def test_cpu_only_observation_is_never_a_resource_pass():
    result = evaluate({'nodes': [{'cpu_cores': 4, 'load_average': [9, 9, 9]}]})
    assert result['state'] == 'insufficient' and not result['findings']
    assert '未取得 CPU 使用率，请在节点资源页面核对。' in result['limitations']


def test_memory_problem_uses_captured_node_name_and_retains_stable_id():
    node = '44280042-cd04-8981-1a4c-2b1bcc7d60b6'
    values = {'nodes': [{'node_id': node, 'mem_used': 95, 'mem_total': 100}]}
    before = deepcopy(values)
    result = evaluate(values, owner={'target_identity': {'node_uuid': node, 'hostname': 'nsx-manager'}})
    finding, = result['findings']
    assert finding['object_name'] == 'nsx-manager' and finding['object_id'] == node
    assert values == before


@pytest.mark.parametrize('product,cid', [('nsx', 'nsx.resources'), ('avi', 'AVI-A3')])
def test_resource_matrix_explains_cpu_memory_and_disk_thresholds(product, cid):
    definition = next(row for row in (NSX if product == 'nsx' else AVI) if row['id'] == cid)
    assert '80%' in definition['judgement_basis'] and '90%' in definition['judgement_basis']
    assert 'CPU' in definition['judgement_basis'] and '85%' in definition['judgement_basis']
    assert '不设置过载阈值' not in definition['judgement_basis']
