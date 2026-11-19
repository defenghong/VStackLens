"""Passed report labels describe the successful check without changing results."""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import re

import pytest

from vstacklens.reports.customer_caliber import DENIED_RULES
from vstacklens.reports.customer_names import customer_passed_check_name, customer_issue_name
from vstacklens.reports.customer_view import shared_passed_checks
from vstacklens.reports.html_package import HtmlReportPackageBuilder
from vstacklens.rules.rulepack_loader import RulePackLoader


@pytest.mark.parametrize('identifier,stored,expected', [
    ('VSL-VC-001', 'vCenter 连接失败', 'vCenter 连接正常'),
    ('VSL-DS-002', 'Datastore 不可访问', '数据存储均可访问'),
    ('VSL-CL-001', '集群 HA 未启用', '集群已启用高可用'),
    ('VSL-HOST-024', 'ESXi 主机硬件健康状态异常', '已读取的主机硬件部件状态正常'),
    ('VSL-HOST-030', 'ESXi 主机近期发生非计划重启', '未发现已确认的主机非计划重启'),
    ('VSL-VM-018', '存在关机的虚拟机', '未发现需关注的关机虚拟机'),
    ('VSAN-RESYNC', 'vSAN 重同步状态', 'vSAN 数据重同步状态已核对'),
    ('VSAN-NETWORK', 'vSAN VMkernel 配置核对', 'vSAN 存储网络接口配置已核对'),
])
def test_positive_labels_keep_the_success_meaning(identifier, stored, expected):
    assert customer_passed_check_name(identifier, stored) == expected


def test_all_customer_standard_checks_have_chinese_pass_names():
    rules = RulePackLoader().load_raw(Path(__file__).resolve().parents[1] / 'rulepacks' / 'builtin-vsphere-v1')
    reportable = [rule for rule in rules if rule['rule_id'] not in DENIED_RULES and rule['risk_level'] in {'P1', 'P2', 'P3'}]
    assert len(reportable) > 50
    for rule in reportable:
        label = customer_passed_check_name(rule['rule_id'], rule['report_fields']['title_zh'])
        assert label != '其他检查通过', rule['rule_id']
        assert not re.search(r'连接失败|不可访问|未启用|状态异常|使用率过高|有效期需关注', label), label
        plain = label.replace('vCenter', '').replace('ESXi', '').replace('vSAN', '')
        assert not re.search(r'[A-Za-z]', plain), label
        assert 'VSL-' not in label


def test_shared_passed_names_keep_saved_selection_grades_and_source(monkeypatch):
    checks = [
        {'rule_id': 'VSL-VC-001', 'rule_name': 'vCenter 连接失败', 'risk_level': 'P1', 'passed': 2},
        {'rule_id': 'VSL-DS-002', 'rule_name': 'Datastore 不可访问', 'risk_level': 'P1', 'passed': 3},
        {'rule_id': 'VSL-CL-001', 'rule_name': '集群 HA 未启用', 'risk_level': 'P2', 'passed': 1, 'failed': 1},
        {'rule_id': 'VSL-HOST-024', 'rule_name': '硬件健康状态异常', 'risk_level': 'P3', 'passed': 3, 'unavailable': 1},
        {'rule_id': 'VSL-VC-005', 'rule_name': '证书即将过期', 'risk_level': 'P2', 'passed': 1, 'error': 1},
        {'rule_id': 'VSL-VM-018', 'rule_name': '存在关机的虚拟机', 'risk_level': 'P3', 'not_applicable': 1},
        {'rule_id': 'VSL-HOST-013', 'rule_name': '日志配置不完整', 'risk_level': 'P3', 'passed': 1},
        {'rule_id': 'VSL-VM-015', 'rule_name': '虚拟机硬件版本过旧', 'risk_level': 'P4', 'passed': 1},
    ]
    vsan = {'report_categories': [
        {'category_id': 'VSAN-NETWORK', 'title': 'vSAN VMkernel 配置核对', 'status': '正常', 'risk_level': ''},
        {'category_id': 'VSAN-RESYNC', 'title': 'vSAN 重同步状态', 'status': '正常', 'risk_level': ''},
        {'category_id': 'VSAN-DISK', 'title': 'vSAN 磁盘与磁盘组', 'status': '需关注', 'risk_level': 'P1'},
    ]}
    before = deepcopy((checks, vsan))
    monkeypatch.setattr('vstacklens.reports.customer_caliber.approved_result_projection',
                        lambda *_: {'rule_checklist': checks})
    output = shared_passed_checks(SimpleNamespace(), [], vsan)
    assert [(item['rule_id'], item['level']) for item in output] == [
        ('VSL-VC-001', 'P1'), ('VSL-DS-002', 'P1'), ('VSAN-NETWORK', ''), ('VSAN-RESYNC', ''),
    ]
    assert [item['label'] for item in output] == [
        'vCenter 连接正常', '数据存储均可访问', 'vSAN 存储网络接口配置已核对', 'vSAN 数据重同步状态已核对',
    ]
    assert (checks, vsan) == before


def test_legacy_html_uses_success_names_with_or_without_rule_ids():
    context = {'rule_checklist': [
        {'rule_id': 'VSL-VC-001', 'rule_name': 'vCenter 连接失败', 'passed': 1},
        {'rule_name': 'Datastore 不可访问', 'passed': 1},
        {'rule_name': '集群 HA 未启用', 'passed': 1},
        {'rule_id': 'VSL-DS-001', 'rule_name': 'Datastore capacity high', 'passed': 1},
        {'rule_name': '未知英文字段 raw_state failed', 'passed': 1},
        {'rule_id': 'VSL-VC-005', 'rule_name': '证书即将过期', 'passed': 1, 'unavailable': 1},
    ]}
    before = deepcopy(context)
    assert HtmlReportPackageBuilder()._single_page_passed_checks(context) == [
        'vCenter 连接正常', '数据存储均可访问', '集群已启用高可用', '数据存储容量使用率符合要求', '其他检查通过',
    ]
    assert context == before


def test_finding_titles_are_independent_of_passed_labels():
    assert customer_issue_name('VSL-CL-001') == '集群 HA 未启用'
    assert customer_passed_check_name('VSL-CL-001') == '集群已启用高可用'
