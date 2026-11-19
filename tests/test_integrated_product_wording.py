from copy import deepcopy
import json

import pytest

from test_integrated_product_grades import graded_module
from test_product_reports import legacy_report, target
from vstacklens.products.customer_text import client_text, audit_customer_view
from vstacklens.products.reporting import build_integrated_report, product_report_view
from vstacklens.reports.html_package import HtmlReportPackageBuilder
from vstacklens.reports.report_check import ReportCheckError


def report_for_wording():
    t, module = graded_module('nsx')
    return build_integrated_report('offline-run-wording', [target('vcenter', 'vc'), t], [module],
                                   '离线虚拟化巡检-测试环境（含NSX）-20261106-1910', legacy_report=legacy_report())


def test_n04_product_client_contract_has_chinese_states_and_times_without_mutating_evidence():
    report = report_for_wording()
    before = deepcopy(report.product_modules)
    view = product_report_view(report)
    assert audit_customer_view(view)['issues'] == []
    serialized = json.dumps(audit_customer_view(view), ensure_ascii=False)
    assert 'count_mismatch' not in serialized
    assert report.product_modules == before
    assert client_text('2026-11-05T05:10:41Z · OPER_DOWN · 未采集') == '2026-11-05 13:10 · 运行异常 · 资料不足'
    assert client_text('2026-99-99T05:10:41Z').startswith('资料不足')
    assert client_text('AVI-C4 运行状态') == '该项检查 运行状态'
    assert client_text('A100 GPU') == 'A100 GPU'
    assert client_text('A1 公司', identifier=True) == 'A1 公司'
    assert client_text('B1 机房', identifier=True) == 'B1 机房'
    assert client_text('NSX-A1', identifier=True) == 'NSX-A1'
    assert client_text('A1 版本信息') == '版本信息'


def test_new_integrated_html_is_self_contained_and_has_a_saved_wording_audit(tmp_path):
    report = report_for_wording()
    html, _ = HtmlReportPackageBuilder().render(report, {}, tmp_path / 'report')
    text = html.read_text('utf-8')
    assert '<script src="assets/report.js"' not in text
    assert '<link rel="stylesheet" href="assets/report.css"' not in text
    audit = json.loads((html.parent / 'data/report_check.json').read_text('utf-8'))
    assert audit['issues'] == []
    assert audit['html_counts'] is not None and audit['pdf_counts'] is None
    assert audit['pdf_state'] == 'PDF 未生成'


def test_wording_failure_in_development_blocks_new_client_files(tmp_path):
    report = report_for_wording()
    report.product_modules[0]['checks'][0]['summary'] = 'VSL-SECRET-001 is not customer wording'
    # A problem fact is part of the visible decision, not merely source metadata.
    report.product_modules[0]['checks'][0]['risk_assessment']['findings'][0]['fact'] = 'unexpected english sentence here'
    with pytest.raises(ReportCheckError):
        HtmlReportPackageBuilder().render(report, {}, tmp_path / 'blocked')
    assert not list(tmp_path.rglob('*.html'))


def test_native_alerts_keep_original_severity_in_evidence_but_translate_client_tables():
    report = report_for_wording()
    report.product_modules[0]['native_alerts'] = [{'object_name': '脱敏对象', 'severity': 'CRITICAL',
                                                 'status': 'OPEN', 'description': '已保存原生告警'}]
    original = deepcopy(report.product_modules)
    view = product_report_view(report)
    table = next(t for t in view['sections'][0]['body']['tables'] if t['title'].startswith('设备自身告警'))
    assert table['rows'][0][2:4] == ['严重', '1 条']
    assert '状态：活动（待解决）' in table['rows'][0][4]
    assert report.product_modules[0]['native_alerts'][0]['status'] == 'OPEN'
    assert view['overall']['counts']['P1'] == 1
    assert report.product_modules == original


def test_human_readable_references_are_unique_and_locatable_in_the_engineering_attachment():
    from vstacklens.products.reporting import build_product_evidence
    report = report_for_wording()
    view = product_report_view(report)
    evidence = build_product_evidence(report)
    labels = {entry['display_ref']: entry['evidence_id'] for entry in evidence['record_index']}
    assert len(labels) == len(evidence['record_index'])
    for section in view['sections']:
        for original, visible in section['body']['display_refs'].items():
            assert labels[visible] == original


def test_entity_name_prefixes_are_not_cleaned_as_check_codes_in_the_frozen_title_or_customer():
    from vstacklens.application.report_names import report_name
    from datetime import datetime
    report = report_for_wording()
    report.customer_info.customer_name = 'A1 公司'
    report.report_info.report_title = report_name('A1 公司', 'B1 机房', products=['nsx'], now=datetime(2026, 11, 6, 19, 10))
    report.product_modules[0]['target_name'] = 'B1 机房'
    view = product_report_view(report)
    assert view['title'] == report.report_info.report_title
    assert view['customer'] == 'A1 公司' and view['sections'][0]['name'] == 'B1 机房'
