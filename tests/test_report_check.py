import json

import pytest

from vstacklens.reports.report_check import FORBIDDEN_PHRASES, ReportCheckError, audit_view, inspect_text, save_check


@pytest.mark.parametrize('text,code', [
    ('VSL-HOST-001', 'rule_id'), ('CAP-DEEP-001', 'rule_id'), ('AVI-A1', 'rule_id'),
    ('poweredOn', 'internal_value'), ('not_certified', 'internal_value'), ('2026-11-05T05:10:41Z', 'iso_time'),
    ('尚未采集', 'missing_wording'), ('不适用', 'missing_wording'), ('VMware Tools 需要安装', 'tools'),
    ('This check has failed', 'english_sentence'), ('E-29EEC72FD4A3', 'internal_evidence_id'),
    ('缺少记录。；请核对', 'punctuation'), ('VM 配置资源限制 资源限制', 'adjacent_phrase'),
    ('重复检查重复检查', 'adjacent_phrase'), ('已激活（已激活）', 'repeated_parenthesis'),
    ('对象：host-1037、vm-3048', 'internal_object_id'),
    ('对象：b4e1d0d1-9101-4273-8570-80056dd6c70b', 'uuid'), ('202\u200b6-10-17', 'invisible_character'),
    ('[敏感字段已隐藏]-shenji', 'legacy_mask'),
])
def test_forbidden_customer_text(text, code):
    assert code in {issue['code'] for issue in inspect_text(text)}


def test_model_names_proper_names_and_translated_enums_do_not_false_match():
    assert inspect_text('P408i / Intel Xeon Gold 6130 / vSAN / ESXi') == []
    assert audit_view({'status': 'not_certified', 'label': '需要核对', 'model': 'Ethernet Network Adapter X710'})['issues'] == []
    assert audit_view({'label': 'not_certified'})['issues']
    assert inspect_text('vm-104-backup · vCLS-b4e1d0d1-9101-4273-8570-80056dd6c70b') == []


def test_raw_log_time_exception_is_narrow():
    log = {'kind': 'log', 'text': '2026-11-05T05:10:41Z storage path changed', 'display': '2026-11-05 13:10'}
    assert audit_view({'evidence': [log]})['issues'] == []
    assert audit_view({'text': log['text']})['issues']
    assert audit_view({'evidence': [{'kind': 'log', 'text': 'VSL-HOST-001'}]})['issues']


def test_count_mismatch_is_saved_and_development_fails(tmp_path):
    record = audit_view({'title': '检查结论'}, html_counts={'P1': 2}, pdf_counts={'P1': 1})
    with pytest.raises(ReportCheckError):
        save_check(record, tmp_path, strict=True)
    assert json.loads((tmp_path / 'data/report_check.json').read_text('utf-8')) == record


def test_production_wording_warns_without_changing_the_view(tmp_path, caplog):
    view = {'title': '未采集'}
    record = save_check(audit_view(view), tmp_path, strict=False)
    assert record['issues'] and '文字检查' in caplog.text
    assert view == {'title': '未采集'}


def test_proper_hardware_names_in_findings_are_not_english_sentences():
    view = {'model': 'Broadcom NetXtreme Ethernet Controller',
            'items': [{'title': 'Broadcom NetXtreme Ethernet Controller 驱动需要核对'}]}
    assert audit_view(view)['issues'] == []
    view['items'].append({'title': 'This check has failed'})
    assert audit_view(view)['issues'][0]['code'] == 'english_sentence'
    compact = {'devices': [[0, 'nic', 'Intel Ethernet Network Adapter X710']],
               'text': 'Intel Ethernet Network Adapter X710 的完整发行包需要核对'}
    assert audit_view(compact)['issues'] == []


@pytest.mark.parametrize('phrase', FORBIDDEN_PHRASES)
def test_removed_boilerplate_cannot_return_to_the_customer_body(phrase):
    assert 'boilerplate' in {issue['code'] for issue in inspect_text(phrase + '。')}


def test_three_long_repeated_sentences_are_reported_without_grading_or_rewriting():
    sentence = '本次应结合该对象最近记录复核持续出现的性能波动。'
    original = {'sections': [{'advice': sentence} for _ in range(3)]}
    record = audit_view(original)
    assert any(issue['code'] == 'repeated_sentence' and issue['count'] == 3 for issue in record['issues'])
    assert original['sections'][0]['advice'] == sentence
    assert audit_view({'sections': original['sections'][:2]})['issues'] == []
    assert not inspect_text('短句。' * 3)
    assert audit_view({'objects': [{'object': sentence} for _ in range(3)]})['issues'] == []


def test_technical_commands_are_not_english_prose_and_other_checks_still_apply():
    assert inspect_text('esxcli system module get -m lsi_mr3') == []
    assert 'rule_id' in {issue['code'] for issue in inspect_text('esxcli system module get -m VSL-HOST-001')}
    assert 'boilerplate' in {issue['code'] for issue in audit_view({'impact': '只读核对不影响业务。'})['issues']}


def test_pdf_keeps_the_original_rule_provenance_limit_once_instead_of_three_copies(tmp_path):
    import json
    import os
    from pathlib import Path
    import subprocess
    import pymupdf
    from test_integrated_product_grades import graded_module
    from test_pdf_report import _report
    from test_product_reports import target
    from vstacklens.products.reporting import build_integrated_report
    from vstacklens.reports.pdf_report import PdfReportEngine
    from vstacklens.reports.customer_caliber import ensure_report
    from vstacklens.reports.html_package import HtmlReportPackageBuilder

    nsx, module = graded_module('nsx')
    original, context = _report()
    report = build_integrated_report('offline-provenance', [target('vcenter', 'vc'), nsx], [module],
                                     '离线综合报告', legacy_report=original)
    ensure_report(report)
    before = report.model_dump()
    pdf = PdfReportEngine().render(report, tmp_path / 'provenance.pdf', report_context=context)
    with pymupdf.open(pdf) as document:
        content = ''.join(''.join(page.get_text().split()) for page in document)
    sentence = '缺少当次完整规则或阈值证据；保留原结果，未按当前规则重新判断。'
    assert content.count(sentence) == 1
    html, _ = HtmlReportPackageBuilder().render(report, context, tmp_path / 'html')
    runtime = Path(os.environ.get('VSTACKLENS_TEST_NODE',
                   r'<本机路径>'))
    script = r'''
const {chromium}=require('playwright');const {pathToFileURL}=require('url');
(async()=>{const browser=await chromium.launch({channel:'msedge',headless:true});
try {const page=await browser.newPage();await page.route(/^https?:/,route=>route.abort());
await page.goto(pathToFileURL(process.argv[1]).href);await page.waitForSelector('h1');
console.log(JSON.stringify(await page.evaluate(()=>document.body.innerText)));
}finally{await browser.close();}})().catch(error=>{console.error(error);process.exitCode=1});
'''
    rendered = subprocess.run([str(runtime / 'bin/node.exe'), '-e', script, str(html)],
        env={**os.environ, 'NODE_PATH': str(runtime / 'node_modules')}, capture_output=True, text=True,
        encoding='utf-8', timeout=30)
    assert rendered.returncode == 0, rendered.stderr
    assert ''.join(json.loads(rendered.stdout).split()).count(sentence) == 1
    assert report.model_dump() == before
