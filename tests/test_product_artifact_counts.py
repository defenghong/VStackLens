import json
import pymupdf
import pytest

from test_integrated_product_grades import graded_module
from vstacklens.products.customer_text import audit_customer_view
from vstacklens.products.reporting import build_integrated_report, product_report_view
from vstacklens.reports.report_check import delivered_counts


def view():
    target, module = graded_module('nsx')
    return product_report_view(build_integrated_report('offline-counts', [target], [module], '计数文件核对'))


def pdf(path, counts):
    with pymupdf.open() as document:
        page = document.new_page()
        page.insert_text((25, 30), '总体结论：P1 %d 类、P2 %d 类、P3 %d 类。' % counts, fontname='china-s')
        document.save(path)
    return path


def html(path, counts):
    summary = '总体结论：P1 %d 类、P2 %d 类、P3 %d 类。' % counts
    payload = {'productReport': {'summary': summary, 'overall': {'counts': {'P1': 999, 'P2': 999, 'P3': 999}}}}
    path.write_text('<script id="report-data" type="application/json">' + json.dumps(payload) + '</script>', 'utf-8')
    return path


def test_no_pdf_is_null_and_explicit_even_if_the_model_has_counts():
    audit = audit_customer_view(view())
    assert audit['pdf_counts'] is None and audit['pdf_state'] == 'PDF 未生成'
    assert audit['html_counts'] is None and not audit['issues']


def test_counts_are_read_from_artifact_text_and_not_inferred_from_the_view(tmp_path):
    html_file = html(tmp_path / 'report.html', (1, 2, 3))
    pdf_file = pdf(tmp_path / 'report.pdf', (1, 2, 3))
    audit = audit_customer_view(view(), html_path=html_file, pdf_path=pdf_file)
    assert audit['html_counts'] == audit['pdf_counts'] == {'P1': 1, 'P2': 2, 'P3': 3}
    assert audit['pdf_state'] == '已从实际文件读取'
    assert audit['count_sources']['pdf']['sha256']


def test_actual_mismatch_and_unreadable_files_are_not_a_pass(tmp_path):
    html_file = html(tmp_path / 'report.html', (1, 2, 3))
    pdf_file = pdf(tmp_path / 'report.pdf', (1, 4, 3))
    audit = audit_customer_view(view(), html_path=html_file, pdf_path=pdf_file)
    assert any(issue['code'] == 'count_mismatch' for issue in audit['issues'])
    bad = tmp_path / 'invalid.pdf'
    bad.write_bytes(b'not a PDF')
    audit = audit_customer_view(view(), pdf_path=bad)
    assert audit['pdf_counts'] is None and audit['pdf_state'] == 'PDF 计数读取失败'
    assert any(issue['code'] == 'count_unreadable' for issue in audit['issues'])


def test_missing_pdf_does_not_receive_html_counts(tmp_path):
    audit = audit_customer_view(view(), html_path=html(tmp_path / 'report.html', (1, 2, 3)), pdf_path=tmp_path / 'missing.pdf')
    assert audit['html_counts'] == {'P1': 1, 'P2': 2, 'P3': 3}
    assert audit['pdf_counts'] is None and audit['pdf_state'] == 'PDF 未生成'


def test_formal_generators_publish_actual_counts_after_pdf_and_keep_null_before_it(tmp_path):
    from vstacklens.reports.exporter import ReportExportEngine
    from vstacklens.reports.html_package import HtmlReportPackageBuilder
    from vstacklens.reports.pdf_report import PdfReportEngine
    target, module = graded_module('nsx')
    report = build_integrated_report('offline-published-counts', [target], [module], '实际交付计数')
    html_file, _ = HtmlReportPackageBuilder().render(report, {}, tmp_path / 'output')
    audit_path = html_file.parent / 'data/report_check.json'
    before = json.loads(audit_path.read_text('utf-8'))
    assert before['html_counts'] is not None and before['pdf_counts'] is None
    ReportExportEngine().render(report, html_file.with_suffix('.docx'))
    pdf_file = PdfReportEngine().render(report, html_file.with_suffix('.pdf'))
    with pymupdf.open(pdf_file) as document:
        assert '本次选定目标与检查范围' in document[0].get_text()
        assert all('报告章节' not in page.get_text() for page in document)
        assert '工程附件可回查表中资料编号' in document[-1].get_text()
        assert '设备自身告警' in document[-1].get_text()
    after = json.loads(audit_path.read_text('utf-8'))
    assert after['pdf_counts'] == delivered_counts(pdf_file, 'pdf') == after['html_counts']
    assert before['contract_fingerprint'] == after['contract_fingerprint']


@pytest.mark.parametrize('failure', ['compile', 'publish'])
def test_failed_pdf_never_publishes_a_fabricated_successful_audit(tmp_path, monkeypatch, failure):
    import os
    from vstacklens.reports.html_package import HtmlReportPackageBuilder
    from vstacklens.reports.pdf_report import PdfReportEngine
    target, module = graded_module('nsx')
    report = build_integrated_report('offline-failed-counts', [target], [module], '失败交付计数')
    html_file, _ = HtmlReportPackageBuilder().render(report, {}, tmp_path / 'output')
    audit_path = html_file.parent / 'data/report_check.json'
    before = audit_path.read_bytes()
    if failure == 'compile':
        def compile_failure(*args, **kwargs):
            raise RuntimeError('offline compiler failure')
        monkeypatch.setattr(PdfReportEngine, '_render', compile_failure)
    else:
        original = os.rename
        def denied(source, destination, *args, **kwargs):
            if str(source).endswith('.pdf'):
                raise PermissionError('offline publication denied')
            return original(source, destination, *args, **kwargs)
        monkeypatch.setattr(os, 'rename', denied)
    with pytest.raises((RuntimeError, PermissionError)):
        PdfReportEngine().render(report, html_file.with_suffix('.pdf'))
    assert not html_file.with_suffix('.pdf').exists()
    assert audit_path.read_bytes() == before
    assert json.loads(before)['pdf_counts'] is None
