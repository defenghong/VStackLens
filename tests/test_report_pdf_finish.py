from copy import deepcopy
import re

import pymupdf

from test_deep_report_view import real_log_analysis
from test_integrated_product_grades import graded_module
from test_product_reports import legacy_report, target
from vstacklens.products.reporting import build_integrated_report
from vstacklens.reports.deep_view import build_deep_view
from vstacklens.reports.deep_inspection import render_deep_pdf
from vstacklens.reports.pdf_report import PdfReportEngine


def compact(value):
    return re.sub(r'\s|\u200b', '', value)


def test_g03_short_finding_title_body_and_steps_stay_on_the_same_page(tmp_path):
    dataset, analysis = real_log_analysis()
    view = build_deep_view(analysis, dataset)
    view['findings'][0]['effect'] = '离线示例：该存储的请求存在同期延迟记录。'
    view['findings'][0]['steps'] = [{'text': '核对示例存储的近期延迟样本。', 'businessText': '此示例步骤为只读核对。'}]
    path = render_deep_pdf(view, tmp_path / 'deep.pdf')
    with pymupdf.open(path) as document:
        detail = [compact(page.get_text()) for page in document if '发现1：' in compact(page.get_text())]
        assert len(detail) == 1
        assert '现象：' in detail[0] and '影响：' in detail[0] and '处理步骤' in detail[0]


def test_g03_long_finding_flows_at_readable_size_and_repeats_its_own_name(tmp_path):
    dataset, analysis = real_log_analysis()
    view = build_deep_view(analysis, dataset)
    view['findings'][0]['title'] = '离线长证据分页核对'
    view['findings'][0]['symptom'] = ''.join(f'离线对象 {index} 的长证据保留完整事实，不删减明细。' for index in range(170))
    view['findings'][0]['advice'] = ''.join(f'在管理页面按对象 {index} 的保存证据复核当前状态。' for index in range(20))
    before = deepcopy(view)
    path = render_deep_pdf(view, tmp_path / 'deep-long.pdf')
    with pymupdf.open(path) as document:
        evidence_pages = [page for page in document if '不删减明细' in page.get_text()]
        assert len(evidence_pages) >= 2
        assert all('离线长证据分页核对' in page.get_text() for page in evidence_pages)
        sizes = [span['size'] for page in evidence_pages for block in page.get_text('dict')['blocks']
                 for line in block.get('lines', []) for span in line['spans'] if '证据' in span['text']]
        assert min(sizes) >= 10
        assert all(abs(page.rect.width - 841.89) < 1 and abs(page.rect.height - 595.28) < 1 for page in document)
    assert view == before


def test_g03_integrated_vcenter_cover_cannot_split_after_the_product_overview(tmp_path):
    t, module = graded_module('nsx')
    report = build_integrated_report('offline-cover', [target('vcenter', 'vc'), t], [module],
        '离线虚拟化巡检-环境（含NSX）-20261106-1920', legacy_report=legacy_report())
    path = PdfReportEngine().render(report, tmp_path / 'combined.pdf')
    with pymupdf.open(path) as document:
        cover_pages = [page.get_text() for page in document if '客户交付报告' in page.get_text()]
        assert len(cover_pages) == 1 and '执行摘要' in cover_pages[0]
        assert '目标 ID：' not in ''.join(page.get_text() for page in document)
