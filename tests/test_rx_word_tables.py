"""Word table layout retains source text and native repeating column headers."""
from copy import deepcopy

import pytest
from docx.oxml.ns import qn

from vstacklens.reports.docx_report import DocxReportEngine
from vstacklens.reports.document_model import get_document
from vstacklens.reports.document_word import WordDocumentWriter


@pytest.fixture
def writer():
    from test_pdf_report import _report
    report, context = _report()
    return WordDocumentWriter(DocxReportEngine(), report, get_document(report, context))


def table(headers, rows, weights):
    return {'id': 'test-table', 'title': '测试表', 'letter': 'A', 'headers': headers,
            'weights': weights, 'rows': [
                {'id': f'r{index}', 'key': f'k{index}', 'cells': row}
                for index, row in enumerate(rows)]}


@pytest.mark.parametrize('headers,values,weights', [
    (['虚拟机', '集群 / 主机', 'CPU 预留', '内存预留', 'CPU 限制', '内存限制'],
     ['alan-dev01', 'Infra_Org', '0 MHz', '0 MB', '7200 MHz', '无限制'], [2, 3, 1, 1, 1, 1]),
    (['主机', '接口', 'IP', '子网', '网络', '交换机', 'MTU'],
     ['192.0.2.64', 'vmk1', '198.51.100.71', '255.255.255.0', 'VMkernel', 'vSwitch0', '1,500'],
     [2, 1, 2, 1, 3, 2, 1]),
    (['对象名称', '集群 / 主机', 'ESXi 版本', '构建号', '创建时间', '实际速率'],
     ['主机-01', '合成集群', '7.0.3', '21930508', '2026-11-15 16:58:04', '10 Gbit/s'],
     [2, 3, 1, 1, 1, 1]),
])
def test_atomic_cell_values_fit_without_changing_source_text(writer, headers, values, weights):
    node = table(headers, [values], weights)
    original = deepcopy(node)
    writer.table(node)
    generated = writer.document.tables[-1]
    assert node == original
    assert [cell.text for cell in generated.rows[-1].cells] == values
    grid = [int(column.get(qn('w:w'))) / 20 for column in generated._tbl.tblGrid]
    assert sum(grid) <= writer.width
    for index, value in enumerate(values):
        if value in {'7200 MHz', '0 MHz', '0 MB', '192.0.2.64', '198.51.100.71', '255.255.255.0', 'vmk1', '1,500',
                     '7.0.3', '21930508', '2026-11-15 16:58:04', '10 Gbit/s'}:
            assert generated.rows[-1].cells[index]._tc.tcPr.find(qn('w:noWrap')) is not None
            assert writer.metrics.text_length(value, fontsize=10.5) + 12 <= grid[index]


def test_sentence_column_gets_room_and_dates_keep_exact_characters(writer):
    values = ['ESXi 7.0（2 台主机）', '截至2025-10-02，限制 7200 MHz；管理地址192.0.2.111。']
    node = table(['对象名称', '关键值'], [values], [2, 1])
    writer.table(node)
    generated = writer.document.tables[-1]
    widths = [int(column.get(qn('w:w'))) for column in generated._tbl.tblGrid]
    assert widths[1] > widths[0]
    assert generated.rows[-1].cells[1].text == values[1]
    # Character wrapping overrides caused dates in mixed Chinese/Latin text
    # to break inside the numeric date in Microsoft Word.
    assert not generated._tbl.findall('.//' + qn('w:wordWrap'))
    atom_runs = [run for run in generated.rows[-1].cells[1]._tc.findall('.//' + qn('w:r'))
                 if run.find('./' + qn('w:rPr') + '/' + qn('w:fitText')) is not None]
    assert [''.join(node.text or '' for node in run.findall(qn('w:t'))) for run in atom_runs] == [
        '2025-10-02', '7200 MHz', '192.0.2.111']
    # Inline sizing groups must not alter the identity of the row bookmark.
    starts = [node.get(qn('w:id')) for node in generated._tbl.findall('.//' + qn('w:bookmarkStart'))]
    ends = [node.get(qn('w:id')) for node in generated._tbl.findall('.//' + qn('w:bookmarkEnd'))]
    assert starts == ends


def test_every_appendix_fragment_has_contiguous_repeating_column_headers(writer):
    headers = ['虚拟机', '集群 / 主机', '电源状态', 'vCPU', '虚拟磁盘容量', '已占用存储']
    rows = [[f'vm-{index}', '集群 / 主机', '已开机', '4', '200 GB', '30 GB'] for index in range(80)]
    writer.table(table(headers, rows, [2, 3, 1, 1, 1, 1]), appendix=True)
    seen = []
    for generated in writer.document.tables:
        header_rows = []
        body_started = False
        for row in generated.rows:
            repeated = row._tr.trPr.find(qn('w:tblHeader')) is not None
            if repeated:
                assert not body_started
                header_rows.append(len(header_rows))
            else:
                body_started = True
                seen.append([cell.text for cell in row.cells])
        assert header_rows
        column_header = next(row for row in generated.rows if [cell.text for cell in row.cells] == headers)
        assert column_header._tr.trPr.find(qn('w:tblHeader')) is not None
        assert generated.rows[0]._tr.trPr.find(qn('w:tblHeader')) is not None
    assert seen == rows


def test_overconstrained_table_stays_inside_page_and_fitted_atoms_inside_cells(writer):
    values = ['255.255.255.255'] * 7
    writer.table(table([f'地址{i+1}' for i in range(7)], [values], [2, 1, 2, 1, 3, 2, 1]))
    generated = writer.document.tables[-1]
    grid = [int(column.get(qn('w:w'))) for column in generated._tbl.tblGrid]
    assert sum(grid) <= int(writer.width * 20)
    assert max(grid) - min(grid) <= 1
    assert [cell.text for cell in generated.rows[-1].cells] == values
    for width, cell in zip(grid, generated.rows[-1].cells):
        fit = cell._tc.find('.//' + qn('w:fitText'))
        assert fit is not None
        assert int(fit.get(qn('w:val'))) <= width - 240 + 1
