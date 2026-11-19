"""RX-08: real long-token layout and protected inline values coexist."""
from docx.oxml.ns import qn

from test_rx_word_tables import writer, table


def test_long_identifier_wraps_in_its_actual_column(writer):
    value = 'very-long-resource-identifier-without-any-whitespace-' * 8
    node = table(['对象', '说明'], [[value, '普通说明']], [1, 2])
    writer.table(node)
    cell = writer.document.tables[-1].rows[-1].cells[0]
    wrapping = cell._tc.find('.//' + qn('w:wordWrap'))
    assert wrapping is not None and wrapping.get(qn('w:val')) == 'off'
    assert cell._tc.tcPr.find(qn('w:noWrap')) is None
    assert cell.text == value
    assert writer.lines(value, 150) > 1


def test_mixed_long_path_keeps_dates_units_and_ip_as_atomic_runs(writer):
    path = '/very-long-unspaced-path-component/' * 12
    value = path + '，日期2025-10-02，限制7200 MHz，IP：192.0.2.111。'
    writer.table(table(['对象', '说明'], [['对象', value]], [1, 2]))
    cell = writer.document.tables[-1].rows[-1].cells[1]
    wrapping = cell._tc.find('.//' + qn('w:wordWrap'))
    assert wrapping is not None and wrapping.get(qn('w:val')) == 'off'
    assert cell.text == value
    fitted = [run for run in cell._tc.findall('.//' + qn('w:r'))
              if run.find('./' + qn('w:rPr') + '/' + qn('w:fitText')) is not None]
    assert [''.join(t.text or '' for t in run.findall(qn('w:t'))) for run in fitted] == [
        '2025-10-02', '7200 MHz', '192.0.2.111']


def test_protected_value_does_not_enable_character_breaking(writer):
    for value in ('2025-10-02', '7200 MHz', '192.0.2.111', '255.255.255.0',
                  '21930508', '24784741', '7.0.3', '2026-11-15 16:58:04', '10 Gbit/s'):
        assert not writer.wrap_long_tokens(value, 45)


def test_path_spanning_multiple_protected_values_still_wraps(writer):
    value = r'C:\ab\2025-10-02\cd\192.0.2.111\ef'
    assert writer.wrap_long_tokens(value, 120)
    writer.table(table(['对象', '说明'], [[value, '普通说明']], [1, 2]))
    cell = writer.document.tables[-1].rows[-1].cells[0]
    assert cell._tc.find('.//' + qn('w:wordWrap')) is not None
    assert cell.text == value


def test_line_estimate_respects_atomic_group_and_fitted_width(writer, monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(writer, 'metrics', SimpleNamespace(text_length=lambda text, fontsize: len(text) * 5))
    # Character breaking would put half the date on the first line. Fitted
    # dates move as a whole, leaving enough text for a third line here.
    value = '前' * 8 + '2025-10-02' + '后' * 8
    assert writer.lines(value, 82, fit_atoms=True) == 3
    # The actual fitted run is clamped to the narrow cell, hence one line.
    assert writer.lines('255.255.255.255', 50, fit_atoms=True) == 1


def test_tall_wrapped_short_appendix_can_share_previous_page(writer):
    rows = [[f'vm-{i}', '集群 / 主机', '未记录关机时间\n需要业务确认'] for i in range(11)]
    writer.table(table(['对象', '集群 / 主机', '关机时长'], rows, [3, 4, 1]), appendix=True)
    generated = writer.document.tables
    assert len(generated) >= 2
    data = [[cell.text for cell in row.cells] for t in generated for row in t.rows
            if row._tr.trPr.find(qn('w:tblHeader')) is None]
    assert data == rows
    first_data = [row for row in generated[0].rows if row._tr.trPr.find(qn('w:tblHeader')) is None]
    assert 0 < len(first_data) < len(rows)
    for t in generated:
        assert any([cell.text for cell in row.cells] == ['对象', '集群 / 主机', '关机时长']
                   and row._tr.trPr.find(qn('w:tblHeader')) is not None for row in t.rows)


def test_problem_field_moves_a_value_with_its_unit(writer):
    from vstacklens.reports.document_word_visual import VisualWordWriter

    visual = VisualWordWriter(writer.engine, writer.report, writer.model)
    text = '虚拟机 CPU 限制：7200 MHz。'
    paragraph = visual.labeled('当前值', text)
    fitted = [run.text for run in paragraph.runs
              if run._r.find('./' + qn('w:rPr') + '/' + qn('w:fitText')) is not None]
    assert fitted == ['7200 MHz']
    assert paragraph.text == '当前值：\t' + text
