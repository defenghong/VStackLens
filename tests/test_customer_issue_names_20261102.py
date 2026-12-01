"""Customer issue names must not fall back to internal rule identifiers."""
import logging
import re
from pathlib import Path

import pytest

from vstacklens.reports.customer_names import customer_issue_name, hide_rule_ids
from vstacklens.reports.customer_caliber import yaml_rules


# Match complete IDs, including legacy localized prefixes, without treating
# every occurrence of a directory prefix such as "vsl-tmp" as a rule.
VISIBLE_RULE_ID = re.compile(r'(?<![a-z0-9_])VSL-(?:[^\W\d_]+-)*[0-9]+(?![a-z0-9_])', re.I)


def test_visible_rule_id_check_distinguishes_path_and_id(tmp_path, qt_application_lifetime):
    from PySide6.QtWidgets import QLabel

    label = QLabel(str(tmp_path / 'vsl-tmp' / 'reports'))
    assert VISIBLE_RULE_ID.search(label.text()) is None
    label.setText('检查VSL-123和VSL-虚拟机-006')
    assert VISIBLE_RULE_ID.findall(label.text()) == ['VSL-123', 'VSL-虚拟机-006']


def test_current_rule_title_takes_precedence_over_saved_id_and_english_name():
    rule_id = 'VSL-CL-001'
    expected = yaml_rules()[rule_id]['report_fields']['title_zh']
    assert customer_issue_name(rule_id, rule_id) == expected
    assert customer_issue_name(rule_id, 'obsolete internal name') == expected
    assert customer_issue_name(rule_id, rule_id, prefer_check_name=True) == yaml_rules()[rule_id]['report_fields']['check_name_zh']


def test_risk_current_value_describes_ha_state_without_reversing_the_observation():
    from types import SimpleNamespace
    from vstacklens.desktop.presentation import current_sentence
    item = SimpleNamespace(rule_id='VSL-CL-001', rule_name='集群 HA 未启用', title='集群 HA 未启用',
                           current_observed='否', expected_state='是', raw_evidence={})
    assert current_sentence(item) == '集群 HA 状态 未启用，建议启用。'


def test_merged_category_title_only_when_multiple_rules_contribute():
    assert customer_issue_name('VSL-HOST-002', '旧名称', category_title='ESXi 高权限管理服务开启',
                               source_rule_ids=['VSL-HOST-002', 'VSL-HOST-016']) == 'ESXi 高权限管理服务开启'
    assert customer_issue_name('VSL-HOST-002', '旧名称', category_title='合并类别',
                               source_rule_ids=['VSL-HOST-002']) == yaml_rules()['VSL-HOST-002']['report_fields']['title_zh']


def test_unknown_rule_uses_saved_chinese_or_logs_generic_fallback(caplog):
    assert customer_issue_name('VSL-TEST-83001', '已有中文检查名称') == '已有中文检查名称'
    with caplog.at_level(logging.WARNING):
        assert customer_issue_name('VSL-TEST-83002', 'internal_only_name') == '未命名检查项'
    assert 'VSL-TEST-83002' in caplog.text
    assert 'VSL-' not in hide_rule_ids('问题 VSL-CL-001 / VSL-TEST-83003 / VSL-虚拟机-006')
    assert hide_rule_ids('VSL-虚拟机-006') == customer_issue_name('VSL-VM-006')


def test_visible_desktop_pages_hide_legacy_rule_ids(tmp_path, monkeypatch, qt_application_lifetime):
    from PySide6.QtWidgets import (QAbstractButton, QComboBox, QLabel, QLineEdit, QListWidget,
                                   QPlainTextEdit, QTableWidget, QTabWidget, QTextEdit,
                                   QTreeWidget, QTreeWidgetItemIterator, QWidget)
    from vstacklens.application import DesktopInspectionConfig, InspectionService
    from vstacklens.db.connection import connect
    from vstacklens.desktop.app import MainWindow
    from test_desktop_async_refresh import pump
    from test_m1_end_to_end import FIXTURES, ROOT, run_fixture

    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'local'))
    monkeypatch.setenv('APPDATA', str(tmp_path / 'roaming'))
    db = tmp_path / 'legacy.db'
    run_fixture(db, FIXTURES / 'inventory_fail.json', tmp_path / 'first.html')
    run_fixture(db, FIXTURES / 'inventory_fail.json', tmp_path / 'second.html')
    with connect(db) as conn:
        conn.execute("UPDATE rules SET rule_name=rule_id, definition_json='{}'")
        conn.execute("UPDATE findings SET title=rule_id")
        conn.execute("UPDATE rule_results SET evidence_json='{}'")
        conn.execute("UPDATE reports SET file_path=? WHERE report_type='json'", (str(tmp_path / 'missing.json'),))
    service = InspectionService(config_path=tmp_path / 'config.json')
    service.save_config(DesktopInspectionConfig(db_path=db, report_output_dir=tmp_path / 'reports',
                                               rulepack_path=ROOT / 'rulepacks' / 'builtin-vsphere-v1'))
    monkeypatch.setattr(MainWindow, '_refresh_upgrade_hcl_status', lambda self: None)
    window = MainWindow(service=service)
    window._plan_timer.stop()
    app = qt_application_lifetime
    window.show()
    failures = []

    def inspect_visible(label):
        app.processEvents()
        for widget in window.findChildren(QWidget):
            if not widget.isVisible():
                continue
            values = [widget.toolTip(), widget.windowTitle()]
            if isinstance(widget, (QLabel, QAbstractButton, QLineEdit)):
                values.append(widget.text())
            if isinstance(widget, QLineEdit):
                values.append(widget.placeholderText())
            if isinstance(widget, (QTextEdit, QPlainTextEdit)):
                values.append(widget.toPlainText())
            if isinstance(widget, QComboBox):
                values.append(widget.currentText())
            if isinstance(widget, QTabWidget):
                values.extend(widget.tabText(i) for i in range(widget.count()))
            if isinstance(widget, QTableWidget):
                for row in range(widget.rowCount()):
                    for column in range(widget.columnCount()):
                        item = widget.item(row, column)
                        if item is not None:
                            values.extend((item.text(), item.toolTip()))
            if isinstance(widget, QListWidget):
                for i in range(widget.count()):
                    values.extend((widget.item(i).text(), widget.item(i).toolTip()))
            if isinstance(widget, QTreeWidget):
                iterator = QTreeWidgetItemIterator(widget)
                while iterator.value():
                    item = iterator.value()
                    values.extend(item.text(column) for column in range(widget.columnCount()))
                    values.extend(item.toolTip(column) for column in range(widget.columnCount()))
                    iterator += 1
            for value in values:
                match = VISIBLE_RULE_ID.search(value or '')
                if match:
                    failures.append((label, type(widget).__name__, match.group()))

    try:
        pump(app, lambda: window._data_refresh_worker is None and window._data_refresh_last is not None, timeout=40)
        assert window._overview.has_data
        assert window._overview.customer_caliber['state'] == 'legacy'
        assert window.risk_list.rowCount() > 0
        for descriptor in window.module_descriptors:
            window.go_to_module(descriptor.module_id)
            if descriptor.module_id == 'risk_center':
                window.risk_list.setCurrentCell(0, 1)
                window._open_risk_details()
            if descriptor.module_id == 'report_center' and window.report_list.rowCount():
                window.report_list.setCurrentCell(0, 0)
            inspect_visible(descriptor.module_id)
            if descriptor.module_id == 'risk_center':
                window._close_risk_details()
        window.go_to_module('inspection_center')
        for index in range(window.inspection_pages.count()):
            window.inspection_pages.setCurrentIndex(index)
            inspect_visible(f'inspection-{index}')
        assert not failures, failures
    finally:
        window._begin_exit()
        pump(app, lambda: window._exit_ready, timeout=20)


def test_legacy_customer_reports_and_connection_diagnostic_hide_rule_ids(tmp_path, monkeypatch):
    import json
    import shutil
    import subprocess
    import pymupdf
    from docx import Document
    from vstacklens.application import DesktopInspectionConfig, InspectionService
    from vstacklens.db.connection import connect
    from vstacklens.reports.context_builder import ReportContextBuilder
    from vstacklens.reports.exporter import ReportExportEngine
    from vstacklens.reports.html_assets import SINGLE_PAGE_REPORT_JS
    from vstacklens.reports.html_package import HtmlReportPackageBuilder
    from vstacklens.reports.pdf_report import PdfReportEngine
    from vstacklens.reports.report_model import ReportDataFactory
    from test_m1_end_to_end import FIXTURES, ROOT, run_fixture

    db = tmp_path / 'legacy-report.db'
    run_id = run_fixture(db, FIXTURES / 'inventory_fail.json', tmp_path / 'seed.html')
    with connect(db) as conn:
        conn.execute("UPDATE rules SET rule_name=rule_id, definition_json='{}'")
        conn.execute("UPDATE findings SET title=rule_id")
        conn.execute("UPDATE rule_results SET evidence_json='{}'")
        conn.execute("UPDATE reports SET file_path=? WHERE report_type='json'", (str(tmp_path / 'missing.json'),))
        context = ReportContextBuilder().build(conn, run_id)
        report = ReportDataFactory().from_context(context)
    html, _ = HtmlReportPackageBuilder().render(report, context, tmp_path / 'customer-html')
    word, _, _ = ReportExportEngine().render(report, tmp_path / 'customer.docx')
    pdf = PdfReportEngine().render(report, tmp_path / 'customer.pdf')
    payload = json.loads((html.parent / 'data' / 'customer_report_payload.json').read_text(encoding='utf-8'))
    node = shutil.which('node')
    assert node, 'JavaScript runtime is required to inspect the rendered HTML sections'
    stub = """const elements = Object.create(null);
      for (const id of ['summary','environment','issues','passed','inventory','products'])
        elements[id] = {innerHTML:'', querySelector:() => null};
      const document = {getElementById:(id) => id === 'report-data' ? {textContent:'{}'} : elements[id] || null,
        createElement:(tag) => ({tagName:tag}), head:{appendChild:() => {}}};
    """
    functions = SINGLE_PAGE_REPORT_JS.partition('\nif (DATA.legacyReports)')[0]
    javascript = (stub + functions + '\nDATA = ' + json.dumps(payload, ensure_ascii=False) +
                  ';renderSummary();renderEnvironment();renderProblems();renderPassed();renderInventory();'
                  'renderProductSections();console.log(JSON.stringify(elements));')
    output = subprocess.run([node, '-'], input=javascript, text=True, encoding='utf-8',
                            capture_output=True, timeout=20)
    assert output.returncode == 0, output.stderr
    html_visible = output.stdout
    doc = Document(word)
    word_visible = '\n'.join([paragraph.text for paragraph in doc.paragraphs] +
                             [cell.text for table in doc.tables for row in table.rows for cell in row.cells])
    with pymupdf.open(pdf) as document:
        pdf_visible = '\n'.join(page.get_text() for page in document)

    class FailedCollector:
        def __init__(self, *_args, **_kwargs): pass
        def precheck(self): raise RuntimeError('SDK failure while checking VSL-VC-001')
    from vstacklens.application.connection_probe import ProbeResult
    monkeypatch.setattr('vstacklens.application.inspection_runner.PyVmomiCollector', FailedCollector)
    monkeypatch.setattr('vstacklens.application.inspection_runner.socket_probe',
                        lambda *_args: ProbeResult('failed', '离线端口不可达'))
    service = InspectionService(config_path=tmp_path / 'diagnostic-config.json')
    cfg = DesktopInspectionConfig(vcenter='127.0.0.1', username='test', password='secret',
        customer_name='离线', site_name='离线', db_path=tmp_path / 'diagnostic.db',
        report_output_dir=tmp_path / 'diagnostics', rulepack_path=ROOT / 'rulepacks' / 'builtin-vsphere-v1')
    result = service.run_vcenter_inspection(cfg, persist_config=False)
    assert result.docx_path is None and result.pdf_path is None
    diagnostic_visible = result.report_path.read_text(encoding='utf-8')
    for label, text in [('html', html_visible), ('word', word_visible), ('pdf', pdf_visible),
                        ('diagnostic', diagnostic_visible)]:
        assert text and not VISIBLE_RULE_ID.search(text), (label, VISIBLE_RULE_ID.findall(text))
