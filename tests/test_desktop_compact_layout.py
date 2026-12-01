"""Compact sample pages: real Qt geometry, independent credentials, unchanged scope."""
from pathlib import Path
import pytest
from PySide6.QtWidgets import QPushButton
from shiboken6 import isValid
from qt_refresh_utils import wait_for_refresh
from test_stage4_desktop_runtime import window
from test_stage3_batch_inspection import setup
from vstacklens.application.inspection_service import ReportCenterItem

SIZES=[(1366,768),(1093,614),(1920,1080),(1536,864)]

@pytest.mark.parametrize('size',SIZES)
def test_entries_remain_visible_without_scrolling(window,size):
    w,_,app=window;w.resize(*size);w.go_to_module('inspection_center');app.processEvents()
    w._v5_return();app.processEvents()
    assert len(w._v5_type_cards)==3 and not w._nov_inspection_tabs.isVisible()
    for tool in (*w._v5_type_cards, *w._v5_shortcuts.values()):
        assert tool.isVisible() and 0 <= tool.mapTo(w, tool.rect().bottomLeft()).y() < w.height()
    assert w.sidebar.width() == (228 if size[0] >= 1200 else 196)
    assert w.environment_picker.isVisible()


@pytest.mark.parametrize('size',SIZES)
def test_target_dialog_never_steals_table_height_or_shows_password(window,size):
    w,_,app=window;w.resize(*size);w._open_batch();app.processEvents();w.batch_targets.setCurrentCell(0,1)
    height=w.batch_targets.viewport().height();assert height>=170
    w.batch_targets.cellWidget(0,5).setText('LOCAL_TEST_ONLY_SECRET')
    w.batch_target_information.toggle.click();app.processEvents()
    assert w.batch_target_information.body.isVisible()
    assert w.batch_targets.viewport().height()==height
    from PySide6.QtWidgets import QLabel
    text=' '.join(x.text() for x in w.batch_target_information.body.findChildren(QLabel))
    assert 'LOCAL_TEST_ONLY_SECRET' not in text
    assert w._batch_profiles[0].address in text
    w.batch_target_information.body.close();app.processEvents()
    assert w.batch_targets.cellWidget(0,5).text()=='LOCAL_TEST_ONLY_SECRET'

@pytest.mark.parametrize('size',SIZES)
def test_report_operations_and_unique_task_ids_fit(window,size,tmp_path,monkeypatch):
    from PySide6.QtCore import QPoint, Qt
    from PySide6.QtWidgets import QApplication
    w,_,app=window;w.resize(*size);w.go_to_module('report_center');wait_for_refresh(w,app)
    items=[]
    for i in range(24):
        directory=tmp_path/str(i);directory.mkdir();file=directory/'layout-only.txt';file.write_text('UI fixture')
        items.append(ReportCenterItem(run_id=f'unknown-run-{i}-same-suffix',report_path=file,report_dir=directory,payload_path=None,title=f'唯一标题{i:02} '+'长报告标题'*30,customer_name='长客户名称'*10,site_name='同名环境',assessment_time='2026-10-15T09:00:00+08:00',score=None,risk_summary={},asset_summary={},top_risks=[],history_summary='',status='success',report_type='html_package',path_hint=str(file)))
    w._desktop_report_formats.update({item.run_id:{'HTML':item.report_path,'Word':item.report_path,'PDF':item.report_path} for item in items})
    w._populate_reports(items);app.processEvents()
    page = w._nov_report_page
    splitter = w.report_splitter
    assert w.report_list.verticalScrollBar().maximum() > 0
    assert page.height() - splitter.mapTo(page, QPoint(0, splitter.height())).y() == 24
    # New visible columns are time/type/scope/result; stable identity stays Qt.UserRole.
    assert len({w._report_items[w.report_list.item(i,0).data(Qt.UserRole)].run_id for i in range(24)})==24
    w.report_search_input.setText('唯一标题07 ');app.processEvents()
    assert w.report_list.rowCount()==1 and w._selected_report_item().run_id==items[7].run_id
    opened=[];monkeypatch.setattr(w,'_open_path_safe',lambda path:opened.append(path))
    w.open_selected_report_button.click();assert opened==[items[7].report_path]
    w.report_copy_path_button.click();assert QApplication.clipboard().text()==str(items[7].report_path)
    assert w._nov_report_title.text()==items[7].title
    assert all(w.report_filters[k].isVisible() for k in ('type','time')) and w.report_search_input.isVisible()
    assert w.report_list.viewport().height() > w.report_list.rowHeight(0)
    w._v5_toggle_report_details();app.processEvents()
    assert w._nov_report_scroll.isVisible()
    assert page.height() - splitter.mapTo(page, QPoint(0, splitter.height())).y() == 24
    for b in (w.open_selected_report_button,w.report_word_button,w.report_pdf_button):assert b.isVisible() and b.isEnabled()
    w.report_search_input.clear();app.processEvents();assert w._selected_report_item().run_id==items[7].run_id
    w._populate_reports([]);app.processEvents()
    assert w.report_center_empty.isVisible() and not w._nov_report_card.isVisible()
    assert splitter.isHidden()


def test_common_frame_can_visit_other_pages_without_changing_scope(window):
    w,_,app=window;environment=w._environment_id
    for module in ['dashboard','risk_center','asset_center','history_compare','log_analysis','upgrade_compat','settings','license']:
        w.go_to_module(module);app.processEvents();assert w.pages.currentWidget().isVisible()
    assert w._environment_id==environment


def test_empty_batch_offers_archive_without_submission(window,monkeypatch):
    w,_,app=window
    w._open_batch();wait_for_refresh(w,app)
    # November renderer reads the refresh cache rather than querying on GUI thread.
    w._environment_archives=[];w._nov_populate_batch_targets();app.processEvents()
    assert w.batch_targets.rowCount()==0 and w.batch_empty.isVisible() and not w.batch_start_button.isEnabled()
    assert w._v5_back.isVisible() and not w._nov_batch_results_fold.isVisible()
    assert w.batch_worker is None
    assert not w.batch_progress.isVisible() or w.batch_progress.value()<=0


def test_independent_reports_without_standard_run_id_have_stable_display_numbers():
    from types import SimpleNamespace
    from vstacklens.desktop.layout3a2 import Layout3a2Mixin
    view=SimpleNamespace(_short_task=lambda value:'—')
    a=SimpleNamespace(run_id=None,report_dir=Path('layout-fixture/log-task-a'))
    b=SimpleNamespace(run_id=None,report_dir=Path('layout-fixture/log-task-b'))
    first=Layout3a2Mixin._report_task_label(view,a)
    assert first==Layout3a2Mixin._report_task_label(view,a)
    assert first!=Layout3a2Mixin._report_task_label(view,b)
