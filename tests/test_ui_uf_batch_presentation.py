"""Narrow regressions for batch cell geometry and UF-06 labels."""
from pathlib import Path
from types import SimpleNamespace
import pytest
from PySide6.QtCore import Qt,QRect,QPoint
from PySide6.QtTest import QTest
from test_stage3_batch_inspection import setup
from test_stage4_desktop_runtime import window
from test_desktop_theme_switch import settle_qt
from vstacklens.desktop.theme import apply_application_theme,SIZES
from vstacklens.desktop.november_deep import NovemberDeepMixin
from vstacklens.desktop.scheduled_inspection import ScheduledInspectionMixin

def test_batch_target_editors_fit_their_rows_and_long_username_is_readable(window):
    w,_,app=window
    apply_application_theme(app,"light");w.resize(1165,780);w._open_batch();settle_qt(app)
    table=w.batch_targets
    for r in range(table.rowCount()):
        edit=table.cellWidget(r,4)
        edit.setText("vstacklens-test-only@vsphere.local")
    settle_qt(app)
    for r in range(table.rowCount()):
        cell=table.visualItemRect(table.item(r,4))
        for col in (4,5):
            edit=table.cellWidget(r,col)
            rect=QRect(edit.mapTo(table.viewport(),QPoint()),edit.size())
            assert cell.top() <= rect.top() and rect.bottom() <= cell.bottom()
            assert edit.height() >= edit.minimumSizeHint().height()
        edit=table.cellWidget(r,4)
        assert edit.toolTip()==edit.text()
        assert table.columnWidth(4) >= 180
    title=table.horizontalHeaderItem(0).text()
    assert table.columnWidth(0)>=table.fontMetrics().horizontalAdvance(title)+2*SIZES["cell_padding"]

def snapshot(w,tmp_path):
    rows=[]
    for n,e in enumerate(w._batch_profiles):
        rows.append(dict(target=dict(environment_id=e.environment_id,customer_name=e.customer_name,name=e.name),
            state="completed" if n==0 else "failed",collection_state="complete" if n==0 else "failed",
            analysis_state="complete" if n==0 else "not_started",delivery_state="complete" if n==0 else "not_started",
            reason="" if n==0 else "认证失败，未生成报告。",run_id="uf-synthetic-success" if n==0 else None,
            _report_available=n==0))
    return dict(db_path=str(tmp_path/"isolated.db"),state="partial_failed",percent=100,total=len(rows),
        counts=dict(completed=1,partial_failed=0,failed=1,cancelled=0,interrupted=0),items=rows)

def test_batch_failed_without_report_has_no_enabled_report_action(window,tmp_path):
    w,_,app=window;w._open_batch()
    result=snapshot(w,tmp_path);w._batch_progress_changed(result);settle_qt(app)
    assert w.batch_results.cellWidget(0,6).isEnabled()
    unavailable=w.batch_results.cellWidget(1,6)
    assert not unavailable.isEnabled()
    assert unavailable.text()=="暂无报告"
    assert "未生成" in unavailable.toolTip()

def test_disabled_plan_next_run_is_dash():
    assert ScheduledInspectionMixin._plan_local_time(dict(enabled=False))=="—"

def test_deep_summary_spacing_keeps_the_original_counts():
    from PySide6.QtWidgets import QVBoxLayout,QWidget,QLabel,QPushButton
    # Use the existing summary builder, with no worker or host account widgets.
    class Summary(NovemberDeepMixin,QWidget):
        def __init__(self):
            super().__init__()
            self._deep_base={"eligible":True,"standard_run_id":"offline-standard"}
            self._deep_host_fields=[];self._deep_precheck_worker=None;self._deep_worker=None
            self._deep_summary=QVBoxLayout(self)
            self.deep_environment=SimpleNamespace(currentText=lambda:"隔离环境")
            self.deep_event_days=SimpleNamespace(currentData=lambda:7)
            self.deep_state=QLabel();self._deep_standard=QPushButton()
            self.deep_start=QPushButton();self.deep_test=QPushButton()
            self.deep_username=SimpleNamespace(text=lambda:"")
            self.deep_password=SimpleNamespace(text=lambda:"")
        def _deep_current_checks(self):
            return ([{"host":f"host-{n}","success":False,"status":"no_credentials","label":"未填ESXi账号"} for n in range(5)],[])
        def _inspection_is_running(self):return False
        def _deep_credentials(self):return []
    w=Summary();w._deep_summary_changed()
    text="\n".join(x.text() for x in w.findChildren(QLabel))
    assert "直连 0 台 / 经 vCenter 5 台（未填 ESXi 账号 5 台）" in text
