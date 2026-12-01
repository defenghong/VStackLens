"""Task layout integration on tiny schema-only data; no live service or reports."""
from pathlib import Path
import time
import pytest
from qt_refresh_utils import wait_for_exit, wait_for_refresh
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QScrollArea,QMessageBox
from vstacklens.application import DesktopInspectionConfig,InspectionService,LogAnalysisProgress,UpgradeCompatProgress,UpgradeCompatResult
from vstacklens.application.upgrade_compat_service import UpgradeCompatService
from vstacklens.db.connection import init_db
from vstacklens.desktop.app import MainWindow

class TinyUpgrade(UpgradeCompatService):
    def ensure_isolated_database(self,db_path,*,seed_database_path=None):init_db(Path(db_path));return Path(db_path)
    def supported_releases(self,*a):return ['ESXi 8.0 U3']
    def hcl_data_status(self,*a):return {'sources':{k:{'available':True,'record_count':1,'json_updated_time':'2026-10-16','freshness':'FRESH'} for k in ['vcg','vsan_hcl']},'message':'模拟判据','can_run':True,'baseline':{'version':'UI-SIMULATED'}}

@pytest.fixture
def task_window(tmp_path,qt_application_lifetime,monkeypatch):
    service=InspectionService(config_path=tmp_path/'config.json',upgrade_compat_service=TinyUpgrade());service.save_config(DesktopInspectionConfig(db_path=tmp_path/'ui.db',report_output_dir=tmp_path/'reports'))
    monkeypatch.setattr(QMessageBox,'warning',lambda *a,**k:QMessageBox.Ok)
    w=MainWindow(service=service);w._plan_timer.stop();w.resize(1093,614);w.show();qt_application_lifetime.processEvents();wait_for_refresh(w,qt_application_lifetime)
    yield qt_application_lifetime,w
    w._begin_exit();wait_for_exit(w,qt_application_lifetime)


def test_log_phases_reuse_inputs_and_keep_privacy_outside_collapsed_config(task_window):
    app,w=task_window;w.go_to_module('log_analysis');app.processEvents();w._nov_log_sync()
    assert w.log_workspace.phase=='idle' and w._nov_log_empty.isVisible()
    right_column = w._nov_log_empty.parentWidget()
    assert w._nov_log_empty.height() == right_column.height()
    assert not w._nov_log_result.isVisible() and not w._nov_log_progress.isVisible()
    w.log_customer_input.setText('隔离布局客户');w.log_problem_input.setPlainText('APD 原始判断依据')
    w.log_cloud_enabled_input.setChecked(True);app.processEvents();w._nov_log_sync()
    assert w._nov_log_models.isVisible() and w.log_cloud_enabled_input.isChecked()
    w._log_analysis_progress(LogAnalysisProgress(None,'cloud_diagnosing',68,'模拟形成判断'));app.processEvents();w._nov_log_sync()
    assert w.log_workspace.phase=='running' and w._nov_log_progress.isVisible()
    assert w._nov_log_progress.height() == right_column.height()
    assert not w._nov_log_empty.isVisible() and not w._nov_log_result.isVisible()
    assert w._nov_log_config.isVisible() and w.log_cloud_enabled_input.isVisible()
    w._log_analysis_progress(LogAnalysisProgress(None,'cloud_diagnosing',69,'模拟继续'));app.processEvents()
    assert w.log_problem_input.toPlainText()=='APD 原始判断依据'
    w._log_analysis_failed('模拟失败：保留证据不足原因');app.processEvents();w._nov_log_sync()
    assert w.log_workspace.phase=='failed' and w._nov_log_result.isVisible()
    assert w._nov_log_result.height() == right_column.height()
    assert '证据不足' in w._nov_log_values['判断'].text()
    assert w.log_customer_input.text()=='隔离布局客户' and w.log_problem_input.toPlainText()=='APD 原始判断依据'
    w.privacy_level_combo.setCurrentIndex(w.privacy_level_combo.findData('local-only'));app.processEvents()
    assert not w._current_log_analysis_config().cloud_assist_enabled


def test_upgrade_states_sources_and_failure_are_accessible(task_window):
    app,w=task_window;w.go_to_module('upgrade_compat');app.processEvents()
    deadline=time.monotonic()+10
    while w._upgrade_status_worker is not None and time.monotonic()<deadline:QTest.qWait(10);app.processEvents()
    assert w._upgrade_status_worker is None and w.upgrade_workspace.phase=='idle'
    w.upgrade_vcenter_input.setText('vcenter.example.invalid');w.upgrade_password_input.setText('SYNTHETIC_SESSION_ONLY')
    w._upgrade_compat_progress(UpgradeCompatProgress(None,'collecting',30,'模拟读取'));app.processEvents();w._nov_upgrade_sync()
    assert w.upgrade_workspace.phase=='running' and w.upgrade_progress_bar.isVisible()
    w._upgrade_compat_progress(UpgradeCompatProgress(None,'collecting',31,'模拟继续读取','非终止告警'))
    assert w.upgrade_workspace.phase=='running'
    if w._nov_upgrade_hcl.body.isHidden():w._nov_upgrade_hcl.toggle.click()
    app.processEvents()
    assert w._nov_upgrade_hcl.body.isVisible()
    assert w._nov_upgrade_hcl.title == '兼容性数据 · 2026-10-16'
    assert w.upgrade_vcg_badge.text() == 'VCG · 1 条 · 2026-10-16 更新'
    assert w.upgrade_vsan_badge.text() == 'vSAN HCL · 1 条 · 2026-10-16 更新'
    assert w.upgrade_hcl_status_label.isHidden() and w.upgrade_hcl_import_status.isHidden()
    assert '所在目录' in w.upgrade_hcl_path_input.placeholderText()
    w._upgrade_compat_failed('模拟失败：缺少必须资料');app.processEvents();w._nov_upgrade_sync()
    assert w.upgrade_workspace.phase=='failed' and w._nov_upgrade_failure.isVisible()
    assert '缺少必须资料' in w._nov_upgrade_failure.text()
    assert w.upgrade_password_input.text()=='SYNTHETIC_SESSION_ONLY'
    result=UpgradeCompatResult('ui',Path('.'),None,None,{'total':1,'passed':0,'failed':0,'unknown':1},[{'category':'nic','object_name':'long-layout-object','matches':{'vcg':{'status':'UNKNOWN','detail':'资料不足'}}}],[],{})
    w._upgrade_compat_completed(result);app.processEvents();w._nov_upgrade_sync()
    assert w.upgrade_workspace.phase=='completed' and w._nov_upgrade_table.isVisible()
    assert w._nov_upgrade_table.rowCount()==1
    assert w._nov_upgrade_table.item(0,2).text()=='无法确定'
    assert w._nov_upgrade_numbers['unknown'].text()=='1'


def test_reading_long_results_scrolls_inside_the_result_card(task_window):
    app,w=task_window;w.go_to_module('log_analysis');w._batch2_log_state('failed','失败')
    content='\n'.join('完整证据与限制 '+str(i) for i in range(90));w.log_result_summary.setPlainText(content)
    w._nov_log_sync()
    for _ in range(5):app.processEvents()
    label=w._nov_log_values['判断'];assert label.isVisible() and label.text()==content
    scroll=label.parentWidget()
    while scroll is not None and not isinstance(scroll,QScrollArea):scroll=scroll.parentWidget()
    assert scroll is w._nov_log_result_scroll and scroll.isVisible()
    assert scroll.parentWidget() is w._nov_log_result
    assert scroll.verticalScrollBar().maximum()>0
    assert not label.findChildren(QScrollArea)
    scroll.verticalScrollBar().setValue(scroll.verticalScrollBar().maximum());app.processEvents()
    assert label.text().endswith('完整证据与限制 89')
    pos=w.log_start_button.mapTo(w,w.log_start_button.rect().topLeft())
    assert 0<=pos.y() and pos.y()+w.log_start_button.height()<=w.height()


def test_independent_empty_batch_has_no_residual_running_state(task_window):
    app,w=task_window;w._open_batch();app.processEvents()
    assert w.batch_targets.rowCount()==0 and w.batch_empty.isVisible()
    assert not w.batch_progress.isVisible() and not w.batch_summary.isVisible()


def test_cancelled_upgrade_keeps_already_determined_abnormal_results(task_window):
    app,w=task_window;w.go_to_module('upgrade_compat')
    w._upgrade_compat_progress(UpgradeCompatProgress('ui','cancelled',40,'模拟已请求取消'))
    result=UpgradeCompatResult('ui',Path('.'),None,None,{'total':1,'passed':0,'failed':1,'unknown':0},[{'category':'nic','object_name':'部分结果对象','matches':{'vcg':{'status':'NOT_CERTIFIED','detail':'已判定异常'}}}],[],{},cancelled=True)
    w._upgrade_compat_completed(result);app.processEvents();w._nov_upgrade_sync()
    assert w.upgrade_workspace.phase=='cancelled' and w._nov_upgrade_table.isVisible()
    assert w._nov_upgrade_table.item(0,2).text()=='不通过'
    assert w._nov_upgrade_numbers['failed'].text()=='1'
    assert w._nov_upgrade_failure.isVisible()
    assert '部分结果' in w._nov_upgrade_failure.text() and '未检查项目不视为通过' in w._nov_upgrade_failure.text()
    assert not w.upgrade_open_html_button.isVisible()
