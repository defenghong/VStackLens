from pathlib import Path
from types import SimpleNamespace
import time,pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from test_stage3_batch_inspection import setup
from test_stage4_desktop_runtime import window
from test_desktop_pointfix_batch_plans import save_one
from qt_refresh_utils import wait_for_refresh
def test_new_plan_stays_new_across_real_snapshot(window):
 w,(_,_,_,ids,_,_),app=window
 save_one(w,ids,app)
 w._nov_new_plan();w._nov_new_plan()
 manager=w._plan_service();plans=manager.store.plans()
 w._nov_plan_snapshot(plans,[({},manager.readiness(p)) for p in plans])
 assert w._edit_plan_id is None
 assert not w.plan_name.text()
 assert w._nov_plan_title.text()=="新建计划"
 assert w._selected_plan_id() is None
def test_switch_database_clears_batch_targets_and_result_actions(window,tmp_path):
 w,(service,_,_,_,_,_),app=window
 w._select_inspection_environment(w._environment_archives[0].environment_id)
 w._open_batch();assert w.batch_targets.rowCount()>=2
 old={p.environment_id for p in w._batch_profiles}
 old_addresses={p.address for p in w._batch_profiles}
 old_customers={p.customer_name for p in w._batch_profiles}
 w._batch_snapshot={"old":True}
 new=tmp_path/"new.db"
 service.save_environment_archive(new,name="新库环境",customer_name="新库客户",address="192.0.2.80")
 w.db_path_input.set_path_value(str(new));w._refresh_all_data()
 wait_for_refresh(w,app)
 app.processEvents()
 assert not old.intersection(p.environment_id for p in w._batch_profiles)
 assert not w.__dict__.get("_batch_snapshot")
 assert w.batch_results.rowCount()==0
 assert w.vcenter_input.text() not in old_addresses
 assert not w.password_input.text()
 assert w.customer_input.text() not in old_customers

def test_customer_is_scoped_and_global_is_not_used(window):
 from vstacklens.desktop.field_scope import sync_upgrade_customer
 from dataclasses import replace
 w,(service,_,settings,ids,_,_),app=window
 w._select_inspection_environment(ids[0])
 w.customer_input.setText("本环境临时名称");w.customer_input.textEdited.emit(w.customer_input.text())
 w._select_inspection_environment(ids[1])
 assert w.customer_input.text()=="离线客户1"
 w._select_inspection_environment(None)
 assert w.customer_input.text()==""
 w.customer_input.setText("临时草稿");w.vcenter_input.setText("new.invalid");w.vcenter_input.textEdited.emit("new.invalid")
 assert w.customer_input.text()==""
 w.go_to_module("upgrade_compat");app.processEvents()
 w.upgrade_vcenter_input.setText("192.0.2.10");sync_upgrade_customer(w)
 assert w.upgrade_customer_input.text()=="离线客户0"
 w.upgrade_customer_input.setText("临时兼容性名称");w.upgrade_vcenter_input.setText("new.invalid")
 assert w.upgrade_customer_input.text()==""
 w.go_to_module("log_analysis");app.processEvents();assert w.log_customer_input.text()==""
 assert w.batch_customer_input.isReadOnly() and w.plan_customer_input.isReadOnly()
 assert w._nov_plan_defaults()["customer_name"] is None

def test_register_optional_customer_uses_existing_service(window):
 w,(service,_,settings,_,_,_),app=window
 w._edit_environment(None)
 assert w.environment_archive_form.isRowVisible(w.environment_customer_input)
 w.environment_name_input.setText("新登记")
 w.environment_address_input.setText("192.0.2.99")
 w.environment_customer_input.setEditText("新客户")
 w._save_environment();wait_for_refresh(w,app)
 actual=next(e for e in service.list_environment_archives(settings.db_path) if e.address=="192.0.2.99")
 assert actual.customer_name=="新客户"

def test_deep_reconfigure_clears_old_fallback(window):
 w,_,app=window
 w.deep_failure_text.setText("2 台主机将经 vCenter 采集")
 w.deep_failure_notice.show();w._deep_account_cache["old"]={"success":False}
 w._deep_show_form()
 assert not w._deep_account_cache and w.deep_failure_notice.isHidden()
 assert not w.deep_failure_text.text()

@pytest.mark.parametrize("state,title",[("本机资源不足","深度巡检未完成：本机资源不足"),("连接失败","连接失败"),("新状态","深度巡检未完成")])
def test_deep_failure_uses_message_and_unknown_is_not_connection(window,tmp_path,state,title,monkeypatch):
 w,_,app=window;monkeypatch.setattr(w,"_refresh_all_data",lambda:None)
 outcome=dict(state=state,message="本机可用资源不足，请关闭其他大任务。",
 base=dict(environment_name="测试环境",hosts=[]),
 projection=dict(warnings=[],formats={},rows=[]),folder=tmp_path)
 w._deep_completed(outcome)
 assert w._deep_banner.title.text()==title
 if state in {"本机资源不足","连接失败"}:assert outcome["message"] in w._deep_banner.message.text()

@pytest.mark.parametrize("slot",["worker","batch_worker","plan_worker","_deep_worker","log_worker","upgrade_worker"])
def test_running_exit_requires_confirmation_even_if_preference_exit(window,monkeypatch,slot):
 from PySide6.QtGui import QCloseEvent
 w,_,app=window
 original=getattr(w,slot,None)
 calls=[]
 with monkeypatch.context() as m:
  m.setattr(w,slot,SimpleNamespace(isRunning=lambda:True))
  m.setattr(w,"_read_close_choice",lambda:"exit")
  m.setattr(w,"_confirm_running_exit",lambda names:calls.append(names) or False)
  m.setattr(w,"_begin_exit",lambda:calls.append("EXIT"))
  w._safe_close(QCloseEvent())
  assert calls and "EXIT" not in calls
  m.setattr(w,"_confirm_running_exit",lambda names:True)
  w._safe_close(QCloseEvent());assert calls[-1]=="EXIT"

def test_partial_batch_status_never_overrides_single_standard():
 from vstacklens.desktop.field_scope import batch_outcome
 assert batch_outcome(dict(state="completed",collection_state="partial",analysis_state="complete",delivery_state="complete"))=="部分完成"
 assert batch_outcome(dict(state="partial_failed"))=="部分完成"
 assert batch_outcome(dict(state="completed",collection_state="complete",analysis_state="complete",delivery_state="complete"))==""

def test_report_dir_provider_is_optional_and_reads_fresh_value(tmp_path,monkeypatch):
 import vstacklens.desktop.plan_runtime as module
 target=[tmp_path/"one"];received=[]
 class Fake:
  def __init__(self,path,batch_manager=None,report_dir_provider=None):received.append(report_dir_provider)
 monkeypatch.setattr(module,"ScheduledInspectionService",Fake)
 state=module.PlanRuntimeState(tmp_path/"isolated.db",report_dir_provider=lambda:target[0])
 state.service(create=True);assert received[0]()==target[0]
 target[0]=tmp_path/"two";assert received[0]()==target[0]
 class Legacy:
  def __init__(self,path,batch_manager=None):pass
 monkeypatch.setattr(module,"ScheduledInspectionService",Legacy)
 module.PlanRuntimeState(tmp_path/"old.db",report_dir_provider=lambda:target[0]).service(create=True)

def test_snapshot_table_recalculates_columns_and_scroll(qt_application_lifetime):
 from test_desktop_risk_layout_20261016 import RiskHarness
 from PySide6.QtWidgets import QHeaderView
 app=qt_application_lifetime;w=RiskHarness();w.resize(1165,780);w.show();app.processEvents()
 w._caliber_run_id="snapshot-run"
 fields=["虚拟机名称","创建时间","存在时长"]
 data={"title":"虚拟机存在快照","current":"最长快照保留 59 天","technical":{"headers":fields,"rows":[["长名称虚拟机"*6,"2026-11-15 18:00:00","59 天"]]}}
 w._customer_risk_view={"snapshot-run":{"categories":{"category-00":data}}}
 w.risk_list.setCurrentCell(0,1);w._risk_selection_changed();w._open_risk_details();app.processEvents()
 w.risk_examples.setColumnWidth(2,8);w.risk_examples.horizontalScrollBar().setValue(50)
 w._risk_selection_changed();app.processEvents()
 assert not w.risk_examples.wordWrap()
 assert w.risk_examples.horizontalScrollBar().value()==0
 assert w.risk_examples.columnWidth(2)>=w.risk_examples.fontMetrics().horizontalAdvance("存在时长")
 from vstacklens.desktop.presentation import ui_text
 assert w.risk_examples.item(0,1).toolTip()==ui_text("2026-11-15 18:00:00")
 w.close()

def test_old_database_worker_result_is_rejected(tmp_path):
 from vstacklens.desktop.field_scope import worker_matches_database
 w=SimpleNamespace(sender=lambda:SimpleNamespace(config=SimpleNamespace(db_path=tmp_path/"old.db")),_db_path=lambda:tmp_path/"new.db")
 assert not worker_matches_database(w)
 w.sender=lambda:SimpleNamespace(request=SimpleNamespace(db_path=tmp_path/"old.db"));assert not worker_matches_database(w)
 w.sender=lambda:None;assert worker_matches_database(w)

def test_local_read_cannot_refill_old_database(qt_application_lifetime,tmp_path):
 import threading
 from PySide6.QtWidgets import QWidget
 from vstacklens.desktop.november_reads import start_read
 app=qt_application_lifetime;w=QWidget();w.path=tmp_path/"old.db";w._db_path=lambda:w.path
 gate=threading.Event();values=[]
 worker=start_read(w,lambda:(gate.wait(5),"old")[1],values.append,values.append)
 w.path=tmp_path/"new.db";gate.set()
 end=time.monotonic()+8
 while w.__dict__.get("_nov_read_workers") and time.monotonic()<end:
  app.processEvents();QTest.qWait(10);time.sleep(.002)
 assert not w.__dict__.get("_nov_read_workers")
 assert values==[]
 w.close()

def test_old_deep_finished_clears_credentials_and_rebinds_current_database(window,tmp_path,monkeypatch):
 w,_,app=window
 old=SimpleNamespace(_ui_database_path=tmp_path/"other.db",deleteLater=lambda:None)
 w._deep_worker=old;w.deep_common_username.setText("模拟旧账号");w.deep_common_password.setText("fake-old-password")
 seen=[]
 monkeypatch.setattr(w,"_deep_refresh",seen.append)
 current=w._last_desktop_display_result
 w._deep_finished()
 assert w._deep_worker is None
 assert not w.deep_common_password.text() and not w.deep_common_username.text()
 assert seen==[current]

def test_stale_error_and_cancel_callbacks_are_ignored(tmp_path):
 from vstacklens.desktop.field_scope import database_view
 events=[]
 @database_view
 def callback(w,text):events.append(text)
 w=SimpleNamespace(sender=lambda:SimpleNamespace(config=SimpleNamespace(db_path=tmp_path/"old.db")),_db_path=lambda:tmp_path/"new.db")
 callback(w,"旧任务失败");callback(w,"旧任务取消");assert not events
 w.sender=lambda:None;callback(w,"当前任务");assert events==["当前任务"]
