import time
from pathlib import Path
from types import SimpleNamespace
import pytest
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication,QMessageBox
from test_ui_point_special_history import point_window
from vstacklens.application import UpgradeCompatConfig,UpgradeCompatResult,DesktopInspectionConfig
from vstacklens.desktop.app import UpgradeCompatWorker,MainWindow
from vstacklens.desktop.field_scope import worker_matches_database

@pytest.mark.parametrize("database",["main","compat"])
@pytest.mark.parametrize("failed",[False,True])
@pytest.mark.parametrize("switched",[False,True])
def test_actual_upgrade_worker_signals_keep_current_and_drop_old(point_window,tmp_path,monkeypatch,database,failed,switched):
 import threading
 w=point_window;app=QApplication.instance()
 w.go_to_module("upgrade_compat")
 current=w._db_path().resolve()
 source=current if database=="main" else w._compat_db_path().resolve()
 entered=threading.Event();release=threading.Event()
 html=tmp_path/"compat.html";html.write_text("offline",encoding="utf-8")
 result=UpgradeCompatResult("compat-offline",tmp_path,html,None,
  {"total":0,"passed":0,"failed":0,"unknown":0,"excluded":0},[],[],{})
 warnings=[]
 monkeypatch.setattr(QMessageBox,"warning",lambda parent,title,text,*args:warnings.append(text) or QMessageBox.Ok)
 def run(config,progress_callback=None,cancel_requested=None):
  entered.set();assert release.wait(5)
  if failed:raise RuntimeError("离线兼容性失败样本")
  return result
 worker=UpgradeCompatWorker(SimpleNamespace(run_upgrade_compat=run),UpgradeCompatConfig(db_path=source,report_dir=tmp_path))
 w.upgrade_worker=worker;w.current_upgrade_result=None
 w.upgrade_workspace.set_phase("running");w.upgrade_start_button.setEnabled(False)
 worker.completed.connect(w._upgrade_compat_completed)
 worker.failed.connect(w._upgrade_compat_failed)
 worker.finished.connect(w._upgrade_worker_finished)
 worker.start()
 try:
  end=time.monotonic()+6
  while not entered.is_set() and time.monotonic()<end:app.processEvents();QTest.qWait(5);time.sleep(.002)
  assert entered.is_set()
  if switched:w.db_path_input.set_path_value(str(tmp_path/"other-main.db"))
  release.set()
  end=time.monotonic()+10
  while (w.upgrade_worker is not None or not w.upgrade_start_button.isEnabled()) and time.monotonic()<end:
   app.processEvents();QTest.qWait(10);time.sleep(.002)
  assert w.upgrade_worker is None and w.upgrade_start_button.isEnabled()
  if switched:
   assert w.current_upgrade_result is None
   assert w.upgrade_workspace.phase=="idle" and not warnings
   assert "旧任务结果未显示" in w.upgrade_status_label.text()
  elif failed:
   assert w.upgrade_workspace.phase=="failed"
   assert warnings and "离线兼容性失败样本" in warnings[0]
  else:
   assert w.current_upgrade_result is result and w.upgrade_workspace.phase=="completed"
   assert w.upgrade_open_html_button.isEnabled()
 finally:release.set()

def test_relative_case_default_and_unrelated_paths(tmp_path,monkeypatch):
 monkeypatch.chdir(tmp_path)
 main=tmp_path/"MainCase.db";compat=tmp_path/"MainCase-compat.db"
 job=SimpleNamespace(config=SimpleNamespace(db_path=Path("MainCase-compat.db")))
 w=SimpleNamespace(sender=lambda:job,_db_path=lambda:main,_compat_db_path=lambda:compat)
 assert worker_matches_database(w)
 job.config.db_path=Path("MainCase.db");assert worker_matches_database(w)
 if __import__("os").name=="nt":
  job.config.db_path=Path(str(compat).upper());assert worker_matches_database(w)
 job.config.db_path=tmp_path/"other-compat.db";assert not worker_matches_database(w)
 default=DesktopInspectionConfig()
 job.config.db_path=default.db_path
 w._db_path=lambda:MainWindow._db_path(SimpleNamespace(db_path_input=None))
 w._compat_db_path=lambda:Path(default.db_path).with_name("default-compat.db")
 assert worker_matches_database(w)

def test_wording_prefers_measured_value_then_saved_fallback():
 from vstacklens.reports.standard_wording import describe
 source={"rule_id":"VSL-NET-003","current_value_zh":"12 次"}
 assert describe(source,{},current_fallback="12 次")[0]=="12 次"
 source["current_value"]=7
 assert describe(source,{},current_fallback="12 次")[0]=="物理网卡错误计数 7 次"
 assert "资料不足" in describe({"rule_id":"VSL-NET-003"},{})[0]

def test_shared_customer_view_preserves_saved_current_value():
 from test_stage5_delivery_polish import _report
 from vstacklens.reports.customer_view import build_problem_display
 from vstacklens.reports.category_mapping import RULE_TO_CATEGORY,CATEGORY_DEFINITIONS
 report,_=_report()
 key=RULE_TO_CATEGORY["VSL-NET-003"];definition=CATEGORY_DEFINITIONS[key]
 category=dict(category_id=key,title=definition.title_zh,title_zh=definition.title_zh,
  priority="P3",affected_object_count=1,source_rule_ids=["VSL-NET-003"])
 source=dict(rule_id="VSL-NET-003",object_type="HostSystem",object_key="h1",object_name="esxi-01",
  current_value_zh="12 次",risk_level="P3",observed_detail={})
 obj=dict(object_type="HostSystem",object_key="h1",object_name="esxi-01",risk_level="P3")
 category["affected_objects"]=[obj]
 display=build_problem_display(report,category,[source],[obj])
 assert "12 次" in display["current"] and "资料不足" not in display["current"]
 assert "12 次" in display["objects"][0]["basis"] and "资料不足" not in display["objects"][0]["basis"]
