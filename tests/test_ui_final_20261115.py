import time
from types import SimpleNamespace
import pytest
from PySide6.QtWidgets import QMessageBox
from test_stage3_batch_inspection import setup
from test_stage4_desktop_runtime import window
from vstacklens.application.home_view import category_level,build_from_records,_home_sections
from vstacklens.desktop.app import LogAnalysisWorker
def category(priority="P3",kind="HOST-MEMORY",name="host",key="h"):
 return dict(category_id=kind,priority=priority,affected_objects=[dict(object_type="HostSystem",object_key=key,object_name=name)])
def test_saved_priority_wins_and_unrelated_identity_does_not_match():
 r=dict(object_type="HostSystem",object_key="h",object_name="host")
 assert category_level([category("P3")],r)=="P3"
 assert category_level([category("P3"),category("P1")],r)=="P1"
 assert category_level([category("P1",key="different")],r)=="text"
 assert category_level([],r)=="text"
def test_host_rows_and_usage_without_issue_are_neutral():
 record=dict(object_type="HostSystem",object_key="h",object_name="host",path="host",
 properties=dict(connection_state="connected",host_memory_bytes=1000000,memory_usage_avg=99,cpu_usage_avg=99))
 model=build_from_records([record],caliber={"categories":[category()]})
 assert model["hosts"][0]["status_level"]=="P3"
 neutral=_home_sections(build_from_records([record],caliber={"categories":[]}))
 assert all(k.get("role","text")=="text" for k in neutral["kpis"] if k["key"] in {"cpu","memory","Datastore","certificate"})
def test_delete_confirm_revision_failure_and_cancel(window,monkeypatch):
 w,_,app=window
 plan=dict(schedule_id="isolated",revision=3,name="测试计划")
 w._plans=[plan];w._selected_plan_id=lambda:"isolated"
 calls=[];w._nov_new_plan=lambda:calls.append("new");w._reload_plans=lambda:calls.append("reload")
 def delete(sid,revision):calls.append((sid,revision))
 w._plan_service=lambda:SimpleNamespace(delete_plan=delete)
 messages=[]
 def yes(parent,title,text,*args):messages.append(text);return QMessageBox.Yes
 monkeypatch.setattr(QMessageBox,"question",yes)
 w._nov_delete_plan()
 assert calls==[("isolated",3),"new","reload"]
 assert "测试计划" in messages[0] and "已生成的巡检记录和报告会保留" in messages[0]
 def error(*_):raise ValueError("计划正在执行，不能删除")
 w._plan_service=lambda:SimpleNamespace(delete_plan=error)
 w._nov_delete_plan();assert w.plan_editor_status.text()=="计划正在执行，不能删除"
 assert not w.plan_editor_status.isHidden()
 calls.clear();monkeypatch.setattr(QMessageBox,"question",lambda *args:QMessageBox.No)
 w._nov_delete_plan();assert not calls
def test_log_cancel_restores_ui_and_can_run_again(window,monkeypatch):
 import vstacklens.application.log_analysis_service as module
 from PySide6.QtTest import QTest
 class Cancelled(Exception):pass
 monkeypatch.setattr(module,"LogAnalysisCancelled",Cancelled,raising=False)
 w,_,app=window
 w._current_log_analysis_config=lambda:SimpleNamespace()
 monkeypatch.setattr(w.service,"validate_log_analysis_config",lambda cfg:[])
 w._refresh_all_data=lambda:None
 def run(config,progress_callback=None,cancel_requested=None):
  assert callable(cancel_requested)
  end=time.monotonic()+5
  while not cancel_requested() and time.monotonic()<end:time.sleep(.005)
  assert cancel_requested()
  raise Cancelled()
 monkeypatch.setattr(w.service,"run_log_analysis",run)
 for _ in range(2):
  w._start_log_analysis()
  assert not w.log_start_button.isEnabled()
  w._cancel_log_analysis()
  end=time.monotonic()+8
  while w.log_worker is not None and time.monotonic()<end:
   app.processEvents();QTest.qWait(10);time.sleep(.002)
  assert w.log_worker is None
  assert w.log_stage_label.text()=="已取消"
  assert w.log_start_button.isEnabled()
  assert not w.open_log_html_button.isEnabled()

def test_cluster_tags_and_storage_use_exact_saved_grades():
 cluster=dict(object_type="ClusterComputeResource",object_key="c",object_name="cluster",path="cluster",properties={"ha_enabled":False,"drs_enabled":False,"datastore_names":["ds"]})
 ds=dict(object_type="Datastore",object_key="d",object_name="ds",path="ds",properties={"datastore_capacity_gb":100,"datastore_used_gb":95})
 cats=[dict(category_id=key,priority=level,affected_objects=[dict(object_type=kind,object_key=obj,object_name=name)])
 for key,level,kind,obj,name in [("CLUSTER-HA","P2","Cluster","c","cluster"),("CLUSTER-DRS","P3","Cluster","c","cluster"),("DS-CAPACITY","P1","Datastore","d","ds")]]
 model=_home_sections(build_from_records([cluster,ds],caliber={"categories":cats}))
 assert model["clusters"][0]["ha_role"]=="P2"
 assert model["clusters"][0]["drs_role"]=="P3"
 assert next(k for k in model["kpis"] if k["key"]=="Datastore")["role"]=="P1"
 assert model["stores"][0]["role"]=="P1"

def test_worker_adapts_new_engine_through_unchanged_legacy_facade(monkeypatch):
 import vstacklens.application.log_analysis_service as module
 class Cancelled(Exception):pass
 monkeypatch.setattr(module,"LogAnalysisCancelled",Cancelled,raising=False)
 tokens=[]
 class Engine:
  def run(self,config,progress_callback=None,cancel_requested=None):
   tokens.append(cancel_requested)
   raise Cancelled()
 class Facade:
  def __init__(self):self.log_analysis_service=Engine()
  def run_log_analysis(self,config,progress_callback=None):
   return self.log_analysis_service.run(config,progress_callback=progress_callback)
 service=Facade();original=service.log_analysis_service
 worker=LogAnalysisWorker(service,None)
 cancelled=[];failures=[]
 worker.cancelled.connect(lambda:cancelled.append(True));worker.failed.connect(failures.append)
 worker.run()
 assert cancelled==[True] and not failures and callable(tokens[0])
 assert service.log_analysis_service is original and "run" not in original.__dict__

def test_legacy_engine_still_finishes_without_cancel_parameter():
 class Legacy:
  def run_log_analysis(self,config,progress_callback=None):return "legacy"
 result=[];worker=LogAnalysisWorker(Legacy(),None);worker.completed.connect(result.append)
 worker.run();assert result==["legacy"]
