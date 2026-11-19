"""Close preference decision and cooperative batch execution, entirely offline."""
import time
from types import SimpleNamespace
import pytest
from PySide6.QtCore import Qt,QTimer
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QMessageBox,QApplication
from PySide6.QtTest import QTest
from test_stage3_batch_inspection import setup
from test_stage4_desktop_runtime import window
from pathlib import Path
def record_dir(tmp_path):
 import os
 path=Path(os.environ.get("VSTACKLENS_PATCH_CAPTURE_DIR") or tmp_path)
 path.mkdir(parents=True,exist_ok=True)
 return path

@pytest.mark.parametrize("preference,selection,expected",[
 ("exit",None,"exit"),("tray",None,"tray"),("ask","exit","exit"),("ask","tray","tray"),("ask",None,"cancel")])
def test_resolve_preference_before_one_exit_confirmation(window,monkeypatch,preference,selection,expected):
 w,_,app=window;calls=[]
 with monkeypatch.context() as m:
  m.setattr(w,"_read_close_choice",lambda:preference)
  m.setattr(w,"_tray_available",lambda:True)
  m.setattr(w,"_running_task_names",lambda:["标准巡检","批量巡检"])
  m.setattr(w,"_choose_close_action",lambda:(calls.append("choice") or selection,False))
  m.setattr(w,"_begin_exit",lambda:calls.append("exit"))
  def question(parent,title,text,*args):
   calls.append("confirm")
   assert "标准巡检" in text and "退出会取消" in text
   return QMessageBox.Yes
  m.setattr(QMessageBox,"question",question)
  w._safe_close(QCloseEvent())
  assert calls.count("choice")==(1 if preference=="ask" else 0)
  assert calls.count("confirm")==(1 if expected=="exit" else 0)
  assert calls.count("exit")==(1 if expected=="exit" else 0)
  if expected=="tray":assert not w.isVisible() and not w._batch_closing

def test_exit_return_does_not_cancel_or_change_preference(window,monkeypatch):
 w,_,app=window;calls=[]
 with monkeypatch.context() as m:
  m.setattr(w,"_read_close_choice",lambda:"exit")
  m.setattr(w,"_running_task_names",lambda:["标准巡检"])
  m.setattr(QMessageBox,"question",lambda *args:QMessageBox.No)
  m.setattr(w,"_begin_exit",lambda:calls.append("exit"))
  w._safe_close(QCloseEvent())
  assert not calls and w.isVisible() and not w._batch_closing

def test_exit_question_uses_native_labels_and_is_patchable(window,monkeypatch,tmp_path):
 record=record_dir(tmp_path)
 w,_,app=window
 from vstacklens.desktop.theme import apply_application_theme
 apply_application_theme(app,"light")
 captured=[]
 # A fail-fast external plugin may preserve the native binding; ordinary
 # pytest uses the untouched native question directly.
 native=getattr(QMessageBox,"_patch_native_question",QMessageBox.question)
 def choose_back():
  box=QApplication.activeModalWidget()
  assert isinstance(box,QMessageBox)
  captured.append([box.button(QMessageBox.No).text(),box.button(QMessageBox.Yes).text()])
  assert box.grab().save(str(record/"FP-U1-退出偏好-确认框.png"))
  box.button(QMessageBox.No).click()
 with monkeypatch.context() as m:
  m.setattr(QMessageBox,"question",native)
  QTimer.singleShot(120,choose_back)
  m.setattr(w,"_read_close_choice",lambda:"exit")
  m.setattr(w,"_running_task_names",lambda:["标准巡检","批量巡检"])
  w._safe_close(QCloseEvent())
  assert not w._batch_closing
 assert captured==[["返回","仍然退出"]]

def test_tray_keeps_actual_batch_running_and_completes_both_targets(window,monkeypatch,tmp_path):
 record=record_dir(tmp_path)
 w,(service,batch,settings,ids,credentials,control),app=window
 w._open_batch();w._batch_manager=batch
 control["behaviors"]["192.0.2.10"]="block"
 for row,env in enumerate(w._batch_profiles):
  w.batch_targets.item(row,0).setCheckState(Qt.Checked)
  w.batch_targets.cellWidget(row,4).setText(credentials[env.environment_id].username)
  w.batch_targets.cellWidget(row,5).setText(credentials[env.environment_id].password)
 w.batch_start_button.click()
 end=time.monotonic()+15
 while not control["started"].is_set() and time.monotonic()<end:app.processEvents();time.sleep(.01)
 assert control["started"].is_set() and w.batch_worker.isRunning()
 with monkeypatch.context() as m:
  m.setattr(w,"_read_close_choice",lambda:"tray")
  m.setattr(w,"_tray_available",lambda:True)
  m.setattr(QMessageBox,"question",lambda *args:pytest.fail("tray must not ask to cancel"))
  w.close();app.processEvents()
  assert not w.isVisible() and not w._batch_closing and w.batch_worker.isRunning()
  from vstacklens.desktop.theme import apply_application_theme
  apply_application_theme(app,"light")
  from PySide6.QtCore import QCoreApplication,QEvent
  for _ in range(4):
   QCoreApplication.sendPostedEvents(None,QEvent.DeferredDelete)
   app.processEvents();QTest.qWait(25);time.sleep(.002)
  assert not w.isVisible() and w.batch_worker.isRunning()
  assert w.grab().save(str(record/"FP-U1-托盘偏好-隐藏窗口前内容.png"))
  (record/"托盘实测状态.txt").write_text("关闭偏好=tray\n实际窗口isVisible=False\n批任务isRunning=True\n_batch_closing=False\n退出确认次数=0\n",encoding="utf-8")
 control["release"].set()
 end=time.monotonic()+25
 while w.batch_worker is not None and time.monotonic()<end:
  app.processEvents();QTest.qWait(10);time.sleep(.002)
 assert w.batch_worker is None
 assert w._batch_snapshot["counts"]["completed"]==2
 assert len(control["calls"])==2
