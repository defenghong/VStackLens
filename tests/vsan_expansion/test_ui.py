from __future__ import annotations

import os
import threading
import time
import re
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QPushButton, QLabel, QTableWidget, QPlainTextEdit, QWidget, QVBoxLayout

from vstacklens.vsan_expansion.controller import Controller
from vstacklens.vsan_expansion.fixtures import load_scene
from vstacklens.vsan_expansion.store import Repository
from vstacklens.vsan_expansion.ui.window import ExpansionWindow, ExpansionPanel, local_time


def test_undo_summary_shows_removed_vmks_instead_of_truncated_management_dict():
    before = [{"device": "vmk0", "ip": "192.0.2.14", "roles": ["management"]}, {"device": "vmk1", "ip": "198.18.20.14", "roles": ["vmotion"]}, {"device": "vmk2", "ip": "198.18.30.14", "roles": ["vsan"]}]
    text = ExpansionWindow.change_summary(before)
    assert "3 个对象" in text and "vmk1" in text and "vmk2" in text and "198.18.30.14" in text


def test_live_pause_and_start_reasons_do_not_use_simulation_labels(window):
    from types import SimpleNamespace
    from PySide6.QtGui import QCloseEvent
    from test_live_backend import FakeWorld
    w = FakeWorld()
    window.controller.load(w.source,w.plan)
    window.controller.repository.save_allowed_vcenters(w.registry)
    window.reader = SimpleNamespace()
    window.new_password = "fake-only"
    window.controller.needs_refresh = True
    assert "模拟" not in window.execution_start_reason()
    window.controller.needs_refresh = False
    for finding in window.controller.findings:
        if finding.grade == "confirm": window.controller.confirm(finding.code,True)
    for task in window.controller.manuals():
        if task["stage"] == "before": window.controller.verify_manual(task["id"])
    window.simulation_worker = SimpleNamespace(isRunning=lambda:True)
    try:
        assert window.execution_start_reason() == "真实执行正在进行"
        window.engine, window.real_execution = w.engine(), True
        event = QCloseEvent()
        window.closeEvent(event)
        assert not event.isAccepted() and "模拟" not in window.footer_status.text()
    finally:
        window.simulation_worker = None


@pytest.mark.parametrize("status",["paused","failed","waiting_exit"])
def test_interrupted_undo_ui_shows_progress_and_locks_all_forward_buttons(window,status):
    from test_live_repair4 import prepared
    from vstacklens.vsan_expansion.executor.recovery import INTERRUPTED
    w,e = prepared()
    def stopped(event):
        if event["action"] == "撤销步骤开始" and event["step"] == 7:
            raise SystemExit("Stopped before step7 SDK call")
    e.callback = stopped
    with pytest.raises(SystemExit): e.rollback()
    e.status = status  # Also cover a stale forward status on an undo record.
    window.controller.load(e.snapshot,w.plan)
    window.controller.repository.save_allowed_vcenters(w.registry)
    window.engine,window.real_execution = e,True
    window.show_page(8,force=True)
    buttons = {button.text():button for button in window.scroll.widget().findChildren(QPushButton)}
    for title in ("继续执行","重试本步","人工处理后继续","退出维护模式"):
        if title in buttons: assert not buttons[title].isEnabled()
    text = "\n".join(label.text() for label in window.scroll.widget().findChildren(QLabel))
    assert "撤销中途中断" in text and "已撤步骤：8" in text and "还剩步骤：7、3" in text
    assert "只能用 undo" in text
    dialog = window.confirmation_dialog("rollback")
    cells = [t.item(r,c).text() for t in dialog.findChildren(QTableWidget) for r in range(t.rowCount()) for c in range(t.columnCount()) if t.item(r,c)]
    assert all(value in cells for value in ("已撤销",INTERRUPTED,"待撤销"))
    before,count = e.report(),len(w.calls)
    window.engine_command("resume")
    assert e.report()==before and len(w.calls)==count and "只能用 undo" in window.footer_status.text()
    dialog.close()


@pytest.fixture(scope="session")
def qt_app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def window(qt_app, tmp_path):
    controller = Controller(Repository(tmp_path / "local"))
    widget = ExpansionWindow(controller, offline="standard")
    widget.show()
    qt_app.processEvents()
    yield widget
    widget.close()
    qt_app.processEvents()


def test_all_pages_render_without_real_execution_action(window, qt_app):
    for index in range(11):
        assert window.show_page(index, force=True)
        qt_app.processEvents()
        assert window.scroll.widget() is not None
        buttons = [b.text() for b in window.findChildren(QPushButton)]
        assert "开始执行" not in buttons
        assert "退出维护模式" not in buttons
    assert "离线演练" in window.banner.text()


def test_sidebar_cannot_skip_blocking_cluster(window, qt_app):
    window._load_scene("resync-objects")
    assert window.show_page(1)
    assert not window.next.isEnabled()
    assert not window.show_page(5)
    assert window.page_index == 1
    assert "阻断" in window.footer_status.text()
    assert window.show_page(6)  # Human remediation remains accessible.
    assert window.show_page(9)  # Independent acceptance does not require expansion.


def test_confirming_current_findings_unlocks_next_page(window):
    window._load_scene("confirmations")
    window.show_page(1, force=True)
    for finding in window.page_findings():
        if finding.grade == "confirm":
            window.confirm(finding.code, True, "已核对测试备注")
    assert window.next.isEnabled()
    note = window.controller.confirmations["C-03"]["note"]
    assert note == "已核对测试备注"


def test_live_planning_suggested_ip_requires_explicit_adoption(window):
    snapshot = load_scene("standard")
    snapshot.origin["mode"] = "archive"
    window.controller.load(snapshot)
    window.show_page(4, force=True)
    vmk = window.plan["network"]["vmks"]["vsan"]
    assert vmk["ip"] == ""
    assert vmk["suggested_ip"]
    window.use_suggestion("vsan", vmk["suggested_ip"])
    assert window.plan["network"]["vmks"]["vsan"]["ip"] == vmk["suggested_ip"]


def test_bad_disk_is_not_selectable_in_group_and_cleanup_is_local(window):
    window._load_scene("version-disks")
    window.show_page(5, force=True)
    window.disk_table.selectRow(0)
    window.add_cleanup()
    assert window.plan["cleanup_disk_ids"]
    assert window.snapshot.get("new.disks")[0]["partitions"] is True
    assert any(m["id"].startswith("clean/") for m in window.controller.manuals())


def test_manual_switch_confirmation_unblocks_manual_page(window):
    window.show_page(6, force=True)
    assert "待核实" in window.gate(6)
    window.verify_manual("physical_network")
    assert window.controller.manual_states["physical_network"]["status"] == "manual"
    assert window.gate(6)  # The other mandatory preparation items still gate.
    for row in window.controller.manuals():
        if row["stage"] == "before" and row.get("tier") == "required": window.verify_manual(row["id"])
    assert not window.gate(6)


def test_preparation_navigation_and_shared_address_editors(window):
    assert window.navigation.count() == 11
    assert "一、前置准备" in window.navigation.item(0).text()
    assert "二、自动配置与执行" in window.navigation.item(8).text()
    window.show_page(3,force=True)
    assert window.address_fields["management.ip"].isReadOnly()
    field = window.address_fields["base.hostname"]
    field.setText("customer-planned-host")
    field.editingFinished.emit()
    assert window.plan["base"]["hostname"] == "customer-planned-host"
    key = next(iter(window.plan["network"]["vmks"]))
    prefix = window.plan["network"]["vmks"][key]["ip"].rsplit(".",1)[0]
    field = window.address_fields[f"vmk.{key}.ip"]
    field.setText(prefix+".44")
    field.editingFinished.emit()
    assert window.plan["network"]["vmks"][key]["ip"] == prefix+".44"
    field = window.address_fields["base.ntp_servers"]
    field.setText("192.0.2.124")
    field.editingFinished.emit()
    assert "用户修改" in window.address_sources["base.ntp_servers"].text()
    window.show_page(4,force=True)
    assert window.vmk_fields[(key,"ip")].text() == prefix+".44"
    field = window.vmk_fields[(key,"ip")]
    field.setText(prefix+".45")
    field.editingFinished.emit()
    window.show_page(3,force=True)
    assert window.address_fields[f"vmk.{key}.ip"].text() == prefix+".45"
    assert any(f.code.startswith("P-02") for f in window.page_findings())


def test_required_preparation_gates_start_but_advisory_does_not(window):
    for f in window.controller.findings:
        if f.grade == "confirm": window.controller.confirm(f.code,True)
    window.show_page(7,force=True)
    start = next(b for b in window.scroll.widget().findChildren(QPushButton) if b.text()=="开始执行（模拟）")
    assert not start.isEnabled() and "DNS" in window.execution_start_reason()
    for task in window.controller.manuals():
        if task["stage"] == "before" and task.get("tier") == "required":
            window.controller.verify_manual(task["id"],"客户","客户甲","现场已核对")
    window.render()
    start = next(b for b in window.scroll.widget().findChildren(QPushButton) if b.text()=="开始执行（模拟）")
    assert start.isEnabled() and not window.execution_start_reason()
    cells = [t.item(r,c).text() for t in window.scroll.widget().findChildren(QTableWidget) for r in range(t.rowCount()) for c in range(t.columnCount()) if t.item(r,c)]
    assert "未确认（建议项）" in cells and "必须确认" in cells and "建议确认" in cells
    assert "客户" in cells and any("客户甲" in text for text in cells)
    window.show_page(6,force=True)
    text = "\n".join(w.text() for w in window.scroll.widget().findChildren(QLabel))
    assert "必须确认" in text and "建议确认" in text and not window.gate(6)


def test_dns_confirmation_records_both_current_hostname_and_planned_records(window):
    window.snapshot.get("new.base")["domain"] = ""
    window.controller.evaluate()
    assert any(f.code == "H-11" for f in window.controller.pending())
    window.show_page(6, force=True)
    buttons = window.scroll.widget().findChildren(QPushButton)
    combined = next(button for button in buttons if button.text() == "确认 DNS 记录和主机名")
    combined.click()
    finding = next(f for f in window.controller.findings if f.code == "H-11")
    assert window.controller.is_confirmed(finding)
    assert window.controller.manual_states["dns_records"]["status"] == "manual"
    window.plan["base"]["domain"] = "updated.example.invalid"
    assert not next(row for row in window.controller.preparation() if row["id"] == "dns_records")["satisfied"]


def test_saving_then_reopening_requires_reread(window):
    path = window.controller.save()
    window.controller.open_plan(path)
    window.render()
    assert path.name in window.banner.text()
    assert "重新读取" in window.gate(1)
    window.reread()
    assert not window.controller.needs_refresh


def test_upstream_changes_mark_later_pages_for_review(window):
    window.set_plan("license_id", "demo-esxi", 3)
    assert {4, 5, 6, 7}.issubset(window.review_needed)
    window.show_page(4, force=True)
    assert 4 not in window.review_needed
    assert {5, 6, 7}.issubset(window.review_needed)


def test_host_comparison_is_on_host_page(window):
    window.show_page(2, force=True)
    labels = [w.text() for w in window.scroll.widget().findChildren(QLabel)]
    assert "新主机与现有节点对比" in labels
    window.show_page(10, force=True)
    labels = [w.text() for w in window.scroll.widget().findChildren(QLabel)]
    assert "新主机与现有节点对比" not in labels


def test_acceptance_is_readable_and_themes_keep_operating_surface(window):
    window.show_page(9, force=True)
    tables = window.scroll.widget().findChildren(QTableWidget)
    texts = [table.item(row, col).text() for table in tables for row in range(table.rowCount()) for col in range(table.columnCount()) if table.item(row, col)]
    assert "集群裸容量" in texts
    assert any("TB" in text for text in texts)
    from vstacklens.desktop.theme import DARK

    window.theme_combo.setCurrentIndex(1)
    assert DARK["background"] in window.styleSheet()
    assert window.page_index == 9


def test_primary_times_use_beijing_timezone():
    assert local_time("2026-11-12T00:00:00+00:00") == "2026-11-12 08:00:00 北京时间"


def test_unknown_boot_disk_does_not_claim_cleanup_generated(window):
    window._load_scene("version-disks")
    disk = window.snapshot.get("new.disks")[0]
    disk["boot"] = None
    window.show_page(5, force=True)
    window.disk_table.selectRow(0)
    window.add_cleanup()
    assert disk["id"] not in window.plan["cleanup_disk_ids"]
    assert "未生成" in window.footer_status.text()
    assert "无法排除启动盘" in window.footer_status.text()


def test_shared_vmk_has_one_card_and_one_ip(window):
    window._load_scene("shared-vmk")
    window.show_page(4, force=True)
    assert set(window.plan["network"]["vmks"]) == {"shared"}
    assert set(window.vmk_fields) == {("shared", key) for key in ("ip", "mask", "gateway", "vlan", "mtu", "portgroup", "switch", "tcpip_stack")}
    labels = [w.text() for w in window.scroll.widget().findChildren(QLabel)]
    assert "vMotion + vSAN" in labels


def test_network_verify_only_differences_are_visible_and_block(window):
    window._load_scene("verify-mismatch")
    window.show_page(4, force=True)
    assert any(f.code.startswith("N-") and f.grade == "block" for f in window.page_findings())
    assert "阻断" in window.gate(4)


def test_real_execution_requires_insurance_and_archive_remains_simulated(window):
    window.snapshot.origin["mode"] = "live"
    window.show_page(7, force=True)
    starts = [button for button in window.scroll.widget().findChildren(QPushButton) if button.text() == "开始执行（真实环境）"]
    assert len(starts) == 1 and not starts[0].isEnabled()
    assert "不在允许真实执行" in window.execution_start_reason()
    window.snapshot.origin["mode"] = "archive"
    assert "真实执行" not in window.execution_start_reason()


def test_reconnect_reads_only_new_host_with_configured_timeout(window, monkeypatch):
    from vstacklens.vsan_expansion.model import Snapshot
    window.snapshot.origin["mode"] = "live"
    window.show_page(2, force=True)
    window.new_password_edit.setText("only-in-memory")
    window.controller.repository.save_read_timeout(45)
    calls = []
    class Reader:
        def read_new_host(self, snapshot, host, password, timeout):
            calls.append((host, password, timeout))
            return Snapshot.from_dict(snapshot.to_dict())
    window.reader = Reader()
    class Worker:
        class progress:
            @staticmethod
            def emit(*args):
                pass
        cancel_event = threading.Event()
    monkeypatch.setattr(window, "start_worker", lambda callback, complete: complete(callback(Worker())))
    before = window.snapshot.reads["host.host-11.identity"].read_at
    window.reconnect_new_host()
    assert calls == [("192.0.2.14", "only-in-memory", 45)]
    assert window.snapshot.reads["host.host-11.identity"].read_at == before


def test_simulation_ui_stops_for_independent_exit_confirmation(window, qt_app, monkeypatch):
    from PySide6.QtWidgets import QDialog

    def wait_for_stage(expected):
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            qt_app.processEvents()
            if window.simulation_worker is None and window.engine.status == expected:
                return
            if window.simulation_worker is None:
                break
            time.sleep(.005)
        pytest.fail(f"等待 {expected} 超时或提前结束，当前 {window.engine.status}：{window.engine.error}")

    for finding in window.controller.findings:
        if finding.grade == "confirm":
            window.controller.confirm(finding.code, True)
    for manual in window.controller.manuals():
        if manual["stage"] == "before":
            window.controller.verify_manual(manual["id"])
    assert not window.execution_start_reason()
    monkeypatch.setattr(QDialog, "exec", lambda dialog: QDialog.Accepted)
    window.start_simulation()
    wait_for_stage("waiting_exit")
    window.exit_simulation_maintenance()
    wait_for_stage("completed")
    assert window.acceptance_data is not None
    assert any(e["event"] == "模拟执行" for e in window.controller.history()[0]["events"])


def test_failure_page_contains_exact_error_and_post_join_rollback_is_disabled(window):
    from PySide6.QtWidgets import QDialogButtonBox
    from vstacklens.vsan_expansion.executor.engine import SimulationEngine
    for finding in window.controller.findings:
        if finding.grade == "confirm":
            window.controller.confirm(finding.code, True)
    for manual in window.controller.manuals():
        if manual["stage"] == "before":
            window.controller.verify_manual(manual["id"])
    window.engine = SimulationEngine(window.snapshot, window.plan, confirmations=window.controller.confirmations,
                                     manual_states=window.controller.manual_states, fault="diskgroup-failure")
    window.engine.run()
    assert window.engine.current_step == 12
    window.show_page(8, force=True)
    texts = [item.text() for item in window.scroll.widget().findChildren(QLabel)]
    assert any("SimulatedDiskError" in text for text in texts)
    assert any("主机已进入 vSAN 集群" in text for text in texts)
    dialog = window.confirmation_dialog("rollback")
    assert not dialog.findChild(QDialogButtonBox).button(QDialogButtonBox.Ok).isEnabled()
    dialog.close()


def test_shared_probe_sends_once_and_keeps_result_under_vmk_key(window, monkeypatch):
    window._load_scene("shared-vmk")
    window.snapshot.origin["mode"] = "live"
    calls = []
    class Reader:
        def probe(self, snapshot, role, ip):
            calls.append((role, ip))
            return {"reply": False}
    window.reader = Reader()
    class Worker:
        class progress:
            @staticmethod
            def emit(*args):
                pass
        cancel_event = threading.Event()
    monkeypatch.setattr(window, "start_worker", lambda callback, complete: complete(callback(Worker())))
    window.probe_ip("shared")
    assert calls == [("vsan", window.plan["network"]["vmks"]["shared"]["ip"])]
    assert window.plan["probe_results"]["shared"]["reply"] is False


def page_text(widget):
    texts = [label.text() for label in widget.findChildren(QLabel)]
    texts.extend(box.toPlainText() for box in widget.findChildren(QPlainTextEdit))
    for grid in widget.findChildren(QTableWidget):
        texts.extend(grid.item(row, col).text() for row in range(grid.rowCount()) for col in range(grid.columnCount()) if grid.item(row, col))
    return "\n".join(texts)


def test_panel_embeds_without_standalone_shell_and_inherits_theme(qt_app, tmp_path):
    from vstacklens.desktop import theme
    theme.set_theme("dark")
    host = QWidget()
    layout = QVBoxLayout(host)
    panel = ExpansionPanel(Controller(Repository(tmp_path / "embed")), offline="standard")
    layout.addWidget(panel)
    host.show()
    qt_app.processEvents()
    assert panel.parentWidget() is host
    assert panel.theme_combo.currentIndex() == 1
    assert panel.controller.repository.allowed_vcenters == []
    host.close()
    theme.set_theme("light")


def test_all_pages_present_fields_without_python_dict_or_internal_host_ids(window):
    for page in range(11):
        window.show_page(page, force=True)
        text = page_text(window.scroll.widget())
        assert not re.search(r"\bhost-\d+\b", text), (page, text)
        assert not re.search(r"\{\s*['\"]|\[\s*\{", text), (page, text)
    window.show_page(4, force=True)
    assert "esxi01" in page_text(window.scroll.widget())


def test_settings_insurance_defaults_empty_and_timeouts_are_explicit(window):
    dialog = window.settings_dialog()
    assert dialog.insurance_table.rowCount() == 0
    assert {key: value.value() for key, value in dialog.task_fields.items()} == {
        "add_host": 300, "maintenance": 900, "dvs": 300, "move_host": 300, "disk_group": 1800, "other": 300, "readback": 30}
    assert window.controller.repository.allowed_vcenters == []
    dialog.close()


def test_confirmation_displays_target_and_certificate_fields(window):
    window.plan["certificate_thumbprint"] = "AA:BB:CC"
    window.plan["certificate_evidence"] = {"sha256": "DD:EE:FF"}
    dialog = window.confirmation_dialog("start")
    text = page_text(dialog)
    assert "vc.example.test" in text
    assert "vSAN-Production" in text
    assert "192.0.2.14" in text and "esxi04" in text
    assert "AA:BB:CC" in text and "DD:EE:FF" in text
    assert "{'" not in text
    dialog.close()


def test_completed_execution_updates_navigation_two_through_eight(window):
    from vstacklens.vsan_expansion.executor.engine import SimulationEngine
    for finding in window.controller.findings:
        if finding.grade == "confirm":
            window.controller.confirm(finding.code, True)
    for manual in window.controller.manuals():
        if manual["stage"] == "before":
            window.controller.verify_manual(manual["id"])
    window.engine = SimulationEngine(window.snapshot, window.plan, confirmations=window.controller.confirmations, manual_states=window.controller.manual_states)
    window.engine.run()
    window.show_page(8, force=True)
    assert window.engine.status == "waiting_exit"
    assert all("未开始" not in window.navigation.item(index).text() for index in range(1, 8))


def test_missing_unregistered_host_certificate_stops_before_backend_creation(window, monkeypatch):
    from types import SimpleNamespace
    from vstacklens.vsan_expansion.readers.live import Credentials
    window.snapshot.origin["mode"] = "live"
    window.controller.repository.save_allowed_vcenters([{"address": "vc.example.test", "instance_uuid": "synthetic-vcenter"}])
    window.reader = SimpleNamespace(credentials=Credentials("vc.example.test", "engineer", "memory-only"))
    window.new_password = "root-memory-only"
    for finding in window.controller.findings:
        if finding.grade == "confirm":
            window.controller.confirm(finding.code, True)
    for manual in window.controller.manuals():
        if manual["stage"] == "before":
            window.controller.verify_manual(manual["id"])
    assert not window.execution_start_reason()
    monkeypatch.setattr(window, "start_worker", lambda callback, complete: complete({"sha256": "no-sha1"}))
    with pytest.raises(ValueError, match="SHA-1"):
        window.start_simulation()
    assert window.engine is None


def test_live_start_reads_and_confirms_certificate_before_fake_backend(window, qt_app, monkeypatch):
    from types import SimpleNamespace
    from copy import deepcopy
    from PySide6.QtWidgets import QDialog
    from vstacklens.vsan_expansion.readers.live import Credentials
    from vstacklens.vsan_expansion.executor import live_backend, engine as engine_module
    from vstacklens.vsan_expansion.readers import certificates
    window.snapshot.origin["mode"] = "live"
    window.controller.repository.save_allowed_vcenters([{"address": "vc.example.test", "instance_uuid": "synthetic-vcenter"}])
    window.reader = SimpleNamespace(credentials=Credentials("vc.example.test", "engineer", "memory-only"))
    window.new_password = "root-memory-only"
    for finding in window.controller.findings:
        if finding.grade == "confirm":
            window.controller.confirm(finding.code, True)
    for manual in window.controller.manuals():
        if manual["stage"] == "before":
            window.controller.verify_manual(manual["id"])
    calls = []
    def certificate(server, timeout):
        calls.append("certificate")
        assert server == "192.0.2.14" and timeout == 15
        return {"sha1": "AA:BB:CC", "sha256": "DD:EE:FF", "address": server}
    monkeypatch.setattr(certificates, "read_certificate_fingerprint", certificate)
    def confirm(kind):
        calls.append("confirm")
        assert window.plan["certificate_thumbprint"] == "AA:BB:CC"
        return SimpleNamespace(exec=lambda: QDialog.Accepted)
    monkeypatch.setattr(window, "confirmation_dialog", confirm)
    class Worker:
        pass
    monkeypatch.setattr(window, "start_worker", lambda callback, complete: complete(callback(Worker())))
    class Backend:
        def __init__(self, credentials, snapshot, plan, **kwargs):
            calls.append("backend")
            assert kwargs["new_password"] == "root-memory-only"
            assert kwargs["registry"] == window.controller.repository.allowed_vcenters
            assert plan["certificate_thumbprint"] == "AA:BB:CC"
            self.registry = kwargs["registry"]
        def close(self):
            calls.append("close")
    class Engine:
        def __init__(self, snapshot, plan, **kwargs):
            calls.append("engine")
            self.is_live = True
            self.snapshot = snapshot
            self.environment = kwargs["backend"]
            self.plan = plan
            self.allowed_vcenters = kwargs["allowed_vcenters"]
            self.current_step, self.current_substep = 1, "假对象，无网络请求"
            self.status, self.final_findings, self.steps = "ready", [], []
        def undo_started(self):
            return False  # Certificate-start fixture has no prior execution/undo.
        def run(self):
            calls.append("run")
            self.status = "waiting_exit"
        def report(self):
            return {"mode": "live", "simulation": False, "steps": [], "log": [], "events": [], "snapshot": self.snapshot.to_dict(), "status": self.status}
    monkeypatch.setattr(live_backend, "LiveBackend", Backend)
    monkeypatch.setattr(engine_module, "SimulationEngine", Engine)
    window.start_simulation()
    deadline = time.monotonic() + 5
    while window.simulation_worker is not None and time.monotonic() < deadline:
        qt_app.processEvents()
        time.sleep(.005)
    assert calls[:5] == ["certificate", "confirm", "backend", "engine", "run"]
    assert window.real_execution
    window.controller.repository.save_allowed_vcenters([])
    window.render()
    exit_buttons = [button for button in window.scroll.widget().findChildren(QPushButton) if button.text() == "退出维护模式"]
    assert exit_buttons and not exit_buttons[0].isEnabled()
