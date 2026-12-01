"""Exercise the explicitly enabled path through real Qt widgets, offscreen."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QMessageBox

from vstacklens.disk_maintenance.executor.scenarios import GIB, HOST
from vstacklens.disk_maintenance.model import ACCESS, FULL

from fake_vcenter import ADDRESS, INSTANCE, FakeVCenter
from test_panel import click, mount, screen, select_old, wait


def mounted_live(tmp_path):
    fake = FakeVCenter()
    host, panel = mount(tmp_path)
    panel.repository.save_settings("离屏构造工程师", [(ADDRESS, INSTANCE)])
    panel.reader = fake
    panel.use_snapshot(fake.plan_snapshot())
    select_old(panel)
    return fake, host, panel


def approve_panel(panel, mode=FULL):
    click(panel.inspect_button)
    panel.method.setCurrentIndex(panel.method.findData("hot_swap"))
    for code, box in panel.prep_checks.items():
        if code in {"PRE-01", "PRE-02", "PRE-03", "PRE-04", "PRE-05"}:
            click(box)
    click(panel.plan_button)
    click(panel.mode_buttons[mode])
    click(panel.migration_confirm)
    for idx in range(panel.risk_list.count()):
        panel.risk_list.item(idx).setCheckState(Qt.CheckState.Checked)


def test_qt_preflight_no_auto_dispatch_and_refills_both_modes(tmp_path, monkeypatch):
    fake, host, panel = mounted_live(tmp_path)
    try:
        panel.prep_tabs.setCurrentIndex(2)
        assert not panel.live_mode.isChecked() and fake.calls == []
        monkeypatch.setattr(QMessageBox, "question", lambda *_args: QMessageBox.StandardButton.Yes)
        click(panel.preflight_button)
        wait(lambda: panel.worker is None, timeout=15)
        assert [name for name, *_ in fake.calls] == ["VsanPerformResourceCheck", "VsanPerformResourceCheck"]
        assert "预估已读回" in panel.status.text() and not panel.migration_confirm.isChecked()
        assert not any(choice.isChecked() for choice in panel.mode_buttons.values())
        screen(host, "11-假SDK预检结果")
    finally:
        panel.prepare_close()
        host.close()


def test_qt_waiting_live_uses_actual_observation_only(tmp_path, monkeypatch):
    fake, host, panel = mounted_live(tmp_path)
    try:
        approve_panel(panel)
        assert not panel.start_button.isEnabled()
        assert ADDRESS in panel.live_target.text() and INSTANCE in panel.live_target.text()
        click(panel.live_mode)
        monkeypatch.setattr(QMessageBox, "question", lambda *_args: QMessageBox.StandardButton.Yes)
        click(panel.start_button)
        wait(lambda: panel.worker is None and panel.engine is not None and panel.engine.record.status == "awaiting_swap", timeout=22)
        assert "真实执行" in panel.run_target.text()
        assert panel.origin.text().startswith("vCenter ·") and ADDRESS in panel.origin.text()
        assert "仍可见" in panel.inventory_state.text()
        fake.swap()
        wait(lambda: panel.worker is None and "已不在现场盘点" in panel.inventory_state.text())
        assert "新出现设备 1 块" in panel.inventory_state.text()
        screen(host, "12-假SDK真实模式等待读回")
        calls = len(fake.calls)
        fake.snapshot.host(HOST).maintenance = False
        wait(lambda: panel.worker is None and panel.engine.record.status == "blocked")
        assert panel.repository.load_run(panel.engine.record.id).maintenance_lost
        assert "未处于维护" in panel.metrics.text() and len(fake.calls) == calls
    finally:
        panel.prepare_close()
        host.close()


def test_qt_failed_without_any_write_reports_unchanged(tmp_path, monkeypatch):
    fake, host, panel = mounted_live(tmp_path)
    try:
        approve_panel(panel)
        click(panel.live_mode)
        fake.snapshot.hosts[1].connected = False
        monkeypatch.setattr(QMessageBox, "question", lambda *_args: QMessageBox.StandardButton.Yes)
        click(panel.start_button)
        wait(lambda: panel.worker is None and panel.engine is not None and panel.engine.record.status == "blocked")
        assert fake.calls == [] and "本次未做任何改动" in panel.run_status.text()
        screen(host, "13-假SDK真实模式零改动失败")
    finally:
        panel.prepare_close()
        host.close()


def test_qt_capacity_review_shows_both_readings_and_records_named_confirmation(tmp_path, monkeypatch):
    fake, host, panel = mounted_live(tmp_path)
    apply_effect = fake._effect

    def effect(method, args):
        result = apply_effect(method, args)
        if method == "EnterMaintenanceMode_Task":
            fake.snapshot.capacity_total -= 1600 * GIB
            fake.snapshot.capacity_free = 100 * GIB - 10
        return result

    monkeypatch.setattr(fake, "_effect", effect)
    monkeypatch.setattr(QMessageBox, "question", lambda *_args: QMessageBox.StandardButton.Yes)
    try:
        approve_panel(panel)
        panel.operator.setText("离屏复核工程师")
        click(panel.live_mode)
        click(panel.start_button)
        wait(lambda: panel.worker is None and panel.engine is not None and panel.engine.record.status == "reconfirm")
        assert panel.review_details.isVisible() and panel.review_button.isEnabled()
        assert all(token in panel.review_details.text() for token in ("批准", "当前", "集群成员", "预估", "低于下限 10 字节"))
        assert "全量迁移（本次进入维护时指定）" in panel.metrics.text()
        assert [name for name, *_ in fake.calls] == ["EnterMaintenanceMode_Task"]
        screen(host, "14-维护中容量复核")
        panel.review_note.setText("已审核本次可用容量和原组")
        click(panel.review_button)
        wait(lambda: panel.worker is None and panel.engine.record.status == "paused")
        saved = panel.repository.load_run(panel.engine.record.id)
        assert saved.maintenance_capacity_review.approval.by == "离屏复核工程师"
        assert saved.maintenance_capacity_review.comparison["shortfalls"] == {"capacity_free": 10}
        assert panel.continue_button.isEnabled() and not panel.review_details.isVisible()
        assert [name for name, *_ in fake.calls] == ["EnterMaintenanceMode_Task"]
    finally:
        panel.prepare_close()
        host.close()


def test_qt_ensure_accessibility_shows_components_and_only_records_handoff(tmp_path, monkeypatch):
    host, panel = mount(tmp_path, offline="S-02")
    monkeypatch.setattr(QMessageBox, "question", lambda *_args: QMessageBox.StandardButton.Yes)
    try:
        select_old(panel)
        approve_panel(panel, ACCESS)
        panel.operator.setText("离屏复核工程师")
        assert "人工复核" in panel.plan_steps.item(4, 0).text()
        assert "noAction" not in panel.plan_steps.item(4, 0).text()
        click(panel.start_button)
        wait(lambda: panel.worker is None and panel.engine and panel.engine.record.status == "awaiting_remove_review")
        assert panel.removal_details.isVisible() and "演练组件 A" in panel.removal_details.toPlainText()
        assert panel.review_button.isEnabled() and not panel.continue_button.isEnabled()
        screen(host, "15-确保可访问移盘交接")
        panel.review_note.setText("已审核目标盘观察，交接现场工程师")
        click(panel.review_button)
        wait(lambda: panel.worker is None and panel.engine.record.status == "removal_handoff")
        saved = panel.repository.load_run(panel.engine.record.id)
        assert saved.removal_review["approval"]["by"] == "离屏复核工程师" and not saved.done(5)
        assert not panel.continue_button.isEnabled()
    finally:
        panel.prepare_close()
        host.close()
