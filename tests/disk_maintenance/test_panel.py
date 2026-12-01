from __future__ import annotations

import os
from pathlib import Path
import time

from PySide6.QtCore import QPoint, Qt
from PySide6.QtGui import QFont, QFontDatabase, QRawFont
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QCheckBox, QMessageBox, QRadioButton, QVBoxLayout, QWidget

from vstacklens.desktop import theme
from vstacklens.disk_maintenance.executor.operations import ADD, EXIT
from vstacklens.disk_maintenance.executor.scenarios import OLD
from vstacklens.disk_maintenance.model import ACCESS, FULL
from vstacklens.disk_maintenance.store import Repository
from vstacklens.disk_maintenance.ui import DiskMaintenancePanel, create_panel

from test_dm_readers import PASSWORD, fake_reader


def click(widget):
    assert widget.isVisible() and widget.isEnabled()
    position = QPoint(8, widget.height() // 2) if isinstance(widget, (QCheckBox, QRadioButton)) else widget.rect().center()
    QTest.mouseClick(widget, Qt.MouseButton.LeftButton, pos=position)


def wait(predicate, timeout=10):
    deadline = time.monotonic() + timeout
    while not predicate() and time.monotonic() < deadline:
        QApplication.processEvents()
        QTest.qWait(20)
    assert predicate()
    QApplication.processEvents()


def screen(host, name, color="light"):
    QApplication.processEvents()
    assert host.size().width() == 1707 and host.size().height() == 960
    path = os.getenv("DM_SCREENSHOT_DIR")
    if path:
        folder = Path(path) / color
        folder.mkdir(parents=True, exist_ok=True)
        assert host.grab().save(str(folder / (name + ".png")))


def check_width(table):
    QApplication.processEvents()
    assert not table.horizontalScrollBar().isVisible()
    assert table.horizontalHeader().length() <= table.viewport().width() + 2


def mount(tmp_path, **kwargs):
    if "Microsoft YaHei UI" not in QFontDatabase.families():
        font_path = Path(os.getenv("WINDIR", "C:/Windows")) / "Fonts" / "msyh.ttc"
        assert QRawFont(str(font_path), 14).supportsCharacter(ord("盘"))
        font_id = QFontDatabase.addApplicationFont(str(font_path))
        assert "Microsoft YaHei UI" in QFontDatabase.applicationFontFamilies(font_id)
    QApplication.instance().setFont(QFont("Microsoft YaHei UI", 10))
    host = QWidget()
    layout = QVBoxLayout(host)
    layout.setContentsMargins(0, 0, 0, 0)
    panel = create_panel(host, repository=Repository(tmp_path), **kwargs)
    layout.addWidget(panel)
    host.resize(1707, 960)
    host.show()
    QApplication.processEvents()
    assert isinstance(panel, DiskMaintenancePanel) and panel.parentWidget() is host
    return host, panel


def select_old(panel):
    row = next(row for row in range(panel.disks.rowCount()) if panel.disks.item(row, 0).text() == OLD)
    item = panel.disks.item(row, 0)
    QTest.mouseClick(panel.disks.viewport(), Qt.MouseButton.LeftButton, pos=panel.disks.visualItemRect(item).center())
    assert panel._target == OLD


def test_real_controls_complete_replacement_and_separate_exit(tmp_path, monkeypatch):
    app = QApplication.instance()
    theme.apply_application_theme(app, "light")
    host, panel = mount(tmp_path)
    try:
        panel.scenario_list.setCurrentIndex(panel.scenario_list.findData("S-01"))
        click(panel.offline_button)
        select_old(panel)
        assert all(not b.isChecked() for b in panel.mode_buttons.values())
        assert "离线演练" in panel.origin.text()
        check_width(panel.disks)
        screen(host, "01-目标环境")
        click(panel.inspect_button)
        assert panel.prep_tabs.currentIndex() == 1
        check_width(panel.check_table)
        screen(host, "02-预检与准备")
        panel.method.setCurrentIndex(panel.method.findData("hot_swap"))
        panel.operator.setText("Qt 演练工程师")
        for code, box in panel.prep_checks.items():
            if code in {"PRE-01", "PRE-02", "PRE-03", "PRE-04", "PRE-05"}:
                click(box)
        click(panel.plan_button)
        assert not panel.start_button.isEnabled()
        click(panel.mode_buttons[FULL])
        assert not panel.start_button.isEnabled()
        click(panel.migration_confirm)
        assert panel.start_button.isEnabled(), panel.start_button.toolTip()
        assert "noAction" in panel.plan_steps.item(4, 0).text()
        check_width(panel.plan_steps)
        screen(host, "03-迁移方式与方案")
        click(panel.start_button)
        wait(lambda: panel.worker is None and panel.engine and panel.engine.record.status == "awaiting_swap")
        assert panel.engine.record.last_read.host(panel.engine.record.plan.host_id).maintenance
        assert "第 5 步已发 noAction" in panel.run_status.text()
        check_width(panel.step_table)
        screen(host, "04-现场换盘等待")
        click(panel.swap_button)
        wait(lambda: panel.worker is None and panel.engine.record.status == "awaiting_new_disk")
        assert panel.new_choices.currentData() is None and not panel.new_button.isEnabled()
        assert "已不在现场盘点" in panel.inventory_state.text()
        assert not any(call["operation"]["method"] == ADD for call in panel.engine.record.calls)
        panel.new_choices.setCurrentIndex(1)
        screen(host, "05-核验新盘")
        click(panel.new_button)
        wait(lambda: panel.worker is None and panel.engine.record.status == "awaiting_exit")
        assert not any(call["operation"]["method"] == EXIT for call in panel.engine.record.calls)
        screen(host, "06-等待单独退出")
        monkeypatch.setattr(QMessageBox, "question", lambda *_a, **_kw: QMessageBox.StandardButton.Yes)
        click(panel.exit_button)
        wait(lambda: panel.worker is None and panel.engine.record.status == "completed")
        r = panel.repository.load_run(panel.engine.record.id)
        assert r.acceptance["已退出维护"] and r.plan.migration_approval.by == "Qt 演练工程师"
        assert "恢复验收完成" in panel.run_status.text() and "容量" in panel.acceptance.text()
        screen(host, "07-演练验收")
        theme.apply_application_theme(app, "dark")
        panel.sync_theme()
        screen(host, "07-演练验收", "dark")
        panel.pages.setCurrentIndex(0)
        panel.prep_tabs.setCurrentIndex(2)
        screen(host, "03-迁移方式与方案", "dark")
    finally:
        theme.apply_application_theme(app, "light")
        assert panel.prepare_close()
        host.close()


def test_failure_page_reports_exact_step_and_current_maintenance(tmp_path):
    host, panel = mount(tmp_path, offline="S-15")
    try:
        select_old(panel)
        click(panel.inspect_button)
        panel.method.setCurrentIndex(panel.method.findData("hot_swap"))
        for code, box in panel.prep_checks.items():
            if code in {"PRE-01", "PRE-02", "PRE-03", "PRE-04", "PRE-05"}:
                click(box)
        click(panel.plan_button)
        click(panel.mode_buttons[FULL])
        click(panel.migration_confirm)
        click(panel.start_button)
        wait(lambda: panel.worker is None and panel.engine and panel.engine.record.status == "blocked")
        assert "第 4 步" in panel.run_status.text() and "已退出维护模式" in panel.run_status.text()
        assert "未处于维护" in panel.metrics.text() and not panel.exit_button.isEnabled()
        screen(host, "10-中途退出维护阻断")
    finally:
        panel.prepare_close()
        host.close()


def test_full_migration_disabled_with_reason_using_same_embed_panel(tmp_path):
    host, panel = mount(tmp_path, offline="S-03")
    try:
        select_old(panel)
        panel.prep_tabs.setCurrentIndex(2)
        assert not panel.mode_buttons[FULL].isEnabled()
        assert panel.mode_buttons[ACCESS].isEnabled()
        assert not panel.mode_buttons[ACCESS].isChecked()
        assert "FTT=1" in panel.estimates[FULL].text()
        screen(host, "08-三节点方式阻断")
    finally:
        panel.prepare_close()
        host.close()


def test_fake_sdk_panel_vxrail_keeps_readonly_inventory_and_health(tmp_path):
    reader, calls, _, _ = fake_reader(vxrail=True)
    host, panel = mount(tmp_path, reader_factory=lambda _credentials: reader)
    try:
        panel.address.setText("test-vcenter.invalid:8443")
        panel.username.setText("fake operator")
        panel.password.setText(PASSWORD)
        click(panel.discover_button)
        wait(lambda: panel.worker is None and panel.clusters.count() == 1)
        assert not panel.password.text()
        click(panel.read_button)
        wait(lambda: panel.worker is None and panel.snapshot is not None)
        assert "请使用 VxRail Manager 的换盘向导" in panel.overview.text()
        assert "同步 0 个" in panel.overview.text() and "健康 green" in panel.overview.text()
        assert panel.disks.rowCount() == 4 and not panel.start_button.isEnabled()
        check_width(panel.disks)
        screen(host, "09-VxRail只读")
        assert calls and not any("_Task" in method for method, _ in calls)
    finally:
        panel.prepare_close()
        host.close()
