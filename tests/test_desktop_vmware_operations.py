from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QLabel, QListWidget, QMessageBox, QPushButton, QTableWidget

from qt_refresh_utils import wait_for_exit, wait_for_refresh
from vstacklens.application import AuthService, DesktopInspectionConfig, InspectionService
from vstacklens.desktop import theme
from vstacklens.desktop.app import MainWindow, configure_chinese_font
from vstacklens.desktop.navigation_icons import RUNNING_ROLE
from vstacklens.desktop.ops_ui import OperationFeature, VMwareOperationsPage


def wait_for(app, predicate):
    deadline = time.monotonic() + 8
    while not predicate() and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)
    assert predicate()


@pytest.fixture
def workspace(tmp_path, monkeypatch, qt_application_lifetime):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    app = qt_application_lifetime
    configure_chinese_font(app)
    service = InspectionService(config_path=tmp_path / "config.json")
    service.save_config(DesktopInspectionConfig(db_path=tmp_path / "test.db", report_output_dir=tmp_path / "reports"))
    window = MainWindow(service=service, auth_service=AuthService(tmp_path / "auth.json"))
    window._plan_timer.stop()
    window.resize(1165, 850)
    window.show()
    wait_for_refresh(window, app)
    window.go_to_module("vmware_operations")
    yield app, window, window.operations_page
    window._begin_exit()
    wait_for_exit(window, app)


def test_startup_and_operations_catalog_load_no_operations_packages(tmp_path):
    # The existing inspection import chain can load pyVmomi. It must not be
    # pulled in by the operations registry or added when opening its catalogue.
    script = """
import sys
from pathlib import Path
from PySide6.QtWidgets import QApplication
from vstacklens.application import AuthService, DesktopInspectionConfig, InspectionService
from vstacklens.desktop.app import MainWindow

root = Path(sys.argv[1])
app = QApplication(["ops-import-test", "-platform", "offscreen"])
service = InspectionService(config_path=root / "config.json")
service.save_config(DesktopInspectionConfig(db_path=root / "test.db", report_output_dir=root / "reports"))
window = MainWindow(service=service, auth_service=AuthService(root / "auth.json"))
window._plan_timer.stop()
window.show()
app.processEvents()
prefixes = ("vstacklens.vsan_expansion", "vstacklens.disk_maintenance", "vsanapiutils")
assert not [name for name in sys.modules if name.startswith(prefixes)]
before = "pyVmomi" in sys.modules
window.go_to_module("vmware_operations")
app.processEvents()
assert not [name for name in sys.modules if name.startswith(prefixes)]
assert ("pyVmomi" in sys.modules) == before
window.operations_page.open_feature("vsan_expansion")
assert "vstacklens.vsan_expansion.ui.window" in sys.modules
assert "vstacklens.disk_maintenance" not in sys.modules
window._begin_exit()
import time
deadline = time.monotonic() + 10
while not window._exit_ready and time.monotonic() < deadline:
    app.processEvents()
    time.sleep(0.01)
assert window._exit_ready
"""
    source = Path(__file__).resolve().parents[1] / "src"
    command = "import sys\nsys.path.insert(0, " + repr(str(source)) + ")\n" + script
    run = subprocess.run([sys.executable, "-c", command, str(tmp_path)], capture_output=True, text=True, timeout=35)
    assert run.returncode == 0, run.stdout + run.stderr


def test_panel_error_is_local_and_retryable(qt_application_lifetime):
    def failure(**options):
        raise ImportError("缺少模拟 SDK 依赖")

    page = VMwareOperationsPage(lambda: (), features=(
        OperationFeature("broken", "模拟运维", "验证错误", "可用", failure),
    ))
    page.open_feature("broken")
    assert "缺少模拟 SDK 依赖" in " ".join(label.text() for label in page.stack.currentWidget().findChildren(QLabel))
    page.show_catalog()
    assert page.stack.currentWidget() is page.catalog and page.title.text() == "VMware 运维"


@pytest.mark.parametrize("feature", ("vsan_expansion", "disk_maintenance"))
def test_profile_fills_public_fields_and_read_identity_drives_allowlist(workspace, feature, monkeypatch):
    app, window, page = workspace
    address = "test-vc.example.invalid"
    uuid = "950db52a-0e3e-48cd-a3d9-ab5b924f5df7"
    password = "fixture-password-for-this-session"
    window._environment_archives = [SimpleNamespace(
        name="模拟环境", address=address, username="operator@example.test", enabled=True, password="do-not-use",
    )]
    page.open_feature(feature)
    panel = page.panels[feature]
    if feature == "vsan_expansion":
        from vstacklens.vsan_expansion.fixtures import load_scene
        from vstacklens.vsan_expansion.readers import live

        class Reader:
            def __init__(self, credentials, **kwargs):
                assert credentials.password == password

            def discover(self):
                snapshot = load_scene("standard")
                snapshot.origin.update(mode="live", vcenter=address)
                snapshot.get("vc.about").update(instance_uuid=uuid, address=address)
                return snapshot

        monkeypatch.setattr(live, "LiveReader", Reader)
        address_field, username_field, password_field = panel.address_edit, panel.user_edit, panel.password_edit
        start = panel.discover
        repository = panel.controller.repository
    else:
        class Reader:
            def __init__(self, credentials):
                assert credentials.password == password
            def discover(self):
                return {"address": address, "instance_uuid": uuid, "version": "8.0", "clusters": []}

        panel.reader_factory = Reader
        address_field, username_field, password_field = panel.address, panel.username, panel.password
        start = panel.connect_reader
        repository = panel.repository

    password_field.setText("previous-password")
    panel.environment_picker.activated.emit(1)
    assert (address_field.text(), username_field.text(), password_field.text()) == (address, "operator@example.test", "")
    assert panel.execution_targets.target is None
    password_field.setText(password)
    start()
    wait_for(app, lambda: panel.worker is None)
    targets = panel.execution_targets
    assert targets.target == (address, uuid) and "未登记" in targets.identity.text()

    accepted = False
    seen = []
    def respond(dialog):
        if dialog.windowTitle() == "允许执行的 vCenter":
            dialog.findChild(QListWidget).setCurrentRow(0)
            next(item for item in dialog.findChildren(QPushButton) if item.text() == "删除所选登记").click()
        else:
            texts = " ".join(label.text() for label in dialog.findChildren(QLabel))
            assert address in texts and uuid in texts and password not in texts
            seen.append(dialog.windowTitle())
        return QDialog.DialogCode.Accepted if accepted else QDialog.DialogCode.Rejected

    monkeypatch.setattr(QDialog, "exec", respond)
    targets.register_button.click()
    assert not repository.allowed_vcenters
    accepted = True
    targets.register_button.click()
    assert repository.allowed_vcenters and "已登记" in targets.identity.text()
    data = (repository.root / "settings.json").read_text(encoding="utf-8")
    assert uuid in data and password not in data and "do-not-use" not in data
    accepted = False
    targets.manage_button.click()
    assert repository.allowed_vcenters
    accepted = True
    targets.manage_button.click()
    assert not repository.allowed_vcenters and "未登记" in targets.identity.text()
    assert seen == ["登记为允许执行的目标"] * 2 + ["删除允许执行的目标"] * 2


def test_active_operation_survives_navigation_and_tray_hide_and_confirms_exit(workspace, monkeypatch):
    app, window, page = workspace
    page.open_feature("vsan_expansion")
    expansion = page.panels["vsan_expansion"]
    page.open_feature("disk_maintenance")
    disk = page.panels["disk_maintenance"]
    release = Event()
    started = Event()
    pause = Event()
    disk._estimate_pause = pause

    def running(_emit):
        started.set()
        release.wait(8)

    try:
        assert disk._job(running, lambda _: None, message="模拟资源预检", operation=True)
        assert started.wait(2)
        nav_item = window.nav.item(window.nav_rows["vmware_operations"])
        assert nav_item.data(RUNNING_ROLE)
        page.open_feature("vsan_expansion")
        expansion.engine = object()
        expansion.engine_command("run")
        assert expansion.simulation_worker is None and "磁盘维护正在执行" in expansion.footer_status.text()
        expansion.engine = None
        window.go_to_module("dashboard")
        assert disk.operation_active()
        monkeypatch.setattr(window, "_tray_available", lambda: True)
        monkeypatch.setattr(window, "_read_close_choice", lambda: "tray")
        window.close()
        assert not window.isVisible() and disk.operation_active() and not pause.is_set()
        window._restore_from_tray()

        prompts = []
        answer = QMessageBox.StandardButton.No
        def decide(_self, _title, message, *args):
            prompts.append(message)
            return answer
        monkeypatch.setattr(QMessageBox, "question", decide)
        monkeypatch.setattr(window, "_read_close_choice", lambda: "exit")
        window.close()
        window._request_tray_exit()
        assert len(prompts) == 2 and window.isVisible() and not window._batch_closing and not pause.is_set()
        assert all("磁盘维护" in message and "vCenter" in message and "撤销" in message for message in prompts)
        answer = QMessageBox.StandardButton.Yes
        window._request_tray_exit()
        assert window._batch_closing and pause.is_set() and not window._exit_ready
    finally:
        expansion.engine = None
        release.set()
    wait_for_exit(window, app)
    assert not nav_item.data(RUNNING_ROLE)


def test_theme_switch_preserves_panel_and_wide_table_scrolls_inside_page(workspace):
    app, window, page = workspace
    page.open_feature("vsan_expansion")
    expansion = page.panels["vsan_expansion"]
    expansion.address_edit.setText("draft.example.invalid")
    for color in ("dark", "light"):
        theme.apply_application_theme(app, color)
        app.processEvents()
        assert expansion.address_edit.text() == "draft.example.invalid"
        assert expansion.styleSheet() == ""
    assert "theme_combo" not in expansion.__dict__
    expansion._load_scene("standard")
    expansion.show_page(7, force=True)
    app.processEvents()
    plan_table = expansion.findChild(QTableWidget, "reviewExecutionSteps")
    prep_table = expansion.findChild(QTableWidget, "preparationConfirmations")
    assert plan_table.horizontalScrollBar().maximum() > 0
    assert expansion.scroll.horizontalScrollBar().maximum() == 0 and window.width() == 1165
    header = prep_table.horizontalHeader()
    assert header.textElideMode() == Qt.TextElideMode.ElideNone
    assert header.sectionSize(0) >= header.fontMetrics().horizontalAdvance(prep_table.horizontalHeaderItem(0).text())
