from types import SimpleNamespace

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel

from qt_refresh_utils import wait_for_exit, wait_for_refresh
from test_desktop_theme_switch import make_service, settle_qt
from vstacklens.application import InspectionProgress, InspectionState
from vstacklens.desktop.app import MainWindow


@pytest.fixture
def window(tmp_path, qt_application_lifetime, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    service = make_service(tmp_path / "profile")
    db = service.load_config().db_path
    a = service.save_environment_archive(db, name="环境甲", address="192.0.2.11", customer_name="客户甲")
    b = service.save_environment_archive(db, name="环境乙", address="192.0.2.12", customer_name="客户乙")
    frame = MainWindow(service=service, auth_service=service.theme_test_auth)
    frame._plan_timer.stop()
    frame.resize(1165, 780)
    frame.show()
    wait_for_refresh(frame)
    frame._open_standard_inspection()
    settle_qt(qt_application_lifetime)
    try:
        yield frame, a, b
    finally:
        frame._running = False
        frame._begin_exit()
        wait_for_exit(frame)


def test_changing_environment_uses_its_customer_but_same_selection_keeps_draft(window):
    frame, a, b = window
    combo = frame.inspection_environment_combo
    combo.setCurrentIndex(combo.findData(a))
    wait_for_refresh(frame)
    frame.customer_input.setText("本次草稿")
    frame._select_inspection_environment(a)
    assert frame.customer_input.text() == "本次草稿"
    combo.setCurrentIndex(combo.findData(b))
    wait_for_refresh(frame)
    assert frame.customer_input.text() == "客户乙"
    assert frame.report_title_input.text().startswith("客户乙虚拟化巡检-环境乙-")


@pytest.mark.parametrize("field", ["vcenter_input", "username_input", "password_input"])
@pytest.mark.parametrize("ok", [True, False])
def test_connection_feedback_is_invalidated_when_any_connection_field_changes(window, field, ok):
    frame, _, _ = window
    frame._nov_connection_feedback({"ok": ok, "diagnostic": {"message": "模拟连接失败"}})
    assert frame._nov_connection_state.text() == ("连接成功" if ok else "模拟连接失败")
    getattr(frame, field).setText("synthetic-new-connection-value")
    assert frame._nov_connection_state.text() == "未测试"
    assert frame._nov_connection_state.property("status") == "unknown"


def test_running_progress_fits_small_window_and_run_chip_returns_to_task(window):
    frame, _, _ = window
    frame._running = True
    frame._inspection_progress(InspectionProgress(
        state=InspectionState.RUNNING, stage="building_vm_objects:83/134", percent=56,
        message="正在采集虚拟机 83/134",
    ))
    settle_qt()
    page = frame._nov_standard_states.widget(1)
    assert page.height() < 400
    visible = " ".join(w.text() for w in page.findChildren(QLabel) if w.isVisible())
    assert "83/134" in visible and "已用" in visible and "56%" in visible
    assert "进行中" in visible and "已完成" in visible and "未开始" in visible
    table = frame._nov_running_table
    assert table.columnWidth(1) >= table.cellWidget(0, 1).sizeHint().width()
    frame.go_to_module("risk_center")
    settle_qt()
    assert frame.global_run_chip.isVisible()
    assert "巡检中 56% · 采集资产" in frame.global_run_chip.text()
    assert frame.global_run_chip.width() >= frame.global_run_chip.sizeHint().width()
    frame.global_run_chip.click()
    settle_qt()
    assert frame._active_module == "inspection_center"
    assert frame._nov_inspection_tabs.currentIndex() == 0


def test_completed_stage_durations_are_measured_and_new_run_resets(qt_application_lifetime):
    from vstacklens.desktop.standard_progress import StandardStages, stage_index
    assert stage_index("building_integrated_report") == 3
    assert stage_index("vcenter.reporting_pdf") == 3
    del qt_application_lifetime
    seconds = [0.0]
    stages = StandardStages(clock=lambda: seconds[0])
    seconds[0] = 3
    stages.set_phase("collecting_vms")
    assert stages.states[0].text() == "已完成 3 秒"
    seconds[0] = 14
    stages.set_phase("executing_rules")
    assert stages.states[1].text() == "已完成 11 秒"
    seconds[0] = 17
    stages.set_phase("reporting_pdf")
    seconds[0] = 21
    stages.stop(successful=True)
    assert stages.states[2].text() == "已完成 3 秒"
    assert stages.states[3].text() == "已完成 4 秒"
    assert stages.elapsed() == 21
    stages.reset()
    assert stages.elapsed() == 0 and stages.states[0].text() == "进行中"
    assert all(state.text() == "未开始" for state in stages.states[1:])


def test_edited_input_ignores_an_inflight_connection_result(window, monkeypatch):
    import threading
    from test_desktop_async_refresh import pump
    from PySide6.QtWidgets import QApplication

    frame, _, _ = window
    started, release = threading.Event(), threading.Event()

    class FakeCollector:
        def __init__(self, *_args, **_kwargs):
            pass

        def precheck(self):
            started.set()
            assert release.wait(10)

    monkeypatch.setattr("vstacklens.collection.pyvmomi_collector.PyVmomiCollector", FakeCollector)
    frame.vcenter_input.setText("192.0.2.90")
    frame.username_input.setText("synthetic-user")
    frame.password_input.setText("synthetic-password")
    try:
        frame._start_connection_test()
        pump(QApplication.instance(), started.is_set)
        frame.username_input.setText("changed-synthetic-user")
        release.set()
        pump(QApplication.instance(), lambda: frame._connection_test_worker is None, timeout=12)
        assert frame._nov_connection_state.text() == "未测试"
        assert frame.stage_label.text() == "等待测试连接"
        assert not frame.copy_diagnostic_button.isEnabled()
    finally:
        release.set()
