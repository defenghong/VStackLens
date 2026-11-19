"""Batch and plan entry points preserve scope, grants and independently saved results."""
from copy import deepcopy
from dataclasses import replace
import time
from pathlib import Path

import pytest

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from test_stage3_batch_inspection import setup
from test_stage4_desktop_runtime import window, stop_checker_before_fake_clock
from test_desktop_theme_switch import settle_qt
from qt_refresh_utils import wait_for_refresh


def wait_ui(app, predicate, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return
        QTest.qWait(10)
    assert predicate(), "Qt view did not reflect the saved state"


def save_one(widget, ids, app):
    widget._nov_new_plan()
    widget.plan_name.setText("独立模拟计划")
    widget.plan_name.editingFinished.emit()
    index = widget._nov_plan_env.findData(ids[0])
    widget._nov_plan_env.setCurrentIndex(index)
    widget._nov_plan_env.activated.emit(index)
    identifier = widget._edit_plan_id
    assert identifier
    wait_ui(app, lambda: widget.plan_list.rowCount() == 1 and widget._selected_plan_id() == identifier)
    return identifier


def test_saved_plan_is_visible_selected_editable_and_can_be_disabled(window):
    widget, (_, _, _, ids, _, _), app = window
    identifier = save_one(widget, ids, app)
    assert widget.plan_list.isVisible()
    assert widget.plan_list.item(0, 0).data(Qt.UserRole) == identifier
    widget.plan_name.setText("已编辑模拟计划")
    widget.plan_name.editingFinished.emit()
    wait_ui(app, lambda: widget.plan_list.item(0, 0).text() == "已编辑模拟计划")
    assert widget._plan_manager.store.get(identifier)["name"] == "已编辑模拟计划"
    widget._nov_disable_button.click()
    wait_ui(app, lambda: not widget._plan_manager.store.get(identifier)["enabled"])
    wait_ui(app, lambda: widget.plan_list.item(0, 3).text() == "已停用")
    assert widget._nov_disable_button.text() == "启用"
    assert identifier not in widget._plan_manager._grants


def test_authorized_plan_has_consistent_readiness_and_customer_choices(window):
    widget, (_, _, _, ids, credentials, _), app = window
    widget._plan_timer.stop()
    stop_checker_before_fake_clock(widget, app)
    widget._nov_new_plan()
    choices = [widget._nov_plan_env.itemText(widget._nov_plan_env.findData(identifier)) for identifier in ids]
    assert all(f"离线客户{index}" in choice for index, choice in enumerate(choices))
    identifier = save_one_without_background(widget, ids)
    manager = widget._plan_service()
    manager.authorize(identifier, {ids[0]: credentials[ids[0]]}, consent=True)
    plan = manager.store.get(identifier)
    readiness = manager.readiness(plan)
    assert "已授权" in readiness
    widget._apply_plan_snapshot(widget._plan_runtime_state, [plan], [({}, readiness)])
    assert not widget._nov_plan_waiting.isVisible()
    assert widget.plan_list.item(0, 3).text() == readiness
    manager.set_enabled(identifier, False)


def save_one_without_background(widget, ids):
    widget.plan_name.setText("已授权的独立模拟计划")
    widget.plan_name.editingFinished.emit()
    index = widget._nov_plan_env.findData(ids[0])
    widget._nov_plan_env.setCurrentIndex(index)
    widget._nov_plan_env.activated.emit(index)
    return widget._edit_plan_id


def test_batch_master_checkbox_reflects_subset_and_click_selects_all(window):
    widget, (single, _, settings, _, _, _), app = window
    single.save_environment_archive(
        settings.db_path, name="第三个模拟环境", customer_name="模拟客户三", address="192.0.2.30", username="offline-3"
    )
    widget._refresh_all_data()
    wait_for_refresh(widget, app)
    widget._open_batch()
    settle_qt(app)
    assert widget.batch_targets.rowCount() == 3
    for row in (0, 1):
        widget.batch_targets.item(row, 0).setCheckState(Qt.Checked)
    assert widget._nov_batch_all.checkState() == Qt.PartiallyChecked
    widget._nov_batch_all.click()
    assert all(widget.batch_targets.item(row, 0).checkState() == Qt.Checked for row in range(3))
    assert widget._nov_batch_all.checkState() == Qt.Checked
    widget._nov_batch_all.click()
    assert all(widget.batch_targets.item(row, 0).checkState() == Qt.Unchecked for row in range(3))
    assert widget._nov_batch_all.checkState() == Qt.Unchecked


def test_batch_success_and_bad_password_remain_separate_and_diagnostic_opens_file(window, monkeypatch):
    widget, (single, batch, settings, ids, credentials, control), app = window
    factory = batch.service_factory

    def failing_second_password():
        service = factory()
        original = service.runner.collector_factory

        class IndependentCollector(original):
            def precheck(self):
                if self.host == "192.0.2.11" and self.password == "isolated-wrong-password":
                    control["calls"].append((self.host, self.username))
                    raise PermissionError("NoPermission: isolated password rejected")
                return super().precheck()

        service.runner.collector_factory = IndependentCollector
        return service

    batch.service_factory = failing_second_password
    submitted = dict(credentials)
    submitted[ids[1]] = replace(credentials[ids[1]], password="isolated-wrong-password")
    snapshot = batch.run(batch.submit(ids, submitted, settings))
    assert [item["state"] for item in snapshot["items"]] == ["completed", "failed"]
    assert snapshot["counts"]["completed"] == snapshot["counts"]["failed"] == 1
    assert {item["environment_id"] for item in snapshot["items"]} == set(ids)
    assert len({item["run_id"] for item in snapshot["items"]}) == 2
    assert not batch._credentials
    widget._open_batch()
    widget._desktop_report_formats = {
        item["run_id"]: single.desktop_report_formats(settings.db_path, item["run_id"])
        for item in snapshot["items"]
    }
    widget._batch_progress_changed(snapshot)
    settle_qt(app)
    assert widget.batch_results.item(0, 1).text() == "完成"
    assert widget.batch_results.item(1, 1).text() == "失败"
    reason = snapshot["items"][1]["reason"] + "\n独立的第二行完整诊断。" * 4
    snapshot["items"][1]["reason"] = reason
    widget._batch_progress_changed(snapshot)
    settle_qt(app)
    assert widget.batch_results.item(1, 5).text() == reason.splitlines()[0]
    assert "第二行完整诊断" in widget.batch_results.item(1, 5).toolTip()
    widget.resize(1165, 780)
    settle_qt(app)
    report_button = widget.batch_results.cellWidget(1, 6)
    assert widget.batch_results.columnWidth(6) >= report_button.sizeHint().width()
    assert report_button.width() >= report_button.sizeHint().width()
    detail = []
    monkeypatch.setattr(widget, "_show_diagnostic_detail", detail.append)
    widget._show_batch_result_detail(1)
    assert detail == [reason]
    opened = []
    monkeypatch.setattr(widget, "_open_path_safe", lambda path: opened.append(Path(path)))
    widget._batch_open_report(snapshot["items"][1]["run_id"], settings.db_path)
    wait_ui(app, lambda: bool(opened))
    assert opened[0].is_file() and opened[0].suffix.lower() == ".html"
    assert opened[0] in widget._desktop_report_formats[snapshot["items"][1]["run_id"]].values()


def test_same_address_plan_choices_keep_customer_and_stable_id_visible(
    setup, qt_application_lifetime, monkeypatch,
):
    from vstacklens.application.inspection_service import DesktopInspectionConfig
    from vstacklens.desktop.app import MainWindow
    from vstacklens.db.connection import init_db
    from qt_refresh_utils import wait_for_exit

    single, batch, settings, ids, _, control = setup
    for index, identifier in enumerate(ids):
        single.save_environment_archive(
            settings.db_path, environment_id=identifier, name="同名环境", customer_name=f"离线客户{index}",
            address="192.0.2.10", username=f"offline-{index}",
        )
    # Build the same-address catalog before opening the window. This test checks
    # chooser labels, without racing the independent environment-retirement guard.
    def small_compat(db_path, **_kwargs):
        init_db(Path(db_path))
        return Path(db_path)

    monkeypatch.setattr(single.upgrade_compat_service, "ensure_isolated_database", small_compat)
    single.save_config(DesktopInspectionConfig(
        db_path=settings.db_path, report_output_dir=settings.report_output_dir, rulepack_path=settings.rulepack_path,
    ))
    widget = MainWindow(service=single)
    widget.batch_service_factory = batch.service_factory
    app = qt_application_lifetime
    widget.show()
    try:
        wait_for_refresh(widget, app)
        widget._open_plans()
        widget._nov_new_plan()
        choices = [widget._nov_plan_env.itemText(widget._nov_plan_env.findData(identifier)) for identifier in ids]
        assert choices[0] != choices[1]
        assert all(f"离线客户{index}" in choice and "192.0.2.10" in choice for index, choice in enumerate(choices))
        assert [widget._nov_plan_env.itemData(widget._nov_plan_env.findData(identifier)) for identifier in ids] == ids
        assert not control["calls"]
    finally:
        widget._begin_exit()
        wait_for_exit(widget, app)


@pytest.mark.parametrize("snapshot_mode", ["background", "direct"])
def test_new_plan_save_reselects_its_stable_id_without_modifying_existing_plan(
    window, monkeypatch, snapshot_mode,
):
    from vstacklens.desktop.plan_runtime import plan_snapshot

    widget, (_, _, settings, ids, _, control), app = window
    widget._plan_timer.stop()
    stop_checker_before_fake_clock(widget, app)
    manager = widget._plan_service()
    original = manager.save_plan(
        name="此前保留的停用计划", environment_ids=[ids[0]], settings=settings, enabled=False,
    )
    old_id = original["schedule_id"]
    before = deepcopy(manager.store.get(old_id))

    def apply_current_snapshot():
        plans, outcomes = plan_snapshot(manager)
        widget._apply_plan_snapshot(widget._plan_runtime_state, plans, outcomes)

    apply_current_snapshot()
    assert widget._selected_plan_id() == widget._edit_plan_id == old_id
    assert widget.plan_name.text() == original["name"]
    if snapshot_mode == "direct":
        monkeypatch.setattr(widget, "_reload_plans", apply_current_snapshot)

    widget._nov_new_plan()
    widget.plan_enabled.setChecked(False)
    new_name = "独立的新停用计划-" + snapshot_mode
    widget.plan_name.setText(new_name)
    widget.plan_name.editingFinished.emit()
    index = widget._nov_plan_env.findData(ids[1])
    assert index >= 0
    widget._nov_plan_env.setCurrentIndex(index)
    widget._nov_plan_env.activated.emit(index)
    created = [plan for plan in manager.store.plans() if plan["name"] == new_name]
    assert len(created) == 1
    new_id = created[0]["schedule_id"]
    assert new_id != old_id and not created[0]["enabled"]
    wait_ui(app, lambda: widget._selected_plan_id() == new_id)
    assert widget.plan_list.isVisible()
    assert widget.plan_list.item(widget.plan_list.currentRow(), 0).text() == new_name
    assert widget._edit_plan_id == new_id and widget.plan_name.text() == new_name
    assert widget._nov_plan_env.currentData() == ids[1]
    assert manager.store.get(old_id) == before

    # The save requests one re-selection. A later user choice remains selected
    # when the next snapshot arrives, instead of being forced back to the new plan.
    old_cell = next(widget.plan_list.item(row, 0) for row in range(widget.plan_list.rowCount())
                    if widget.plan_list.item(row, 0).data(Qt.UserRole) == old_id)
    widget.plan_list.scrollToItem(old_cell)
    QTest.mouseClick(widget.plan_list.viewport(), Qt.LeftButton,
                     pos=widget.plan_list.visualItemRect(old_cell).center())
    wait_ui(app, lambda: widget._edit_plan_id == old_id)
    apply_current_snapshot()
    assert widget._selected_plan_id() == widget._edit_plan_id == old_id
    assert widget.plan_name.text() == before["name"]
    assert manager.store.get(old_id) == before
    assert not manager._grants and not control["calls"]
