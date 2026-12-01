from contextlib import closing

from PySide6.QtCore import Qt

from qt_refresh_utils import wait_for_exit, wait_for_refresh
from test_desktop_theme_switch import make_service
from vstacklens.db.connection import connect
from vstacklens.db.repositories import insert_run
from vstacklens.desktop.app import MainWindow


def add_run(db, owner, stamp, instance):
    with closing(connect(db)) as conn, conn:
        customer, site = conn.execute(
            "SELECT customer_id,site_id FROM vcenters WHERE vcenter_id=?", (owner,)
        ).fetchone()
        run_id = insert_run(conn, customer, site, owner, "manual")
        conn.execute(
            "UPDATE inspection_runs SET run_status='failed',current_stage='connection_failed',finished_at=? "
            "WHERE run_id=?", (stamp, run_id),
        )
        snapshot = "snapshot-" + run_id
        conn.execute(
            "INSERT INTO inventory_snapshots(snapshot_id,run_id,customer_id,site_id,vcenter_id,snapshot_type,"
            "collected_at,object_count,created_at) VALUES (?,?,?,?,?,'vcenter',?,1,?)",
            (snapshot, run_id, customer, site, owner, stamp, stamp),
        )
        conn.execute(
            "INSERT INTO inventory_objects(object_id,snapshot_id,run_id,customer_id,vcenter_id,object_type,"
            "object_key,object_name,properties_json,created_at) VALUES (?,?,?,?,?,'vCenter',?,?,'{}',?)",
            ("obj-" + run_id, snapshot, run_id, customer, owner, instance, "vc.invalid", stamp),
        )
    return run_id


def test_same_address_archives_share_a_tab_but_keep_archive_rows(tmp_path, qt_application_lifetime):
    service = make_service(tmp_path / "profile", "light")
    db = service.load_config().db_path
    first = service.save_environment_archive(db, name="早期", address="vc.invalid", customer_name="甲")
    second = service.save_environment_archive(db, name="当前", address="vc.invalid", customer_name="乙")
    old_run = add_run(db, first, "2026-10-01T10:00:00Z", "vc.invalid")
    new_run = add_run(db, second, "2026-10-20T10:00:00Z", "11111111-1111-4111-8111-111111111111")
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    app = qt_application_lifetime
    window._plan_timer.stop()
    window.show()
    try:
        wait_for_refresh(window, app)
        group = window._active_environment_group
        assert set(group.member_ids) == {first, second}
        assert sum(a.isCheckable() for a in window.environment_picker.menu().actions()) == 1
        assert window.environment_actions[second].toolTip() == "当前（vc.invalid）"
        assert window._data_refresh_last.scope == window._desktop_refresh_request().scope
        assert [row.run_id for row in window._last_desktop_display_result.history_rows] == [new_run, old_run]
        window.go_to_module("vcenter_management")
        table = window.environment_table
        assert {table.item(r, 0).data(Qt.UserRole) for r in range(table.rowCount())} == {first, second}
        window._select_workbench_environment(first)
        window.go_to_module("inspection_center")
        assert window.inspection_environment_combo.currentData() == window._inspection_environment_id == second
    finally:
        window._begin_exit()
        wait_for_exit(window, app)


def test_distinct_instances_with_same_representative_select_separate_ranges(tmp_path, qt_application_lifetime):
    service = make_service(tmp_path / "profile", "light")
    db = service.load_config().db_path
    owner = service.save_environment_archive(db, name="当前", address="vc.invalid", customer_name="甲")
    old_run = add_run(db, owner, "2026-10-01T10:00:00Z", "11111111-1111-4111-8111-111111111111")
    new_run = add_run(db, owner, "2026-10-20T10:00:00Z", "22222222-2222-4222-8222-222222222222")
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    app = qt_application_lifetime
    window._plan_timer.stop()
    window.show()
    try:
        wait_for_refresh(window, app)
        assert sum(a.isCheckable() for a in window.environment_picker.menu().actions()) == 2
        assert len(window.environment_group_actions) == 2
        assert window._active_environment_group.run_ids == (new_run,)
        old = next(group for group in window._environment_groups if old_run in group.run_ids)
        assert old.representative_id == window._active_environment_group.representative_id == owner
        assert "10-01 起" in window.environment_group_actions[old.key].toolTip()
        window.password_input.setText("simulated-vc-secret")
        window.deep_password.setText("simulated-deep-secret")
        window.environment_group_actions[old.key].trigger()
        wait_for_refresh(window, app)
        assert window._environment_group_key == old.key
        assert window._desktop_refresh_request().group_key == old.key
        assert window._inspection_environment_id == owner
        assert not window.password_input.text() and not window.deep_password.text()
        assert [row.run_id for row in window._last_desktop_display_result.history_rows] == [old_run]
    finally:
        window._begin_exit()
        wait_for_exit(window, app)


def test_deleting_last_uuid_task_reloads_only_the_remaining_empty_group(tmp_path, qt_application_lifetime, monkeypatch):
    from vstacklens.desktop import data_refresh

    service = make_service(tmp_path / "profile", "light")
    db = service.load_config().db_path
    archive = service.save_environment_archive(db, name="单环境", address="vc.invalid", customer_name="甲")
    run_id = add_run(db, archive, "2026-10-20T10:00:00Z", "22222222-2222-4222-8222-222222222222")
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    app = qt_application_lifetime
    window._plan_timer.stop()
    window.show()
    try:
        wait_for_refresh(window, app)
        old = window._active_environment_group
        window.password_input.setText("fixture-draft")
        window._refresh_history_scope = window._desktop_refresh_request().scope
        window._refresh_history_selection = (run_id, run_id)
        seen = []
        original = data_refresh._request_groups

        def observed(request):
            seen.append(request.group_key)
            return original(request)

        monkeypatch.setattr(data_refresh, "_request_groups", observed)
        assert service.delete_inspection_run(db, run_id, delete_report_files=False).deleted
        window._refresh_all_data()
        wait_for_refresh(window, app)
        fresh = window._active_environment_group
        assert old.key != fresh.key and fresh.representative_id == archive
        assert seen == [old.key, fresh.key]
        assert fresh.run_ids == () and window._nov_history_rows == []
        assert window._refresh_history_selection is None and not window.password_input.text()
        assert window.home_page.empty.isVisible() and window.environment_group_actions[fresh.key].isChecked()
    finally:
        window._begin_exit()
        wait_for_exit(window, app)
