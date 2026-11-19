from contextlib import closing

from PySide6.QtCore import Qt

from qt_refresh_utils import wait_for_exit, wait_for_refresh
from test_desktop_theme_switch import make_service
from test_history_compare import _add_asset, _add_rule_result, _add_run, _add_scope, _add_vcenter, _add_vcenter_object
from vstacklens.db.connection import connect
from vstacklens.desktop.app import MainWindow


def test_completed_task_opens_saved_risks_and_assets_without_a_report(tmp_path, qt_application_lifetime):
    app = qt_application_lifetime
    service = make_service(tmp_path / "profile", "dark")
    db = service.load_config().db_path
    with closing(connect(db)) as conn, conn:
        _add_scope(conn)
        owner = _add_vcenter(conn, "vc.invalid")
        for run_id, day in (("earlier", "01"), ("latest", "07")):
            _add_run(conn, run_id, owner, f"2026-10-{day}T02:00:00Z")
            _add_vcenter_object(conn, run_id, owner, "11111111-1111-1111-1111-111111111111")
            _add_asset(conn, run_id, owner, "HostSystem", run_id, run_id + "-host")
            _add_rule_result(conn, run_id, owner, "VSL-HOST-001", "HostSystem", run_id, run_id + "-host")
        _add_run(conn, "cancelled", owner, "2026-10-09T02:00:00Z", run_status="cancelled")
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    window._plan_timer.stop()
    window.show()
    try:
        wait_for_refresh(window, app)
        assert window.home_page.model["run_id"] == "latest"
        window.go_to_module("inspection_center")
        window._nov_inspection_tabs.setCurrentIndex(4)
        table = window._nov_tasks
        rows = {table.item(index, 0).data(Qt.UserRole): index for index in range(table.rowCount())}
        assert table.cellWidget(rows["cancelled"], 7) is None
        assert table.item(rows["earlier"], 6).text() == "—"
        assert table.cellWidget(rows["earlier"], 7).text() == "查看"
        table.cellDoubleClicked.emit(rows["earlier"], 1)
        wait_for_refresh(window, app)
        assert window._active_module == "risk_center"
        assert window._historical_view.run_id == "earlier"
        assert window._risk_history_banner.isVisible()
        assert {risk.object_name for risk in window._all_risk_items} == {"earlier-host"}
        window.go_to_module("asset_center")
        app.processEvents()
        assert window._asset_history_banner.isVisible()
        assert {r["object_name"] for r in window._asset_records if r["object_type"] == "HostSystem"} == {"earlier-host"}
        assert window.home_page.model["run_id"] == window._home_data["run_id"] == "latest"
        window._return_to_latest()
        wait_for_refresh(window, app)
        assert window._historical_view is None and not window._asset_history_banner.isVisible()
        assert {r["object_name"] for r in window._asset_records if r["object_type"] == "HostSystem"} == {"latest-host"}
    finally:
        window._begin_exit()
        wait_for_exit(window, app)
