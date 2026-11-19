"""Home finish checks use one tiny schema-only UI fixture, never HCL or VMware."""
from copy import deepcopy
from pathlib import Path
import json

from PySide6.QtWidgets import QApplication, QBoxLayout, QLabel
from vstacklens.desktop import theme
from vstacklens.desktop.app import MainWindow
from test_desktop_theme_switch import make_service, sample_dashboard, settle_qt, assert_dashboard_badges_single
from qt_refresh_utils import wait_for_refresh, wait_for_exit


def home_model():
    from vstacklens.application.home_view import build_from_records, _home_sections
    raw=json.loads((Path(__file__).parent/"fixtures"/"inventory_pass.json").read_text(encoding="utf-8"))
    data=sample_dashboard()
    model=_home_sections(build_from_records(raw["objects"],caliber=deepcopy(data.customer_caliber)))
    model.update(has_data=True,environment_name=data.site_name,timestamp=data.finished_at,run_id=data.run_id)
    return model


def home_window(tmp_path):
    service = make_service(tmp_path, "light", with_data=True)
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    window._plan_timer.stop(); window.resize(1366, 768); window.show(); settle_qt()
    wait_for_refresh(window)
    window.home_page.set_model(home_model()); settle_qt()
    return window


def close_window(window):
    window._begin_exit(); wait_for_exit(window); settle_qt()
    assert window._exit_ready and not window._active_workers()


def test_home_keeps_recorded_totals_and_routes_visible_issue_details(tmp_path):
    window = home_window(tmp_path)
    try:
        home=window.home_page
        assert home.model["caliber"]["problem_count"] == 3
        assert home.model["caliber"]["affected_total"] == 3
        assert home.model["caliber"]["counts"] == {"P1":1,"P2":1,"P3":1}
        assert home.verdict.isVisible() and home.problem_table.rowCount() == 3
        assert_dashboard_badges_single(window)
        opened=[]
        window.go_to_module=lambda module:opened.append(module)
        home.verdict.click();home.problem_table.cellDoubleClicked.emit(0,1)
        assert opened == ["risk_center","risk_center"]
        # No registered report must route to its center, never fabricate a file.
        window._desktop_report_formats={}
        home._report()
        assert opened[-1] == "report_center"
    finally:
        close_window(window)


def test_home_missing_data_stays_unknown_instead_of_zero_or_normal(tmp_path):
    window = home_window(tmp_path)
    try:
        model=home_model()
        model["health_label"]="资料不足";model["caliber"]={};model["problem_rows"]=[]
        for item in model["kpis"]:item["value"]=None
        home=window.home_page;home.set_model(model);settle_qt()
        assert home.verdict.text() == "资料不足"
        assert all(cell.value.text()=="资料不足" for cell in home.kpis.cells.values())
        assert home.problem_table.rowCount() == 0
        values=[label.text() for label in home.problem_table.parentWidget().findChildren(QLabel)]
        assert values.count("资料不足") >= 6 and "0" not in values
        home.set_model({"has_data":False});settle_qt()
        assert home.empty.isVisible()
        assert home.identity.isHidden() and home.kpis.isHidden() and home.sections.isHidden()
    finally:
        close_window(window)


def test_home_reflows_summaries_and_settled_refresh_keeps_single_badges(tmp_path):
    window = home_window(tmp_path)
    try:
        home=window.home_page
        window.resize(1920,1080);settle_qt()
        assert home.identity_box.direction() == QBoxLayout.LeftToRight
        assert home.kpis.grid.getItemPosition(5)[0] == 0
        window.resize(1000,700);settle_qt()
        assert home.identity_box.direction() == QBoxLayout.TopToBottom
        assert home.kpis.grid.getItemPosition(5)[0] > 0
        for chosen in ("dark","light","dark","light"):
            theme.apply_application_theme(QApplication.instance(),chosen)
            home.set_model(home_model());home.set_model(home_model());settle_qt()
            assert home.model["caliber"]["problem_count"] == 3
            assert home.model["caliber"]["affected_total"] == 3
            assert_dashboard_badges_single(window)
        assert any(label.text()=="证书与授权" for label in home.sections.findChildren(QLabel))
    finally:
        close_window(window)
