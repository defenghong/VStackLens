from types import SimpleNamespace

from qt_refresh_utils import wait_for_exit, wait_for_refresh
from test_desktop_theme_switch import make_service
from test_ui_repair_home_cache import model as fixture_model
from vstacklens.desktop.app import MainWindow
from vstacklens.desktop.november_lists import NovemberListMixin


def saved_view(run_id, title, stamp):
    value = fixture_model()
    value.update(run_id=run_id, timestamp=stamp)
    category = {"category_id": "saved-category", "title": title, "priority": "P2", "affected_object_count": 1}
    value["caliber"] = {
        "state": "legacy", "categories": [category], "problem_count": 1, "affected_total": 1,
        "counts": {"P1": 0, "P2": 1, "P3": 0},
    }
    value["problem_rows"] = [{"key": "saved-category", "priority": "P2", "title": title, "count": 1}]
    return value


def test_historical_risk_and_asset_share_banner_and_exact_delivery(tmp_path, qt_application_lifetime, monkeypatch):
    service = make_service(tmp_path / "profile", "light")
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    app = qt_application_lifetime
    window._plan_timer.stop()
    window.show()
    try:
        wait_for_refresh(window, app)
        window.go_to_module("risk_center")
        wait_for_refresh(window, app)
        latest = saved_view("latest", "当前问题", "2026-11-04T00:00:00Z")
        old = saved_view("old", "早期问题", "2026-10-01T00:00:00Z")
        old["caliber"]["affected_total"] = None
        window._home_data = latest
        window.home_page.set_model(latest)
        window._historical_view = SimpleNamespace(run_id="old", timestamp=old["timestamp"], model=old)
        window._all_risk_items = []
        old_file, new_file = tmp_path / "old.html", tmp_path / "latest.html"
        old_file.write_text("old")
        new_file.write_text("latest")
        window._desktop_report_formats = {"old": {"HTML": old_file}, "latest": {"HTML": new_file}}
        window._nov_asset_selected = {"object_key": "stale-selection"}
        window.risk_detail.setPlainText("陈旧诊断")
        window._sync_history_banners()
        assert window._nov_asset_selected is None and window.risk_detail.toPlainText() == ""
        window._modern_risk_populate()
        assert window.risk_list.item(0, 1).text() == "早期问题"
        assert window.home_page.model["run_id"] == "latest"
        assert window._nov_risk_head.subtitle_label.text() == "10-01 08:00 巡检 · 1 类问题"
        assert old["caliber"]["affected_total"] is None
        for banner in (window._risk_history_banner, window._asset_history_banner):
            assert not banner.isHidden()
            assert banner.caption.text() == "正在查看 10-01 08:00 巡检"
            assert banner.restore.text() == "返回最新"
        opened = []
        monkeypatch.setattr(window, "_open_path_safe", opened.append)
        window._nov_browsed_report.click()
        window._nov_detail_report.click()
        assert opened == [old_file, old_file]
        window._desktop_report_formats["old"] = {"PDF": tmp_path / "absent.pdf"}
        window._sync_history_banners()
        assert not window._nov_browsed_report.isEnabled() and not window._nov_detail_report.isEnabled()
        window._open_browsed_risk_report()
        assert opened == [old_file, old_file]
        window._open_standard_inspection()
        window._show_latest_standard_report()
        assert opened[-1] == new_file
        window._historical_view = None
        window._sync_history_banners()
        window._modern_risk_populate()
        assert window.risk_list.item(0, 1).text() == "当前问题"
        assert window._risk_history_banner.isHidden() and window._asset_history_banner.isHidden()
    finally:
        window._begin_exit()
        wait_for_exit(window, app)


def test_historical_products_require_registered_legacy_run_link_and_use_frozen_target():
    class View(NovemberListMixin):
        pass

    view = View()
    view._historical_view = {"run_id": "old", "model": {"product_modules": [{"target_id": "new"}]}}
    def job(child, name, *, extra_center=False):
        targets = [
            {"target_id": "v", "product": "vcenter"},
            {"target_id": "p", "product": "nsx", "name": name, "host": "old.invalid", "port": 443},
        ]
        rows = [{"product": "vcenter", "target_id": "v", "legacy_run_id": child}]
        if extra_center:
            rows.append({"product": "vcenter", "target_id": "v2", "legacy_run_id": "other"})
        return {
            "targets": targets, "target_runs": rows, "modules": [
                {"target_id": "p", "product": "nsx", "checks": [{"title": name}]},
                {"target_id": "v", "product": "vcenter", "checks": [{"values": {"legacy_run_id": "old"}}]},
            ],
        }
    data = {"targets": [], "runs": {
        "verified": job("old", "当时目标"), "later": job("new", "现在目标"),
        "unverified": job(None, "无子任务记录"), "ambiguous": job("old", "两个vCenter", extra_center=True),
    }}
    view._group_product_data = lambda: data
    projected = view._list_product_data()
    assert set(projected["runs"]) == {"verified"}
    assert [(t.name, t.address) for t in projected["targets"]] == [("当时目标", "old.invalid")]
    assert [m["checks"][0]["title"] for m in view._list_product_modules(view._list_result_model())] == ["当时目标"]
