from copy import deepcopy
import json
from pathlib import Path
import threading
import time

from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel

from vstacklens.application import home_cache
from vstacklens.application.home_view import build_from_records, _home_sections
from vstacklens.desktop.app import MainWindow
from test_desktop_theme_switch import make_service
from qt_refresh_utils import wait_for_exit


def model():
    fixture = Path(__file__).parent / "fixtures" / "inventory_pass.json"
    source = json.loads(fixture.read_text(encoding="utf-8"))
    value = _home_sections(build_from_records(source["objects"], caliber={}))
    value.update(
        has_data=True,
        environment_id="environment-a",
        environment_name="缓存环境",
        run_id="run-a",
        timestamp="2026-11-04T00:00:00Z",
    )
    return value


def test_cache_checks_database_environment_and_run(tmp_path, monkeypatch):
    monkeypatch.setattr(home_cache, "app_data_dir", lambda: tmp_path / "cache-profile")
    db = tmp_path / "one.db"
    value = model()
    assert home_cache.store_home_cache(db, value, default_environment_id="environment-a")
    assert home_cache.load_home_cache(db, "environment-a", "run-a") == home_cache.home_payload(value)
    assert home_cache.load_home_cache(db) == home_cache.home_payload(value)
    assert home_cache.load_home_cache(db, "environment-b") is None
    assert home_cache.load_home_cache(db, "environment-a", "run-b") is None
    assert home_cache.load_home_cache(tmp_path / "two.db") is None


def test_cache_bad_json_and_wrong_shape_are_misses(tmp_path, monkeypatch):
    monkeypatch.setattr(home_cache, "app_data_dir", lambda: tmp_path / "cache-profile")
    db = tmp_path / "one.db"
    home_cache.store_home_cache(db, model(), default_environment_id="environment-a")
    directory = home_cache.cache_directory(db)
    index = json.loads((directory / "index.json").read_text(encoding="utf-8"))
    path = directory / index["environments"]["environment-a"]["file"]
    path.write_text("{broken", encoding="utf-8")
    assert home_cache.load_home_cache(db) is None
    index["environments"] = []
    (directory / "index.json").write_text(json.dumps(index), encoding="utf-8")
    assert home_cache.load_home_cache(db) is None


def test_first_use_writes_no_cache_and_delete_invalidates_pointer(tmp_path, monkeypatch):
    monkeypatch.setattr(home_cache, "app_data_dir", lambda: tmp_path / "cache-profile")
    db = tmp_path / "one.db"
    home_cache.store_home_cache(db, {"has_data": False})
    assert not home_cache.cache_directory(db).exists()
    home_cache.store_home_cache(db, model(), default_environment_id="environment-a")
    home_cache.store_home_cache(db, {"has_data": False}, requested_environment_id="environment-a")
    assert home_cache.load_home_cache(db) is None
    assert home_cache.load_home_cache(db, "environment-a") is None


def test_cache_is_plain_home_data_without_credentials_or_other_page_state(tmp_path, monkeypatch):
    monkeypatch.setattr(home_cache, "app_data_dir", lambda: tmp_path / "cache-profile")
    value = model()
    value["archive_metadata"] = {"private": "not-home"}
    value["records"][0]["properties"]["password"] = "synthetic-only-secret"
    value["records"][0]["properties"]["username"] = "synthetic-only-user"
    original = deepcopy(value)
    home_cache.store_home_cache(tmp_path / "one.db", value, default_environment_id="environment-a")
    payload = home_cache.load_home_cache(tmp_path / "one.db")
    assert "archive_metadata" not in payload
    assert "synthetic-only" not in json.dumps(payload)
    assert value == original


def test_loading_has_no_visible_insufficient_kpis_and_cache_only_updates_home(
    tmp_path, monkeypatch, qt_application_lifetime
):
    service = make_service(tmp_path / "profile", "light")
    monkeypatch.setattr(home_cache, "app_data_dir", lambda: tmp_path / "cache-profile")
    db = service.load_config().db_path
    home_cache.store_home_cache(db, model(), default_environment_id="environment-a")
    gate = threading.Event()
    original = service.get_latest_valid_desktop_data

    def delayed(*args, **kwargs):
        gate.wait(10)
        return original(*args, **kwargs)

    service.get_latest_valid_desktop_data = delayed
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    window._plan_timer.stop()
    window.show()
    try:
        deadline = time.monotonic() + 1
        while not window.home_page.model.get("has_data") and time.monotonic() < deadline:
            qt_application_lifetime.processEvents()
            QTest.qWait(10)
        assert window.home_page.model.get("run_id") == "run-a"
        assert window.home_page.kpis.cells["HostSystem"].value.text() == "1"
        assert not window._asset_records
        if hasattr(window, "_home_data"):
            assert not window._home_data
        window.home_page.set_loading()
        visible = [label.text() for label in window.home_page.findChildren(QLabel) if label.isVisible()]
        assert "正在加载" in visible and "资料不足" not in visible
        assert not window.home_page.kpis.isVisible()
    finally:
        gate.set()
        window._begin_exit()
        wait_for_exit(window, qt_application_lifetime)
