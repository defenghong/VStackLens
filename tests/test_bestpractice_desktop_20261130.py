from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
import threading
import time
from types import ModuleType, SimpleNamespace

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog, QTableWidget, QTextBrowser

from qt_refresh_utils import wait_for_exit, wait_for_refresh
from test_desktop_theme_switch import make_service, settle_qt
from vstacklens.application.inspection_service import ReportCenterItem
from vstacklens.desktop.app import MainWindow, configure_chinese_font
from vstacklens.desktop.bestpractice_ui import BEST_PRACTICE, FAULT_INSPECTION


def wait_for(predicate, timeout=8):
    app = QApplication.instance()
    deadline = time.monotonic() + timeout
    while not predicate() and time.monotonic() < deadline:
        app.processEvents()
        QTest.qWait(10)
        time.sleep(.002)
    assert predicate()


@pytest.fixture
def profile(tmp_path):
    service = make_service(tmp_path / "profile")
    config = service.load_config()
    env = service.save_environment_archive(config.db_path, name="生产环境（离线示例）", customer_name="示例客户",
                                           address="vc-demo.example.invalid", username="readonly@example.invalid")
    return service, env


def show(window, size=(1280, 720)):
    window._plan_timer.stop()
    window.resize(*size)
    window.show()
    wait_for_refresh(window)
    window.go_to_module("inspection_center")
    settle_qt()


@pytest.fixture
def workbench(profile, qt_application_lifetime):
    configure_chinese_font(qt_application_lifetime)
    service, env = profile
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    try:
        show(window)
        yield window, env
    finally:
        window._begin_exit()
        wait_for_exit(window)


@dataclass
class Request:
    env_id: str
    db_path: Path
    report_root: Path
    password: str | None = None


def _stub(monkeypatch, run):
    module = ModuleType("vstacklens.application.bestpractice")
    module.BestPracticeRequest = Request
    module.run_bestpractice = run
    monkeypatch.setitem(sys.modules, module.__name__, module)


def _outcome(status, *, message="", paths=None, counts=None, result=None):
    return SimpleNamespace(status=status, run_id="bp-offline", result_path=result,
                           report_paths=paths or {}, counts=counts or {}, message_zh=message)


def _saved(root, env_id):
    folder = root / "bestpractice" / env_id / "示例客户虚拟化巡检（最佳实践）"
    folder.mkdir(parents=True, exist_ok=True)
    html, word = folder / "index.html", folder / "示例报告.docx"
    html.write_text("<p>Offline test fixture</p>", encoding="utf-8")
    word.write_bytes(b"offline placeholder")
    counts = {
        "checked": 10, "passed": 6, "failed": 3, "not_applicable": 1, "unavailable": 1,
        "by_level": {"P1": 1, "P2": 1, "P3": 1},
        "by_category": {
            "network": {"checked": 4, "failed": 2}, "host": {"checked": 2, "failed": 1},
            "cluster": {"checked": 1, "failed": 0}, "storage": {"checked": 1, "failed": 0},
            "vm": {"checked": 1, "failed": 0}, "vcenter": {"checked": 1, "failed": 0},
            "vsan": {"checked": 0, "failed": 0},
        },
    }
    cases = [
        ("network", "网络", [
            ("管理网络上联冗余不足", "failed", "P2", 2),
            ("上联网卡速率不一致", "failed", "P3", 1),
            ("VMkernel 与交换机 MTU 一致", "passed", None, 4),
            ("iSCSI 端口绑定配置", "unavailable", None, None),
        ]),
        ("host", "主机", [("数据存储访问不可用", "failed", "P1", 1)]),
        ("vsan", "vSAN", [("vSAN 网络配置", "not_applicable", None, 0)]),
    ]
    payload = {
        "schema_version": "bp-1",
        "meta": {"run_id": "bp-offline", "environment_name": "生产环境（离线示例）",
                 "report_name": folder.name, "collected_at": "2026-11-30T08:30:00+08:00"},
        "inventory_overview": None, "summary": counts, "network_overview": None,
        "collection_notes": ["部分 iSCSI 配置未采集到"],
        "categories": [
            {"key": key, "name_zh": title, "items": [
                {"rule_id": "VSL-BP-001", "title_zh": title_zh, "status": status, "level": level,
                 "failed_count": quantity if status == "failed" else 0, "checked_count": quantity,
                 "objects": [{"object_name": "esxi-demo-01", "object_path": None, "observed": "1 条活动上联",
                              "detail_zh": "管理流量依赖同一条物理链路"}],
                 "check_zh": "检查主机管理网络的上联冗余",
                 "expected_zh": "至少 2 条上联", "advice_zh": "核对备用网卡和交换机端口",
                 "steps_zh": None, "references": []}
                for title_zh, status, level, quantity in items]}
            for key, title, items in cases
        ],
    }
    path = folder / "bestpractice_result.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    paths = {"HTML": html, "Word": word}
    record = dict(kind="bestpractice", environment_id=env_id, run_id="bp-offline", title=folder.name,
                  environment_name=payload["meta"]["environment_name"], status="部分完成", message_zh="部分配置无法读取。",
                  created_at="2026-11-30T08:30:00+08:00", formats={sup: str(x) for sup, x in paths.items()})
    manifest = folder / "desktop-task.json"
    manifest.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
    return path, paths, counts, record, manifest


def test_mode_and_last_result_survive_restart(workbench, profile):
    window, env = workbench
    service, _ = profile
    assert window._v5_type_cards[1].heading.text() == FAULT_INSPECTION
    window._v5_choose_type(1)
    assert window.deep_hosts.isVisible()
    window._v5_choose_type(2)
    panel = window._bp_panel
    assert panel.environment.currentData() == window.deep_environment.currentData() == env
    assert panel.start_button.isEnabled()
    assert not panel.password.isVisible() and not window.deep_hosts.isVisible()
    assert not window._deep_base.get("eligible")
    path, _, _, _, _ = _saved(service.load_config().report_output_dir, env)
    panel.settings.sync()
    second = MainWindow(service=service, auth_service=service.theme_test_auth)
    try:
        show(second)
        assert second._v5_type == 2
        assert second._bp_panel.results.isHidden()
        second._v5_type_cards[2].previous_requested.emit()
        wait_for(lambda: second._bp_panel.result is not None)
        assert second._bp_panel.result[4] == path.parent
        assert second._bp_panel.report_buttons["Word"].isEnabled()
        second._v5_choose_type(1)
        assert second.deep_hosts.isVisible() and not second._bp_panel.isVisible()
    finally:
        second._begin_exit()
        wait_for_exit(second)


def test_credentials_completion_and_report_links(workbench, monkeypatch):
    window, env = workbench
    calls = []
    main_thread = threading.get_ident()

    def run(request, progress=None, cancel=None):
        calls.append((request.env_id, request.password, threading.get_ident()))
        if not request.password:
            return _outcome("needs_credentials", message="当前环境需要临时密码。")
        progress(25, "采集资产")
        path, paths, counts, _, _ = _saved(request.report_root, request.env_id)
        return _outcome("partial", message="部分配置无法读取。", paths=paths, result=path, counts=counts)

    _stub(monkeypatch, run)
    window._v5_choose_type(2)
    panel = window._bp_panel
    panel.start_button.click()
    wait_for(lambda: window._bp_worker is None)
    assert calls == [(env, None, calls[0][2])] and calls[0][2] != main_thread
    assert panel.password.isVisible() and not panel.start_button.isEnabled()
    panel.password.setText("ui-only-test-password")
    assert panel.start_button.isEnabled()
    panel.start_button.click()
    wait_for(lambda: window._bp_worker is None)
    assert calls[1][:2] == (env, "ui-only-test-password")
    assert panel.password.text() == "" and not panel.password.isVisible()
    assert "ui-only-test-password" not in window.service.config_path.read_text("utf-8")
    assert "ui-only-test-password" not in Path(panel.settings.fileName()).read_text("utf-8")
    assert panel.banner.message.text() == "部分配置无法读取。"
    assert panel.metrics["checked"].text() == "9"
    assert "rate" not in panel.metrics
    assert panel.table.topLevelItem(0).text(0) == "网络"
    assert panel.table.topLevelItem(0).childCount() == 2
    panel.show_all.setChecked(True)
    assert panel.table.topLevelItem(0).childCount() == 4

    def inspect_details(dialog):
        detail = dialog.findChild(QTextBrowser).toPlainText()
        assert "核对备用网卡和交换机端口" in detail and "VSL-BP-" not in detail
        objects = dialog.findChild(QTableWidget)
        assert objects.item(0, 0).text() == "esxi-demo-01"
        assert objects.item(0, 2).text() == "1 条活动上联"
        return 0

    monkeypatch.setattr(QDialog, "exec", inspect_details)
    panel.table.itemActivated.emit(panel.table.topLevelItem(0).child(0), 0)
    opened = []
    monkeypatch.setattr(window, "_open_path_safe", opened.append)
    for key in ("HTML", "Word", "folder"):
        assert panel.report_buttons[key].isEnabled()
        panel.report_buttons[key].click()
    assert [p.suffix for p in opened[:2]] == [".html", ".docx"]
    assert opened[0].parent == opened[1].parent == opened[2]


def test_stop_uses_cooperative_cancel_and_returns_to_idle(workbench, monkeypatch):
    window, _ = workbench
    stopped = threading.Event()

    def run(request, progress=None, cancel=None):
        progress(25, "正在读取网络配置")
        deadline = time.monotonic() + 5
        while not cancel() and time.monotonic() < deadline:
            time.sleep(.005)
        if cancel():
            stopped.set()
        return _outcome("cancelled", message="已停止。")

    _stub(monkeypatch, run)
    window._v5_choose_type(2)
    panel = window._bp_panel
    panel.start_button.click()
    wait_for(lambda: panel.progress.value() == 25)
    assert panel.stop_button.isVisible() and not panel.start_button.isEnabled()
    assert not window._deep_modes.isEnabled()
    assert window._bp_worker in window._active_workers()
    panel.stop_button.click()
    wait_for(lambda: window._bp_worker is None)
    assert stopped.is_set() and panel.start_button.isEnabled() and window._deep_modes.isEnabled()
    assert "已取消" in panel.banner.title.text()


def test_delivery_is_listed_and_both_formats_open(workbench, monkeypatch):
    window, env = workbench
    path, paths, _, record, manifest = _saved(window.service.load_config().report_output_dir, env)
    window.go_to_module("report_center")
    wait_for(lambda: window._report_scan_worker is None)
    window._report_metadata = {str(manifest): {"desktop_record": record, "desktop_formats": paths}}
    report = ReportCenterItem(None, paths["HTML"], path.parent, manifest, record["title"], "示例客户",
                              record["environment_name"], record["created_at"], None, {}, {}, [], "",
                              "部分完成", BEST_PRACTICE, str(path.parent))
    window._populate_reports([report])
    assert window.report_list.item(0, 1).text() == BEST_PRACTICE
    opened = []
    monkeypatch.setattr(window, "_open_path_safe", opened.append)
    window.report_word_button.click()
    window.open_selected_report_button.click()
    assert opened == [paths["Word"], paths["HTML"]]
    window.go_to_module("inspection_center")
    window._nov_inspection_tabs.setCurrentIndex(4)
    window._nov_fill_tasks()
    table = window._nov_tasks
    assert table.item(0, 1).text() == BEST_PRACTICE
    assert table.item(0, 3).text() == "部分完成"
    for entry in table.cellWidget(0, 6).menu().actions():
        entry.trigger()
    assert opened[-2:] == [paths["HTML"], paths["Word"]]


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_themes_and_small_window(workbench, monkeypatch, theme):
    from vstacklens.desktop.theme import apply_application_theme

    window, env = workbench
    app = QApplication.instance()
    apply_application_theme(app, theme)
    window._v5_choose_type(2)
    panel = window._bp_panel
    settle_qt(app)
    assert (window.width(), window.height()) == (1280, 720)
    assert window.rect().contains(panel.start_button.rect().translated(panel.start_button.mapTo(window, panel.start_button.rect().topLeft())))
    capture = os.environ.get("VSTACKLENS_BP_CAPTURE")
    if capture:
        assert window.grab().save(str(Path(capture) / f"{theme}-未开始.png"))

    def run(request, progress=None, cancel=None):
        path, paths, counts, _, _ = _saved(request.report_root, request.env_id)
        return _outcome("completed", message="已完成配置检查。", paths=paths, result=path, counts=counts)

    _stub(monkeypatch, run)
    panel.start_button.click()
    wait_for(lambda: window._bp_worker is None)
    wait_for_refresh(window, app)
    window.resize(1500, 1050)
    settle_qt(app)
    if capture:
        assert window.grab().save(str(Path(capture) / f"{theme}-完成.png"))
    window.resize(1280, 720)
    settle_qt(app)
    for button in panel.report_buttons.values():
        window._deep_page.ensureWidgetVisible(button)
        settle_qt(app)
        viewport = window._deep_page.viewport()
        bounds = button.rect().translated(button.mapTo(viewport, button.rect().topLeft()))
        assert viewport.rect().contains(bounds)



def test_hardening_is_reference_group_with_vm_counts(workbench):
    window, _ = workbench
    window._v5_choose_type(2)
    panel = window._bp_panel
    sample = Path(__file__).parent / "fixtures" / "bestpractice" / "sample_result.json"
    data = json.loads(sample.read_text("utf-8"))
    panel._render((data, {}, "completed", "离线示例", None))
    assert "rate" not in panel.metrics
    assert panel.failure_levels["P3"].text() == f'P3 {data["summary"]["by_level"]["P3"]}'
    assert "1 项不符合" in panel.category_totals["hardening"].text()
    panel.category_list.setCurrentItem(panel.category_totals["hardening"])
    group = panel.table.topLevelItem(panel.table.topLevelItemCount() - 1)
    assert group.text(0) == "安全加固（参考）" and group.childCount() == 1
    assert group.child(0).text(3) == "1 / 2"
