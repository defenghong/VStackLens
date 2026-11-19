from types import SimpleNamespace as NS
from pathlib import Path

from PySide6.QtWidgets import QWidget, QVBoxLayout

from vstacklens.deep.desktop_accounts import account_key, credential_fingerprint, resolve_accounts
from vstacklens.desktop.november_deep import NovemberDeepMixin


class DeepHarness(NovemberDeepMixin, QWidget):
    def __init__(self, root):
        super().__init__()
        self._running = False
        self._environment_id = "fixture-env"
        self.service = NS(config_path=root / "config.json",
                          load_config=lambda: NS(report_output_dir=root / "reports"))
        box = QVBoxLayout(self)
        box.addWidget(self._new_deep_page())
        self.deep_environment.blockSignals(True)
        self.deep_environment.addItem("离线布局示例环境", "fixture-env")
        self.deep_environment.blockSignals(False)
        self._deep_base = {"eligible": True, "environment_id": "fixture-env", "standard_run_id": "fixture-run",
                           "environment_name": "离线布局示例环境", "host": "vc.invalid", "port": 443,
                           "timestamp": "2026-11-06T03:00:00Z", "vm_count": 134,
                           "hosts": [{"key": f"fixture-host-{i}", "host_id": f"fixture-host-{i}",
                                      "name": f"演示主机{i + 1}", "address": f"192.0.2.{60 + i}"} for i in range(5)]}
        self.deep_username.setText("离线示例账户")
        self.deep_password.setText("fixture-vcenter-private")
        self._deep_rebuild_hosts()
        self.resize(1380, 1020)

    def _scroll_page(self, page): return page
    def _prepare_table(self, table):
        from vstacklens.desktop.app import MainWindow
        MainWindow._prepare_table(self, table)
    def _inspection_is_running(self): return self._deep_worker is not None
    def _nov_standard_form_changed(self): pass
    def _update_global_run_chip(self): pass
    def _refresh_all_data(self): pass
    def _db_path(self): return self.service.config_path.with_suffix(".db")


def populate_accounts(page):
    page.deep_same_account.setChecked(True)
    page.deep_common_username.setText("统一示例账户")
    page.deep_common_password.setText("fixture-common-private")
    for index in (1, 3):
        host, user, password = page._deep_host_fields[index]
        page._deep_host_overrides[account_key(host)].setChecked(True)
        user.setText(f"例外示例账户{index}")
        password.setText(f"fixture-exception-{index}")


def install_results(page, failed_index=None):
    connections = {item.host_alias: item for item in page._deep_credentials()}
    for index, host in enumerate(page._deep_base["hosts"]):
        connection = connections[host["name"]]
        success = index != failed_index
        result = {"host_id": host["host_id"], "host": host["name"], "success": success,
                  "status": "success" if success else "invalid_credentials",
                  "label": "成功" if success else "用户名或密码错误",
                  "line_counts": {"vmkernel": 30000, "ha": 3000, "hostd": 20000, "vpxa": 10000}}
        page._deep_account_cache[account_key(host)] = {
            "fingerprint": credential_fingerprint(connection.username, connection.password), "result": result,
        }
    page.deep_test_progress.setText("已测5/5")
    page._deep_summary_changed()


def test_common_account_with_two_exceptions_generates_exact_per_host_accounts(qt_application_lifetime, tmp_path):
    page = DeepHarness(tmp_path)
    populate_accounts(page)
    connections = page._deep_credentials()
    assert len(connections) == 5 and page.deep_hosts.rowCount() == 5
    assert connections[0].username == "统一示例账户"
    assert connections[1].username == "例外示例账户1"
    assert connections[3].password == "fixture-exception-3"
    assert connections[4].password == "fixture-common-private"
    assert not hasattr(page, "deep_log_days")
    page.close()


def test_account_changes_clear_only_affected_preflight_results(qt_application_lifetime, tmp_path):
    page = DeepHarness(tmp_path)
    populate_accounts(page)
    install_results(page)
    assert page.deep_hosts.item(0, 3).text() == "成功"
    page.deep_common_password.setText("fixture-changed")
    assert page.deep_hosts.item(0, 3).text() == "未测试"
    assert page.deep_hosts.item(1, 3).text() == "成功"
    page._deep_host_fields[1][2].setText("fixture-row-changed")
    assert page.deep_hosts.item(1, 3).text() == "未测试"
    page.close()


def test_failed_preflight_requires_continue_or_return_without_collecting(qt_application_lifetime, tmp_path):
    page = DeepHarness(tmp_path)
    populate_accounts(page)
    install_results(page, failed_index=2)
    page._deep_prepare_start()
    assert not page.deep_failure_notice.isHidden()
    assert "1台主机" in page.deep_failure_text.text()
    assert page.deep_continue.text() == "继续" and page.deep_back.text() == "返回修改"
    page._deep_return_to_accounts()
    assert page.deep_failure_notice.isHidden() and page._deep_worker is None
    page.close()


def test_start_clears_all_password_widgets_without_losing_owned_request(qt_application_lifetime, tmp_path, monkeypatch):
    import vstacklens.desktop.november_deep as module
    class FakeWorker(module.DeepDesktopWorker):
        def start(self): self.started = True
    monkeypatch.setattr(module, "DeepDesktopWorker", FakeWorker)
    page = DeepHarness(tmp_path)
    populate_accounts(page)
    install_results(page)
    page._deep_launch()
    worker = page._deep_worker
    assert worker.started and len(worker.request.host_connections) == 5
    assert not page.deep_password.text() and not page.deep_common_password.text()
    assert all(not password.text() for _, _, password in page._deep_host_fields)
    worker.request.connection.password = ''
    for connection in worker.request.host_connections:
        connection.password = ''
    page._deep_finished()
    page.close()
