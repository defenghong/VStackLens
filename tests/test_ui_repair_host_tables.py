from types import SimpleNamespace

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHeaderView, QLabel, QTableWidget

from product_result_ui_helpers import settle
from qt_refresh_utils import wait_for_exit, wait_for_refresh
from test_desktop_theme_switch import make_service
from vstacklens.application.home_view import _home_sections, build_from_records
from vstacklens.desktop.app import MainWindow, configure_chinese_font
from vstacklens.desktop.november_lists import host_allocation


@pytest.fixture
def inspection_window(tmp_path, qt_application_lifetime):
    configure_chinese_font(qt_application_lifetime)
    service = make_service(tmp_path / "isolated")
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    window.resize(1165, 650)
    window.show()
    wait_for_refresh(window)
    try:
        yield window
    finally:
        window._begin_exit()
        wait_for_exit(window)


def test_host_memory_evidence_and_cluster_states_use_same_records(inspection_window):
    window = inspection_window
    host = {
        "object_key": "h1", "object_name": "host-01.example", "object_type": "HostSystem", "path": "/cluster/h1",
        "properties": {"cluster_name": "Cluster A", "host_memory_capacity_mb": 130847,
                       "host_vcpu_allocated": 281, "host_pcpu_count": 40, "host_vcpu_to_pcpu_ratio": 7.025,
                       "physical_nic_details": [{"device": "vmnic0", "actual_speed_mb": 1000}]},
    }
    cluster = {
        "object_key": "c1", "object_name": "Cluster A", "object_type": "ClusterComputeResource", "path": "/cluster",
        "properties": {"ha_enabled": False, "drs_enabled": True, "vsan_enabled": True},
    }
    rows = [cluster, host]
    neutral = _home_sections(build_from_records(rows))
    neutral.update(has_data=True, environment_name="无结论样本", timestamp="2026-11-04T00:00:00Z", run_id="no-caliber")
    window.home_page.set_model(neutral)
    settle()
    assert next(tag for tag in window.home_page.resource_card.findChildren(QLabel, "categoryTag")
                if tag.text() == "HA 未启用").property("severity") is None
    caliber = {"categories": [{"category_id": "CLUSTER-HA", "priority": "P2",
        "affected_objects": [{"object_type": "ClusterComputeResource", "object_key": "c1", "object_name": "Cluster A"}]}]}
    model = _home_sections(build_from_records(rows, caliber=caliber))
    model.update(has_data=True, environment_name="样本环境", timestamp="2026-11-04T00:00:00Z", run_id="sample")
    window._home_data = model
    window._asset_records = rows
    window.home_page.set_model(model)
    settle()
    home = window.home_page
    table = home.host_table
    assert table.item(1, 7).text() == "128 GB"
    assert home.identity_right.x() == 0
    assert home.identity_right.width() == home.identity_right.sizeHint().width()
    tags = {tag.text(): tag for tag in home.resource_card.findChildren(QLabel, "categoryTag")}
    assert {"vSAN", "HA 未启用", "DRS"} <= tags.keys()
    assert tags["HA 未启用"].property("severity") == "P2"

    window.go_to_module("asset_center")
    window._modern_asset_populate()
    settle()
    table = window.asset_table
    table.setCurrentCell(1, 0)
    settle()
    assert table.item(1, 0).data(Qt.UserRole)["object_key"] == "h1"
    labels = [label.text() for label in window._nov_asset_card.findChildren(QLabel)]
    assert "128 GB" in labels and "281 vCPU / 40 核，7.0:1" in labels
    assert not {"型号", "序列号", "BIOS", "CPU", "—", "资料不足"}.intersection(labels)
    nics = window._nov_asset_card.findChild(QTableWidget)
    assert nics.item(0, 1).text() == "1000 Mbps" and nics.isColumnHidden(2)

    for detail in (True, False):
        if not detail:
            window._close_modern_asset_detail()
        window._resize_batch_pages()
        settle()
        assert table.horizontalHeader().sectionResizeMode(0) == QHeaderView.Stretch
        assert table.horizontalHeader().sectionResizeMode(10) == QHeaderView.Stretch
        assert table.horizontalHeader().length() == table.viewport().width()
        assert table.horizontalScrollBar().maximum() == 0
    window._nov_asset_tabs.setCurrentIndex(2)
    settle()
    states = [(table.item(0, c).text(), table.cellWidget(0, c).property("status")) for c in (1, 2, 3)]
    assert states == [("未启用", "warning"), ("已启用", "success"), ("已启用", "success")]


def test_incomplete_host_does_not_invent_cpu_allocation():
    assert host_allocation({"host_pcpu_count": 40, "host_vcpu_allocated": 281}) is None
    assert host_allocation({"host_vcpu_to_pcpu_ratio": 7}) == "7.0:1"
    assert host_allocation({"host_vcpu_to_pcpu_ratio": 0}) == "0.0:1"


def test_failed_task_status_dot_and_label_fit_the_live_table(inspection_window):
    window = inspection_window
    window.go_to_module("inspection_center")
    window._nov_inspection_tabs.setCurrentIndex(4)
    window._nov_history_rows = [SimpleNamespace(
        run_id="sample-failure", run_status="failed", customer_caliber={}, customer_name="隔离样本", vcenter="sample",
        finished_at="2026-11-04T00:00:00Z", updated_at="", health_status="", connection_failed=True,
    )]
    window._nov_fill_tasks()
    settle()
    table = window._nov_tasks
    badge = table.cellWidget(0, 3)
    assert table.isVisible() and table.item(0, 3).text() == badge.text() == "连接失败"
    assert badge.property("status") == "failed"
    assert badge.width() >= badge.sizeHint().width()
    assert table.horizontalHeader().sectionResizeMode(2) == QHeaderView.Stretch
    assert table.horizontalScrollBar().maximum() == 0
