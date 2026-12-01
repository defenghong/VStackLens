from pathlib import Path

from PySide6.QtWidgets import QDialog, QPushButton

from test_desktop_vmware_operations import wait_for, workspace
from qt_refresh_utils import wait_for_refresh
from vstacklens.application.ops_overview import recent_operations


def seed_operations(local_root, address, *, disk_origin="live"):
    """Write representative journals using the production repositories in isolation."""
    from vstacklens.disk_maintenance.executor.scenarios import fixture
    from vstacklens.disk_maintenance.executor.state import Run
    from vstacklens.disk_maintenance.planning.plan import Plan
    from vstacklens.disk_maintenance.store.repository import Repository as DiskRepository
    from vstacklens.vsan_expansion.fixtures import load_scene
    from vstacklens.vsan_expansion.store.repository import Repository, read_json, write_json

    root = Path(local_root) / "VStackLens"
    expansion = Repository(root / "vsan-expansion")
    snapshot = load_scene("standard")
    snapshot.origin.update(mode="live", vcenter=address)
    expansion_id = "fixture-expansion"
    path = expansion.save_execution_state(expansion_id, {
        "mode": "live", "simulation": False, "status": "completed", "baseline": snapshot.to_dict(),
        "plan": {"target": {"name": "样例集群"}, "new_host": "esxi-new.example.invalid"},
    })
    write_json(path, {**read_json(path), "saved_at": "2026-12-01T08:00:00+08:00"})
    expansion.record(expansion_id, "真实执行检查点", {"status": "completed"})

    disk = DiskRepository(root / "disk-maintenance")
    baseline = fixture("S-01")
    baseline.origin = disk_origin
    baseline.address = address
    baseline.cluster_name = "样例集群"
    baseline.hosts[0].name = "esxi-01.example.invalid"
    plan = Plan(baseline=baseline, scenario="S-01", host_id=baseline.hosts[0].id)
    run = Run.new(plan, "离线测试", "S-01")
    run.created_at = "2026-12-01T00:00:00Z"
    run.status = "uncertain"
    run.step = 10
    run.events = [{"at": "2026-12-01T00:05:00Z", "event": "等待现场核实"}]
    disk_path = disk.save_run(run)
    return expansion_id, run.id, path, disk_path


def test_read_operations_combines_journals_without_writes_or_cross_scope(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert recent_operations("vc.example.invalid") == []
    assert not (tmp_path / "VStackLens").exists()
    ex, disk, path, disk_path = seed_operations(tmp_path, "VC.Example.Invalid")
    (path.parent / "corrupt.json").write_text("{", encoding="utf-8")
    (disk_path.parent / ("b" * 32 + ".json")).write_text("[]", encoding="utf-8")
    before = {p: p.read_bytes() for p in tmp_path.rglob("*.json")}

    rows = recent_operations("https://vc.example.invalid:443/")
    assert [row.id for row in rows] == [disk, ex]
    assert rows[0].status == "待核实" and rows[0].progress.startswith("第 10 步")
    assert rows[1].status == "已完成" and rows[1].progress == "全部完成"
    assert recent_operations("vc.example.invalid:8443") == []
    assert recent_operations("other.example.invalid") == []
    assert {p: p.read_bytes() for p in tmp_path.rglob("*.json")} == before


def test_operations_ignores_simulations(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    ex, _, _, _ = seed_operations(tmp_path, "vc.example.invalid", disk_origin="simulation")
    assert [row.id for row in recent_operations("vc.example.invalid")] == [ex]


def test_catalog_loads_and_routes_records_before_opening_modules(workspace, tmp_path):
    app, window, page = workspace
    assert page._recent_card.isHidden() and page.panels == {}
    address = "catalog.example.invalid"
    expansion, disk, _, _ = seed_operations(tmp_path, address)
    db = window.service.load_config().db_path
    selected = window.service.save_environment_archive(db, name="本地测试", address=address, customer_name="离线")
    other = window.service.save_environment_archive(db, name="另一环境", address="other.example.invalid", customer_name="离线")
    window._refresh_all_data()
    wait_for_refresh(window, app)
    window._select_workbench_environment(selected)
    wait_for_refresh(window, app)
    wait_for(app, lambda: page._recent_table.rowCount() == 2)
    assert page._recent_card.isVisible() and page.panels == {}
    assert page._recent_table.item(0, 0).text() == "磁盘维护 · 换盘"

    cell = page._recent_table.cellWidget(0, 4)
    cell.findChild(QPushButton).click()
    panel = page.panels["disk_maintenance"]
    assert panel.record_id.text() == disk and panel.pages.currentIndex() == 1
    assert panel.engine is None and not panel.operation_active()
    dialog = next(view for view in page.findChildren(QDialog) if view.isVisible())
    assert dialog.windowTitle() == "运维记录"
    dialog.close()

    page.show_catalog()
    wait_for(app, lambda: page._recent_table.rowCount() == 2)
    page._recent_table.cellWidget(1, 4).findChild(QPushButton).click()
    from PySide6.QtWidgets import QComboBox
    panel = page.panels["vsan_expansion"]
    assert panel.navigation.currentItem().text().endswith("扩容记录")
    assert any(isinstance(combo.currentData(), dict) and combo.currentData().get("id") == expansion
               for combo in panel.scroll.widget().findChildren(QComboBox))
    assert not panel.operation_active()

    page.show_catalog()
    window._select_workbench_environment(other)
    wait_for_refresh(window, app)
    wait_for(app, lambda: not window._nov_read_workers)
    assert page._recent_table.rowCount() == 0 and page._recent_card.isHidden()
