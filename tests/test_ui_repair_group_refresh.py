import json

import pytest

from vstacklens.application import home_cache
from vstacklens.application.desktop_deliveries import read_deliveries, write_delivery
from vstacklens.application.environment_groups import EnvironmentGroup, read_environment_groups
from vstacklens.application.home_view import build_home_view
from vstacklens.db.connection import connect, init_db
from test_history_compare import _add_run, _add_scope, _add_vcenter
from test_ui_repair_home_cache import model


def group(db, key, runs):
    return EnvironmentGroup(
        db.resolve(), key, "environment-a", ("environment-a",), tuple(runs), "测试环境", None, "", "",
    )


def test_grouped_home_uses_real_owner_when_representative_latest_task_failed(tmp_path):
    db = tmp_path / "isolated.db"
    init_db(db)
    with connect(db) as conn, conn:
        _add_scope(conn)
        archived = _add_vcenter(conn, "a.invalid")
        active = _add_vcenter(conn, "redirected.invalid")
        conn.execute("UPDATE vcenters SET host='a.invalid',name='当前档案' WHERE vcenter_id=?", (active,))
        _add_run(conn, "earlier", archived, "2026-08-10T00:00:00Z")
        _add_run(conn, "latest-failed", active, "2026-08-11T00:00:00Z", run_status="failed")
    selected = read_environment_groups(db)[0]
    assert selected.representative_id == active
    projection = build_home_view(
        db, active, run_id="earlier", caliber={"state": "legacy", "categories": []},
        evidence=[], risk_trend=[], environment_group=selected,
    )
    assert projection["environment_name"] == "当前档案（a.invalid）"
    assert projection["environment_id"] == active and projection["run_environment_id"] == archived
    assert projection["run_id"] == "earlier" and projection["latest"]["run_id"] == "latest-failed"
    assert [point["run_id"] for point in projection["trends"]] == ["earlier"]
    assert projection["trends"][0]["risk_counts"] is None
    with pytest.raises(ValueError, match="不属于所选环境组"):
        build_home_view(db, active, run_id="foreign", environment_group=selected)


def test_cache_separates_uuid_partitions_and_recovers_from_valid_but_damaged_json(tmp_path, monkeypatch):
    monkeypatch.setattr(home_cache, "app_data_dir", lambda: tmp_path / "profile")
    db = tmp_path / "isolated.db"
    value = model()
    value["group_key"] = "first"
    home_cache.store_home_cache(
        db, value, default_environment_id="environment-a", group_key="first", default_group_key="first",
    )
    assert home_cache.load_home_cache(db) == home_cache.home_payload(value)
    assert home_cache.load_home_cache(db, "environment-a", group_key="second") is None
    index_path = home_cache.cache_directory(db) / "index.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    path = index_path.parent / index["groups"]["first"]["file"]
    envelope = json.loads(path.read_text(encoding="utf-8"))
    envelope["model"]["kpis"][0]["value"] = 999
    path.write_text(json.dumps(envelope), encoding="utf-8")
    assert home_cache.load_home_cache(db) is None
    index["environments"] = []
    index_path.write_text(json.dumps(index), encoding="utf-8")
    home_cache.store_home_cache(
        db, value, default_environment_id="environment-a", group_key="first", default_group_key="first",
    )
    assert home_cache.load_home_cache(db) == home_cache.home_payload(value)


def test_manifest_needs_stable_member_and_standard_run_in_partition(tmp_path):
    db = tmp_path / "isolated.db"
    init_db(db)
    root = tmp_path / "reports"
    selection = group(db, "first", ["run-one"])
    for name, owner, run_id in [
        ("valid", "environment-a", "run-one"), ("other-partition", "environment-a", "run-two"),
        ("foreign-owner", "environment-b", "run-one"), ("missing-parent", "environment-a", None),
    ]:
        folder = root / name
        folder.mkdir(parents=True)
        html = folder / "index.html"
        html.write_text("fixture", encoding="utf-8")
        write_delivery(folder, {
            "kind": "deep", "environment_id": owner, "standard_run_id": run_id,
            "formats": {"HTML": str(html)}, "title": name,
        })
    items, _, records = read_deliveries(root, db, "environment-a", environment_group=selection)
    assert [item.title for item in items] == ["valid"]
    assert [entry["standard_run_id"] for entry in records] == ["run-one"]
