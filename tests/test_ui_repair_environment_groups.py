import sqlite3
from contextlib import closing

from vstacklens.application.environment_groups import read_environment_groups, select_environment_group


FIRST_UUID = "11111111-1111-1111-1111-111111111111"
SECOND_UUID = "22222222-2222-2222-2222-222222222222"


def seed(path, first_key, second_key):
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.executescript("""
            CREATE TABLE vcenters(vcenter_id,name,host,port,status,created_at,updated_at);
            CREATE TABLE inspection_runs(run_id,vcenter_id,finished_at,updated_at,created_at);
            CREATE TABLE inventory_objects(run_id,object_type,object_key);
            INSERT INTO vcenters VALUES('a','旧档案','VC.invalid',443,'active','2026-08-01','2026-08-01');
            INSERT INTO vcenters VALUES('b','生产','vc.invalid',443,'active','2026-10-01','2026-10-01');
            INSERT INTO vcenters VALUES('c','其他端口','vc.invalid',8443,'active','2026-10-01','2026-10-01');
            INSERT INTO inspection_runs VALUES('old','a','2026-08-10',NULL,'2026-08-10');
            INSERT INTO inspection_runs VALUES('new','b','2026-10-07',NULL,'2026-10-07');
            INSERT INTO inspection_runs VALUES('failed','b',NULL,'2026-11-01','2026-11-01');
        """)
        conn.executemany(
            "INSERT INTO inventory_objects VALUES(?,'vCenter',?)", [("old", first_key), ("new", second_key)]
        )


def test_address_port_and_uuid_define_browse_group_without_moving_tasks(tmp_path):
    db = tmp_path / "groups.db"
    seed(db, "vc.invalid", FIRST_UUID)
    groups = read_environment_groups(db)
    assert len(groups) == 2
    group = select_environment_group(groups, environment_id="a")
    assert group.representative_id == "b"
    assert group.display_name == "生产（vc.invalid）"
    assert group.member_ids == ("a", "b")
    assert group.run_ids == ("failed", "new", "old")
    assert groups[0] == group
    clause, values = group.sql_filter("run_id")
    with closing(sqlite3.connect(db)) as conn:
        assert set(conn.execute("SELECT run_id,vcenter_id FROM inspection_runs WHERE " + clause, values)) == {
            ("old", "a"), ("new", "b"), ("failed", "b"),
        }


def test_conflicting_instances_split_even_with_one_archive_and_never_duplicate_unknowns(tmp_path):
    db = tmp_path / "replacement.db"
    seed(db, FIRST_UUID, SECOND_UUID)
    groups = read_environment_groups(db)
    older = select_environment_group(groups, environment_id="a")
    current = select_environment_group(groups, environment_id="b")
    assert older.key != current.key and older.display_name.endswith("（08-10 起）")
    assert older.run_ids == ("old",) and current.run_ids == ("failed", "new")
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("UPDATE inspection_runs SET vcenter_id='b' WHERE run_id='old'")
    groups = read_environment_groups(db)
    old = next(group for group in groups if group.contains("old"))
    new = next(group for group in groups if group.contains("new"))
    assert old.key != new.key and old.representative_id == new.representative_id == "b"
    assert not old.contains("failed") and not new.contains("failed")
    assert sum(group.contains("failed") for group in groups) == 1
    assert select_environment_group(groups, group_key="missing") is None
