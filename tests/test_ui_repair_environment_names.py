from vstacklens.application.inspection_service import InspectionService
from vstacklens.application.report_names import archive_address, environment_display_name, freeze_identity
from vstacklens.db.connection import connect, init_db
from vstacklens.db.repositories import ensure_default_scope, insert_run


def test_display_name_distinguishes_alias_and_address():
    assert environment_display_name("生产", "vc.invalid") == "生产（vc.invalid）"
    assert environment_display_name("VC.INVALID", "vc.invalid") == "vc.invalid"
    assert environment_display_name("", "vc.invalid") == "vc.invalid"
    assert archive_address("2001:db8::2", 8443) == "[2001:db8::2]:8443"


def test_history_keeps_frozen_environment_label_after_archive_rename(tmp_path):
    db = tmp_path / "scope.db"
    init_db(db)
    with connect(db) as conn, conn:
        owner, site, env = ensure_default_scope(conn, "vc.invalid", port=8443)
        conn.execute("UPDATE vcenters SET name='生产' WHERE vcenter_id=?", (env,))
        run = insert_run(conn, owner, site, env, "manual")
        freeze_identity(conn, run, "客户")
        conn.execute("UPDATE vcenters SET name='新名称' WHERE vcenter_id=?", (env,))
    service = InspectionService(config_path=tmp_path / "config.json")
    task = service.list_report_history(db, environment_id=env, include_caliber=False)[0]
    assert task.environment_display_name == "生产（vc.invalid:8443）"
    assert task.run_id == run
