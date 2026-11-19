from contextlib import closing
from vstacklens.application.home_view import build_home_view
from vstacklens.db.connection import connect, init_db
from vstacklens.db.repositories import ensure_default_scope, insert_run


def test_home_name_and_exact_run_owner(tmp_path):
    db = tmp_path / "scope.db"
    init_db(db)
    with closing(connect(db)) as conn, conn:
        a = ensure_default_scope(conn, "vc-a.invalid", customer_name="甲", port=8443)
        b = ensure_default_scope(conn, "vc-b.invalid", customer_name="乙")
        conn.execute("UPDATE vcenters SET name=? WHERE vcenter_id=?", ("生产", a[2]))
        # Commit the archives before asking the independent reader.
        conn.commit()
        empty = build_home_view(db, a[2])
        assert empty["environment_name"] == "生产（vc-a.invalid:8443）"
        assert not empty["has_data"]
        first = insert_run(conn, *a, "manual")
        newer = insert_run(conn, *b, "manual")
        conn.executemany(
            "UPDATE inspection_runs SET run_status='success', finished_at=? WHERE run_id=?",
            [("2026-09-01T00:00:00Z", first), ("2026-10-01T00:00:00Z", newer)],
        )
    values = {"service": object(), "caliber": {"categories": []}, "risk_trend": [], "evidence": []}
    result = build_home_view(db, run_id=first, **values)
    assert result["run_id"] == first and result["environment_id"] == a[2]
    assert result["environment_name"] == "生产（vc-a.invalid:8443）"
    assert build_home_view(db, run_id=newer, **values)["environment_name"] == "vc-b.invalid"
    assert not build_home_view(db, b[2], run_id=first, **values)["has_data"]
