from datetime import datetime, timezone
import json

from vstacklens.application.report_names import freeze_identity, report_name, output_names
from vstacklens.db.connection import connect, init_db
from vstacklens.db.repositories import ensure_default_scope, insert_run


def test_orphaned_output_is_in_the_same_name_namespace_before_the_run_identity_is_frozen(tmp_path):
    db = tmp_path / 'isolated.db'
    init_db(db)
    stamp = datetime(2026, 11, 6, 11, 0, tzinfo=timezone.utc)
    title = report_name('离线客户', 'vc.example.invalid', now=stamp)
    root = tmp_path / 'reports'
    orphan = root / title
    orphan.mkdir(parents=True)
    (orphan / 'original.txt').write_text('保留原产物', 'utf-8')
    with connect(db) as conn, conn:
        customer, site, environment = ensure_default_scope(conn, 'vc.example.invalid', customer_name='离线客户')
        run_id = insert_run(conn, customer, site, environment, 'manual')
        conn.execute('UPDATE inspection_runs SET created_at=? WHERE run_id=?', (stamp.isoformat(), run_id))
        allocated = freeze_identity(conn, run_id, '离线客户', report_root=root)
        assert allocated == title + '-2'
        saved = json.loads(conn.execute('SELECT asset_summary_json FROM inspection_runs WHERE run_id=?', (run_id,)).fetchone()[0])
        assert saved['report_identity']['document_title'] == allocated
        assert freeze_identity(conn, run_id, '后改名称', report_root=root) == allocated
    assert (orphan / 'original.txt').read_text('utf-8') == '保留原产物'
    assert output_names(root) == {title}
