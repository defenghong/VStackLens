"""New names are portable and frozen; legacy identities remain immutable."""
from datetime import datetime
import json

import pytest

from vstacklens.application.inspection_runner import InspectionRunner, MockRunRequest
from vstacklens.application.report_names import freeze_identity, report_filename, report_name
from vstacklens.db.connection import connect, init_db


@pytest.mark.parametrize('kind,products,suffix', [
    ('standard', (), ''), ('standard', ('nsx', 'avi'), '（含NSX、AVI）'),
    ('deep', (), '（深度）'), ('upgrade', (), '（兼容性）'),
])
def test_portable_name_preserves_time_type_and_collision(kind, products, suffix):
    stamp = datetime(2026, 11, 5, 14, 30)
    name = report_name('客户/甲', '长环境:' * 40, kind=kind, products=products, now=stamp)
    second = report_name('客户/甲', '长环境:' * 40, kind=kind, products=products, now=stamp, existing=[name])
    assert len(name + '.docx') <= 120 and len(second + '.docx') <= 120
    assert name.startswith('客户-甲虚拟化巡检-') and name.endswith(suffix + '-20261105-1430')
    assert second.endswith('-2') and not any(c in name for c in '\\/:*?"<>|')
    assert report_filename(name, '.html') == name + '.html'


def test_existing_identity_and_artifacts_are_not_renamed(tmp_path):
    from vstacklens.db.repositories import ensure_default_scope, insert_run
    db = tmp_path / 'local.db'
    init_db(db)
    with connect(db) as conn, conn:
        customer, site, env = ensure_default_scope(conn, 'vc.invalid')
        run = insert_run(conn, customer, site, env, 'sample')
        original = {'version': 1, 'customer_name': '旧客户', 'environment_display_name': '旧环境',
                    'report_name': '旧界面名称', 'document_title': '旧打印标题'}
        conn.execute('UPDATE inspection_runs SET asset_summary_json=? WHERE run_id=?',
                     (json.dumps({'report_identity': original}), run))
        assert freeze_identity(conn, run, '新客户') == '旧界面名称'
        saved = json.loads(conn.execute('SELECT asset_summary_json FROM inspection_runs WHERE run_id=?', (run,)).fetchone()[0])
        assert saved['report_identity'] == original
    assert report_filename('旧打印标题', '.html') == 'index.html'


def test_runner_paths_share_the_frozen_identity(tmp_path):
    title = report_name('客户甲', '生产', now=datetime(2026, 11, 5, 14, 30))
    request = MockRunRequest(db_path=tmp_path / 'db', rulepack_path=tmp_path / 'rules',
        report_dir=tmp_path / 'vc_{run_id}', fixture_path=tmp_path / 'fixture.json',
        report_title=title, docx_out=tmp_path / 'vc_{run_id}/old.docx', pdf_out=tmp_path / 'vc_{run_id}/old.pdf')
    paths = InspectionRunner()._run_paths(request, 'stable-id')
    assert paths.report_dir == tmp_path / title
    assert paths.docx_out == paths.report_dir / (title + '.docx')
    assert paths.pdf_out == paths.report_dir / (title + '.pdf')
