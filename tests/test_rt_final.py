from contextlib import closing
import threading
import pytest

from test_stage4_scheduled_inspection import scheduled, authorize_due, Clock
from test_stage3_batch_inspection import setup
from test_log_analysis_service import _support_bundle_zip
from vstacklens.application.log_analysis_service import LogAnalysisService, LogAnalysisConfig, LogAnalysisCancelled
from vstacklens.db.connection import connect
from test_runtime_specialist_reports import specialist_library


def test_delete_revokes_grant_and_occurrences_preserves_completed_batch(scheduled):
    service, plan, _, _, settings, _, credentials, _ = scheduled
    trigger = authorize_due(scheduled)
    service.run_trigger(trigger)
    service.delete_plan(plan['schedule_id'], plan['revision'])
    assert not service.store.plans() and not service.store.occurrences()
    assert plan['schedule_id'] not in service._grants
    with closing(connect(settings.db_path)) as conn:
        assert conn.execute('SELECT COUNT(*) FROM standard_batches').fetchone()[0] == 1
    assert not service.store.claim(plan['schedule_id'], 'late')


def test_delete_rejects_missing_stale_running_and_shutdown(scheduled):
    service, plan, *_ = scheduled
    with pytest.raises(ValueError, match='不存在'):
        service.delete_plan('missing', 1)
    with pytest.raises(ValueError, match='修改'):
        service.delete_plan(plan['schedule_id'], 0)
    trigger = authorize_due(scheduled)
    with pytest.raises(ValueError, match='执行'):
        service.delete_plan(plan['schedule_id'], plan['revision'])
    service.run_trigger(trigger)
    service.stop()
    with pytest.raises(ValueError, match='退出'):
        service.delete_plan(plan['schedule_id'], plan['revision'])


@pytest.mark.parametrize('stage', ['started', 'reading_bundle', 'analyzing_logs', 'rendering_html', 'rendering_docx'])
def test_log_cancel_has_no_reports_and_persisted_cancelled(tmp_path, stage):
    bundle = _support_bundle_zip(tmp_path/'bundle.zip')
    cfg = LogAnalysisConfig(support_bundle_path=bundle, problem_description='网络故障', db_path=tmp_path/'data.db', report_output_dir=tmp_path/'reports')
    cancelled = threading.Event()
    def progress(event):
        if event.stage == stage:
            cancelled.set()
    service = LogAnalysisService()
    with pytest.raises(LogAnalysisCancelled):
        service.run(cfg, progress, cancelled.is_set)
    with closing(connect(cfg.db_path)) as conn:
        assert conn.execute('SELECT run_status FROM log_analysis_runs').fetchone()[0] == 'cancelled'
        assert conn.execute('SELECT COUNT(*) FROM log_analysis_reports').fetchone()[0] == 0
    assert not list(cfg.report_output_dir.rglob('*.docx'))
    assert not list(cfg.report_output_dir.rglob('index.html'))


def test_bundle_stream_cancel_is_not_swallowed():
    import io
    import vstacklens.application.log_analysis_service as module
    token = module._CANCEL_REQUESTED.set(lambda: True)
    try:
        with pytest.raises(LogAnalysisCancelled):
            LogAnalysisService()._copy_stream_with_limit(io.BytesIO(b'bytes'), io.BytesIO(), 100)
    finally:
        module._CANCEL_REQUESTED.reset(token)


def test_delete_waits_for_tick_snapshot_before_removal(scheduled):
    service, plan, *_ = scheduled
    entered, done = threading.Event(), threading.Event()
    errors = []
    def delete():
        entered.set()
        try:
            service.delete_plan(plan['schedule_id'], plan['revision'])
        except Exception as exc:
            errors.append(exc)
        finally:
            done.set()
    with service._tick_lock:
        worker = threading.Thread(target=delete)
        worker.start()
        assert entered.wait(2)
        assert not done.wait(.05)
        assert service.store.get(plan['schedule_id'])
    worker.join(5)
    assert done.is_set() and not errors and not service.store.plans()


@pytest.mark.parametrize('name', ['VStackLens-Log-Analysis-Report.docx', '日志分析报告-20261115-1700.docx'])
def test_report_center_opens_both_word_names(specialist_library, name):
    service, db, compat, _, _, paths, _ = specialist_library
    original = paths['Word']
    renamed = original.with_name(name)
    original.rename(renamed)
    with closing(connect(db)) as conn, conn:
        conn.execute('UPDATE log_analysis_reports SET file_path=? WHERE file_path=?', (str(renamed), str(original)))
    items = service.list_report_packages(db, compat_db_path=compat)
    item = next(i for i in items if i.specialist_run_id == 'log-one')
    assert item.available_formats['Word'] == renamed
    assert renamed.read_bytes() == b'offline report-center fixture'


def test_cancel_immediately_after_cloud_returns(tmp_path, monkeypatch):
    import vstacklens.application.log_analysis_service as module
    flag = threading.Event()
    def complete(client, prompt):
        flag.set()
        return None  # Cancellation must be observed before consuming response.
    monkeypatch.setattr(module.CloudModelClient, 'complete_json', complete)
    cfg = LogAnalysisConfig(support_bundle_path=_support_bundle_zip(tmp_path/'bundle.zip'),
        problem_description='网络丢包', db_path=tmp_path/'data.db', report_output_dir=tmp_path/'reports',
        cloud_assist_enabled=True, cloud_api_key='offline-test-key')
    with pytest.raises(LogAnalysisCancelled):
        LogAnalysisService().run(cfg, cancel_requested=flag.is_set)
    assert flag.is_set() and module._CANCEL_REQUESTED.get() is None
    with closing(connect(cfg.db_path)) as conn:
        assert conn.execute('SELECT run_status FROM log_analysis_runs').fetchone()[0] == 'cancelled'


def test_desktop_facade_forwards_cancellation_without_failure_log(tmp_path, caplog):
    from vstacklens.application.inspection_service import InspectionService
    class Stub:
        def run(self, config, progress_callback, cancel_requested):
            assert cancel_requested()
            raise LogAnalysisCancelled('日志分析已取消。')
    service = InspectionService(config_path=tmp_path/'config.json', log_analysis_service=Stub())
    cfg = LogAnalysisConfig(support_bundle_path=tmp_path/'offline.zip', problem_description='离线')
    with pytest.raises(LogAnalysisCancelled):
        service.run_log_analysis(cfg, cancel_requested=lambda: True)
    assert not [r for r in caplog.records if r.levelname == 'ERROR']


def test_version_matches_metadata_ui_and_installer():
    import tomllib
    from pathlib import Path
    from vstacklens import __version__
    from vstacklens.application.logging_config import APP_VERSION
    root = Path(__file__).parents[1]
    assert tomllib.loads((root/'pyproject.toml').read_text('utf-8'))['project']['version'] == __version__ == APP_VERSION == '0.3.6'
    assert '#define MyAppVersion "0.3.6"' in (root/'packaging/inno/vstacklens.iss').read_text('utf-8-sig')
