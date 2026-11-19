from pathlib import Path
import sqlite3
from types import SimpleNamespace as NS

import pytest

from test_deep_report_view import real_log_analysis
from vstacklens.application.deep_desktop import _matching_standard_count, result_projection
from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.contracts import DeepEntity
from vstacklens.deep.history import DeepHistoryStore
from vstacklens.deep.service import DeepInspectionService


class FocusedAnalyzer:
    def analyze(self, dataset, **kwargs):
        rule = next(rule for rule in BUILTIN_DEEP_RULES if rule.rule_id == 'STO-LOG-001')
        return DeepAnalyzer().analyze(dataset, rules=(rule,), **kwargs)


def business_state(db):
    with sqlite3.connect(db) as conn:
        names = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'deep_%' ORDER BY name")]
        return {name: conn.execute(f'SELECT * FROM "{name}" ORDER BY rowid').fetchall() for name in names}


def test_d07_formal_service_creates_named_html_pdf_and_rejects_changed_duplicate_before_any_business_write(tmp_path):
    dataset, _ = real_log_analysis()
    service = DeepInspectionService(analyzer=FocusedAnalyzer())
    result = service._analyze_dataset_object(dataset, tmp_path / 'report')
    assert result.html_path.is_file() and result.pdf_path.is_file()
    assert result.html_path.stem == result.pdf_path.stem == result.report_dir.name
    assert set(result_projection(result)['formats']) == {'HTML', 'PDF'}
    assert result.docx_path is None and not list(tmp_path.rglob('*.docx'))
    db = tmp_path / 'deep-history.db'
    before = business_state(db)
    artifacts = {str(path): path.read_bytes() for path in tmp_path.rglob('*.html')}
    altered = dataset.model_copy(deep=True)
    metric = dataset.records[0].model_copy(deep=True)
    metric.record_id = 'another-object-metric'
    metric.kind = 'perf'
    metric.entity = DeepEntity(type='Datastore', stable_id='another-object', display_ref='另一个对象')
    metric.selector = {'metric_id': 'datastore.used_percent', 'rule_id': 'CAP-DEEP-001'}
    metric.value = 97
    altered.records.append(metric)
    with pytest.raises(ValueError):
        service._analyze_dataset_object(altered, tmp_path / 'second-report')
    assert business_state(db) == before
    assert {str(path): path.read_bytes() for path in tmp_path.rglob('*.html')} == artifacts


def test_pdf_failure_preserves_valid_html_and_never_offers_a_missing_file(tmp_path, monkeypatch):
    dataset, _ = real_log_analysis()
    monkeypatch.setattr('vstacklens.reports.deep_inspection.render_deep_pdf',
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError('离线 PDF 编译不可用')))
    result = DeepInspectionService(analyzer=FocusedAnalyzer())._analyze_dataset_object(dataset, tmp_path / 'report')
    projection = result_projection(result)
    assert result.html_path.is_file() and result.pdf_path is None
    assert '离线 PDF 编译不可用' in result.pdf_error
    assert set(projection['formats']) == {'HTML'} and projection['warnings']


def test_sensitive_deep_report_failure_rolls_back_the_history_transaction_and_publishes_nothing(tmp_path):
    dataset, _ = real_log_analysis()
    secret = 'offline-deep-session-secret-997'

    class UnsafeAnalyzer(FocusedAnalyzer):
        def analyze(self, *args, **kwargs):
            result = super().analyze(*args, **kwargs)
            result.report.findings[0].fact = secret
            return result
    db = tmp_path / 'deep-history.db'
    DeepHistoryStore(db)
    before = business_state(db)
    with pytest.raises(Exception, match='敏感|凭据'):
        DeepInspectionService(analyzer=UnsafeAnalyzer())._analyze_dataset_object(dataset, tmp_path / 'report', known_secrets=[secret])
    assert business_state(db) == before
    assert not list(tmp_path.rglob('*.html')) and not list(tmp_path.rglob('*.pdf'))


def test_standard_count_requires_the_same_local_day_and_a_recorded_caliber(tmp_path, monkeypatch):
    dataset, _ = real_log_analysis()
    calls = []
    monkeypatch.setattr('vstacklens.application.caliber_reader.load_run',
                        lambda db, run: calls.append((db, run)) or {'problem_count': 7})
    request = NS(db_path=tmp_path / 'isolated.db', standard_run_id='same-scope-standard')
    assert _matching_standard_count(request, {'timestamp': '2026-11-05T00:00:00Z'}, dataset) == 7
    assert len(calls) == 1
    assert _matching_standard_count(request, {'timestamp': '2026-11-04T00:00:00Z'}, dataset) is None
    assert len(calls) == 1
