from copy import deepcopy
from pathlib import Path
import json

from test_deep_report_view import real_log_analysis
from vstacklens.deep.contracts import DeepDataset, DeepFinding, DeepReport
from vstacklens.reports.deep_view import build_deep_view
from vstacklens.reports.report_check import audit_view


def test_d04_old_dataset_without_raw_events_windows_or_policy_is_readable_and_reports_the_limits():
    dataset, analysis = real_log_analysis()
    old = dataset.model_dump(mode='json')
    old.pop('raw_events')
    old['manifest'].pop('time_windows')
    old['manifest'].pop('analysis_policy')
    restored = DeepDataset.model_validate(old)
    analysis.report.data_completeness = []
    analysis.report.standard_duplicate_summary = {}
    original = restored.model_dump()
    view = build_deep_view(analysis, restored)
    assert view['meta']['windowDays'] is None and view['meta']['windowStart'] == '资料不足'
    assert view['meta']['inspectedAt'] == '2026-11-05 13:10'
    assert view['chains'] == []
    assert '旧资料未提供完整覆盖证明' in str(view['environment']['sources'])
    assert '是否重复资料不足' in str(view['environment']['limitations'])
    assert restored.model_dump() == original and audit_view(view)['issues'] == []


def test_no_numeric_zero_is_invented_for_unrecorded_execution_counts():
    dataset, _ = real_log_analysis()
    view = build_deep_view(DeepReport(), dataset)
    assert view['statistics']['passed'] is None
    assert all(view['statistics'][key] is None for key in ['not_evaluated', 'insufficient', 'errors'])
    assert view['summary']['affectedDisplay'] == '' and not view['summary']['affectedKnown']
    assert view['summary']['maintenance']['value'] == '' and not view['summary']['maintenance']['known']


def test_missing_finding_priority_is_not_reinterpreted_by_the_schema_default():
    dataset, analysis = real_log_analysis()
    stored = analysis.report.findings[0].model_dump(mode='json')
    stored.pop('display_priority')
    old = DeepFinding.model_validate(stored)
    assert 'display_priority' not in old.model_fields_set
    report = DeepReport(findings=[old])
    view = build_deep_view(report, dataset)
    assert not view['findings'] and sum(view['statistics']['levels'].values()) == 0
    table = next(table for table in view['environment']['tables'] if table['title'] == '等级依据资料不足的原记录')
    assert table['rows'][0][1] == old.fact
    assert old.display_priority == 'P3'  # A model default is not collection-time evidence.


def test_invalid_window_never_changes_the_known_inspection_time_or_invents_thirty_days():
    dataset, analysis = real_log_analysis()
    dataset.manifest.time_windows = {'event': {'requested_days': 'unknown'}}
    view = build_deep_view(analysis, dataset)
    assert view['meta']['windowDays'] is None and view['meta']['windowStart'] == '资料不足'
    assert view['meta']['windowEnd'] == '2026-11-05' and view['meta']['title'].endswith('-20261105-1310')
