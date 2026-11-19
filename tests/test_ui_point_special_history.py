"""Focused interactions for the 2026-11-12 desktop special/history point fixes."""
from pathlib import Path
from types import SimpleNamespace
import pytest
from PySide6.QtWidgets import QLabel
from qt_refresh_utils import wait_for_refresh, wait_for_exit
from test_desktop_theme_switch import make_service, settle_qt
from vstacklens.desktop.app import MainWindow
from vstacklens.application import UpgradeCompatResult


@pytest.fixture
def point_window(tmp_path, qt_application_lifetime, monkeypatch):
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'local'))
    monkeypatch.setenv('APPDATA', str(tmp_path / 'roaming'))
    service = make_service(tmp_path / 'profile')
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    window._plan_timer.stop()
    window.show()
    wait_for_refresh(window, qt_application_lifetime)
    try:
        yield window
    finally:
        window._begin_exit()
        wait_for_exit(window, qt_application_lifetime)


def test_empty_history_is_unknown_and_missing_report_explains_disabled_action(point_window, tmp_path):
    w = point_window
    w.go_to_module('history_compare')
    settle_qt()
    w._nov_history_trends({'trends': [], 'trend_attention': [], 'forecasts': []})
    text = [item.text() for item in w.pages.currentWidget().findChildren(QLabel)]
    assert '历史数据不足，暂不能判断' in text
    assert '近两年没有需要注意的容量变化' not in text
    good = tmp_path / 'current.html'
    good.write_text('current', encoding='utf8')
    w._desktop_report_formats = {'before': {'HTML': tmp_path / 'missing.html'}, 'current': {'HTML': good}}
    comparison = SimpleNamespace(state='ready', baseline_run_id='before', comparison_run_id='current')
    result = SimpleNamespace(history_comparison=comparison, history_view={})
    w._nov_history_refresh(result)
    assert not w.history_baseline_report.isEnabled()
    assert w.history_comparison_report.isEnabled()
    assert '报告文件已不在原位置（可能被移动或删除）' in w._nov_history_file_notice.text()
    w._nov_history_trends({'trend_attention': [], 'forecasts': [{'forecast': {'days': None}}]})
    text = [item.text() for item in w.pages.currentWidget().findChildren(QLabel)]
    assert '近两年没有需要注意的容量变化' in text


def test_log_key_warning_and_model_outcome_come_from_the_current_config_and_saved_engine(point_window, tmp_path):
    w = point_window
    w.go_to_module('log_analysis')
    w.log_cloud_enabled_input.setChecked(True)
    settle_qt()
    w._nov_log_sync()
    assert w._nov_log_configuration_notice.isVisible()
    assert w._nov_log_configuration_notice.text() == '未配置模型密钥，本次只做离线分析'
    assert w.log_privacy_notice.isVisible()
    w.log_cloud_enabled_input.setChecked(False)
    w._nov_log_sync()
    assert not w._nov_log_configuration_notice.isVisible()
    outcome = SimpleNamespace(diagnosis={'diagnosis_engine': {}})
    assert w._nov_log_result_mode(outcome) == '本次只做离线分析，未使用模型'
    outcome.diagnosis['diagnosis_engine'] = {'api_call_attempted': True, 'fallback_reason': 'synthetic rejected'}
    assert w._nov_log_result_mode(outcome) == '模型调用未成功，本次只做离线分析'
    outcome.diagnosis['diagnosis_engine'] = {
        'model_used': True, 'api_response_received': True, 'model_quality': 'rejected',
    }
    assert w._nov_log_result_mode(outcome) == '模型返回内容未被采用，本次只做离线分析'
    outcome.diagnosis['diagnosis_engine']['model_quality'] = 'accepted'
    assert w._nov_log_result_mode(outcome) == '本次已使用大模型辅助分析'
    outcome.diagnosis['diagnosis_engine']['model_quality'] = 'downgraded'
    assert w._nov_log_result_mode(outcome) == '本次使用模型辅助粗排查，结论仍需核对'
    from vstacklens.application.log_analysis_service import LogAnalysisResult
    html, word = tmp_path / 'index.html', tmp_path / 'report.docx'
    html.write_text('synthetic report', encoding='utf8')
    word.write_bytes(b'synthetic report')
    result = LogAnalysisResult('synthetic-log', tmp_path, html, word, {}, [], diagnosis={})
    w._log_analysis_completed(result)
    settle_qt()
    w._nov_log_sync()
    assert w._nov_log_model_result.isVisible()
    assert w._nov_log_model_result.text() == '本次只做离线分析，未使用模型'
    result.diagnosis = {'diagnosis_engine': {'api_call_attempted': True, 'fallback_reason': 'fake endpoint'}}
    w._log_analysis_completed(result)
    settle_qt()
    w._nov_log_sync()
    assert w._nov_log_model_result.text() == '模型调用未成功，本次只做离线分析'


def test_upgrade_summary_keeps_excluded_devices_and_their_saved_reason(point_window, tmp_path):
    w = point_window
    w.go_to_module('upgrade_compat')
    reason = '磁盘不做驱动检查；所在主机未启用 vSAN'
    devices = [{'category': 'disk', 'object_name': f'磁盘{i}',
                'report_classification': {'code': 'X', 'note': reason}, 'matches': {}} for i in range(3)]
    result = UpgradeCompatResult('point', tmp_path, None, None,
        {'total': 59, 'passed': 14, 'failed': 8, 'unknown': 34, 'excluded': 3}, devices, [], {})
    w.current_upgrade_result = result
    w.upgrade_workspace.set_phase('completed')
    w._batch2_upgrade_results(result)
    w._nov_upgrade_sync()
    assert w._nov_upgrade_numbers['excluded'].text() == '3'
    assert sum(int(w._nov_upgrade_numbers[key].text()) for key in ('passed', 'failed', 'unknown', 'excluded')) == 59
    assert w._nov_upgrade_excluded_reason.text() == reason
    assert all(w._nov_upgrade_table.item(row, 2).text() == '不参与判断' for row in range(3))
    assert reason in w._nov_upgrade_table.item(0, 0).toolTip()


def test_report_type_filter_accepts_both_program_side_specialized_types(point_window):
    from vstacklens.application.inspection_service import ReportCenterItem
    w = point_window
    items = [ReportCenterItem(
        run_id=None, report_path=None, report_dir=Path('synthetic') / str(i), payload_path=None,
        title=kind, customer_name='模拟客户', site_name='隔离环境', assessment_time='2026-11-12T00:00:00Z',
        score=None, risk_summary={}, asset_summary={}, top_risks=[], history_summary='', status='文件缺失',
        report_type=kind, path_hint='',
    ) for i, kind in enumerate(('日志分析报告', '升级兼容性报告'), 1)]
    w._populate_reports(items)
    combo = w.report_filters['type']
    assert combo.findText('日志分析报告') >= 0 and combo.findText('升级兼容性报告') >= 0
    for kind in ('日志分析报告','升级兼容性报告'):
        combo.setCurrentText(kind)
        assert w.report_list.rowCount() == 1
        item = w._report_items[w.report_list.item(0, 0).data(256)]
        assert item.report_type == kind


def test_deep_estimates_remain_broad_and_current_stage_stays_readable(point_window, monkeypatch):
    w = point_window
    w.go_to_module('inspection_center')
    w._nov_inspection_tabs.setCurrentIndex(1)
    settle_qt()
    checks = [{'success': False} for _ in range(5)]
    monkeypatch.setattr(w, '_deep_current_checks', lambda: (checks, []))
    w._deep_progress_changed({'kind': 'estimate', 'estimate': {'estimated_seconds': 45}})
    assert '5 台主机' in w._deep_phase_label.text()
    assert '15～40 分钟' in w._deep_phase_label.text()
    assert '1分钟' not in w._deep_phase_label.text()
    w._deep_phase('读取环境日志')
    assert w._deep_phase_label.text() == '读取环境日志'
    assert w._deep_steps.phase == 1


def test_deep_environment_refresh_does_not_render_half_replaced_host_accounts(point_window, monkeypatch):
    import sys
    w = point_window
    errors = []
    monkeypatch.setattr(sys, "excepthook", lambda kind, value, trace: errors.append((kind, str(value))))
    w._deep_base = {
        "hosts": [{"name": "synthetic-host-1", "address": "192.0.2.71"},
                  {"name": "synthetic-host-2", "address": "192.0.2.72"}],
        "eligible": False,
    }
    w._deep_rebuild_hosts()
    w.deep_password.setText("synthetic-session-secret")
    result = SimpleNamespace(
        request=SimpleNamespace(environment_id=w._environment_id),
        home_view={"deep_base": {"hosts": [], "eligible": False}},
    )
    w._deep_refresh(result)
    assert not errors
    assert not w._deep_host_fields and w.deep_hosts.rowCount() == 0
    assert w.deep_password.text() == ""
    assert not w.deep_start.isEnabled()
