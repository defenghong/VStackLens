from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from test_ui_20261104_deep import request
from vstacklens.application import deep_desktop as desktop
from vstacklens.deep.contracts import DeepDataset


@pytest.mark.parametrize('stopped,pdf,expected', [
    (False, True, '完成'), (False, False, '部分交付'),
    (True, True, '部分完成'), (True, False, '部分完成'),
])
def test_merged_collection_preserves_named_reports_and_independent_states(tmp_path, monkeypatch, stopped, pdf, expected):
    dataset = DeepDataset.from_json(Path(__file__).parent / 'fixtures/deep_dataset_trend.json')
    state = {'stopped': False}
    captured = {}

    class Collector:
        def collect(self, **kwargs):
            captured.update(kwargs)
            state['stopped'] = stopped
            return dataset

    class Service:
        def _analyze_dataset_object(self, value, folder, **kwargs):
            captured['report'] = kwargs
            folder.mkdir(parents=True)
            html = folder / (folder.name + '.html')
            html.write_text('离线报告', encoding='utf-8')
            output = folder / (folder.name + '.pdf') if pdf else None
            if output:
                output.write_bytes(b'%PDF-1.4\n% offline fixture')
            return NS(html_path=html, pdf_path=output, pdf_error=None if pdf else '离线PDF编译失败',
                      analysis=NS(rule_results=[], report=NS(findings=[])))

    monkeypatch.setattr(desktop, 'PyVmomiDeepCollector', lambda *args, **kwargs: Collector())
    monkeypatch.setattr(desktop, 'load_configured_model', lambda **kwargs: (None, 'not_enabled'))
    outcome = desktop.collect_structured(request(tmp_path), service=Service(), cancel_requested=lambda: state['stopped'])
    assert outcome['state'] == expected
    assert outcome['folder'].name.startswith('客户虚拟化巡检-同名环境（深度）-')
    assert outcome['folder'].name == captured['report']['report_title']
    assert 'standard_findings_count' in captured['report']
    assert captured['snapshot'].host_scope[0]['host_id'] == 'h'
    assert 'management_ips' in captured['snapshot'].host_scope[0]
    assert captured['policy'].log_collection_days is None
    assert (captured['policy'].direct_concurrency, captured['policy'].vcenter_concurrency) == (8, 4)
    if not pdf:
        assert '离线PDF编译失败' in outcome['projection']['warnings']


@pytest.mark.parametrize('failed_connection', [False, True])
def test_stopping_without_collected_data_remains_cancelled(tmp_path, monkeypatch, failed_connection):
    dataset = DeepDataset.from_json(Path(__file__).parent / 'fixtures/deep_dataset_trend.json')
    dataset.records.clear()
    dataset.collection_log = [{'action': 'connection', 'status': 'timeout'}] if failed_connection else []
    state = {'stopped': False}

    def collect(**kwargs):
        state['stopped'] = True
        return dataset

    monkeypatch.setattr(desktop, 'PyVmomiDeepCollector', lambda *args, **kwargs: NS(collect=collect))
    req = request(tmp_path)
    with pytest.raises(desktop.DeepDesktopCancelled):
        desktop.collect_structured(req, cancel_requested=lambda: state['stopped'])
    assert not req.report_root.exists()


@pytest.mark.parametrize('state,role,title', [
    ('完成', 'success', '深度巡检完成'),
    ('部分完成', 'border_strong', '已停止并生成部分报告'),
    ('部分交付', 'P2', '深度分析完成，交付待补齐'),
    ('连接失败', 'P1', '连接失败'),
])
def test_merged_desktop_banner_preserves_all_states_and_delivery_warnings(tmp_path, state, role, title):
    from test_deep_account_selection_ui import DeepHarness

    page = DeepHarness(tmp_path)
    page._deep_completed({'state': state, 'base': page._deep_base, 'folder': tmp_path,
                         'projection': {'formats': {}, 'rows': [], 'warnings': ['离线PDF编译失败']}})
    assert page._deep_banner.role == role
    assert page._deep_banner.title.text() == title
    assert '离线PDF编译失败' in page._deep_banner.message.text()
