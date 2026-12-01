"""Exercise the public bp-1 renderer with saved offline inputs."""
from copy import deepcopy
import json
from pathlib import Path

from docx import Document
import pytest

from vstacklens.reports.bestpractice_report import render_bestpractice_reports


FIXTURES = Path(__file__).parent / 'fixtures' / 'bestpractice'


def sample(name='sample_result.json'):
    return json.loads((FIXTURES / name).read_text('utf-8'))


def word_text(path):
    doc = Document(path)
    return '\n'.join(doc.element.body.xpath('.//w:t/text()'))


@pytest.mark.parametrize('name', ['sample_result.json', 'empty_result.json'])
def test_public_renderer_delivers_two_readable_formats_without_mutating_input(tmp_path, name):
    payload = sample(name)
    original = deepcopy(payload)
    outputs = render_bestpractice_reports(payload, tmp_path / 'reports')
    assert set(outputs) == {'HTML', 'Word'}
    assert outputs['HTML'].name == 'index.html'
    assert outputs['Word'].stem == payload['meta']['report_name']
    html, word = outputs['HTML'].read_text('utf-8'), word_text(outputs['Word'])
    for content in (html, word):
        assert 'VSL-BP-' not in content and 'P4' not in content
        assert 'VMware 最佳实践巡检报告' in content
        assert all(label in content for label in ('执行摘要', '附录 A 网络现状', '附录 B 参考依据', '附录 C 采集说明'))
    assert '<script src=' not in html and '<link rel=' not in html
    assert payload == original
    assert not list(tmp_path.rglob('*.pdf'))


def test_priority_statuses_long_appendix_and_missing_evidence_stay_consistent(tmp_path):
    paths = render_bestpractice_reports(sample(), tmp_path / 'reports')
    html, word = paths['HTML'].read_text('utf-8'), word_text(paths['Word'])
    for content in (html, word):
        assert '50.0%' in content and '全部符合' not in content
        assert '共 33 个，完整清单见附录 D' in content
        assert '业务虚拟机-33' in content and '读取 NTP 服务被拒绝' in content
        assert content.count('vSphere Networking 网络最佳实践') == 1
        assert content.index('网络检查结果') < content.index('主机检查结果') < content.index('vSAN检查结果')
    doc = Document(paths['Word'])
    title = next(p for p in doc.paragraphs if p.text == 'VMware 最佳实践巡检报告')
    assert title.style.name == 'Title'
    assert all(table.rows[0]._tr.xpath('./w:trPr/w:tblHeader') for table in doc.tables)
    assert any(len(table.rows) == 34 for table in doc.tables)
    assert any('vmk1' in cell.text for table in doc.tables for row in table.rows for cell in row.cells)


def test_zero_failures_claims_success_only_when_data_supports_it(tmp_path):
    normal = render_bestpractice_reports(sample('empty_result.json'), tmp_path / 'normal')
    assert '本次检查全部符合最佳实践要求' in word_text(normal['Word'])
    empty = render_bestpractice_reports({'schema_version': 'bp-1', 'summary': {'checked': 0, 'failed': 0}}, tmp_path / 'empty')
    assert '全部符合' not in word_text(empty['Word'])
    partial = sample('empty_result.json')
    partial['summary'].update(passed=7, unavailable=1)
    paths = render_bestpractice_reports(partial, tmp_path / 'partial')
    assert '仍有检查无法判断' in word_text(paths['Word'])


def test_null_payload_fields_generate_unknowns_without_exception(tmp_path):
    payload = {key: None for key in ('meta', 'summary', 'categories', 'network_overview', 'collection_notes', 'inventory_overview')}
    payload['schema_version'] = 'bp-1'
    paths = render_bestpractice_reports(payload, tmp_path / 'null')
    assert '未采集到' in word_text(paths['Word']) and '全部符合' not in word_text(paths['Word'])
    payload = sample()
    payload['network_overview'][0].update(switches=[{'teaming': None}], vmks=[{}], pnics=[{}])
    payload['categories'][0]['items'][0].update(steps_zh=None, objects=None, references=None)
    assert render_bestpractice_reports(payload, tmp_path / 'nested')['Word'].is_file()


def test_empty_observed_values_are_distinct_from_missing_in_both_formats(tmp_path):
    payload = sample()
    payload['categories'][0]['items'][0]['objects'][0]['observed'] = {
        '备用上联': [], '补充配置': {}, '固件版本': None,
    }
    paths = render_bestpractice_reports(payload, tmp_path / 'empty_values')
    for content in (paths['HTML'].read_text('utf-8'), word_text(paths['Word'])):
        assert '备用上联 = 无' in content and '补充配置 = 无' in content
        assert '固件版本 = 未采集到' in content
        assert '备用上联 = 未采集到' not in content


def test_html_escapes_objects_and_disallows_active_reference_urls(tmp_path):
    payload = sample()
    payload['meta']['customer_name'] = '<script>alert(1)</script>'
    payload['categories'][0]['items'][0]['references'] = [{'title': '链接', 'url': 'javascript:alert(1)'}]
    paths = render_bestpractice_reports(payload, tmp_path / 'escaped')
    html = paths['HTML'].read_text('utf-8')
    assert '<script>alert' not in html and '&lt;script&gt;' in html
    assert 'javascript:' not in html


def test_secrets_and_invalid_names_are_blocked_before_publication(tmp_path):
    payload = sample()
    payload['meta']['password'] = 'bp-offline-test-secret'
    with pytest.raises(ValueError, match='凭据'):
        render_bestpractice_reports(payload, tmp_path / 'secret')
    assert not (tmp_path / 'secret').exists()
    payload = sample()
    payload['meta']['report_name'] = '../escape'
    with pytest.raises(ValueError, match='名称'):
        render_bestpractice_reports(payload, tmp_path / 'bad')


def test_existing_deliveries_and_partial_render_failure_do_not_replace_files(tmp_path, monkeypatch):
    from vstacklens.reports import bestpractice_report as module

    folder = tmp_path / 'existing'
    folder.mkdir()
    (folder / 'index.html').write_text('previous-report', 'utf-8')
    outputs = render_bestpractice_reports(sample(), folder)
    assert (folder / 'index.html').read_text('utf-8') == 'previous-report'
    assert outputs['HTML'].parent != folder
    def fail(*args):
        raise RuntimeError('offline Word failure')
    monkeypatch.setattr(module, '_word', fail)
    with pytest.raises(RuntimeError, match='Word failure'):
        render_bestpractice_reports(sample(), tmp_path / 'failed')
    assert not (tmp_path / 'failed').exists()



def test_hardening_is_reference_in_both_report_formats(tmp_path):
    payload = sample()
    outputs = render_bestpractice_reports(payload, tmp_path / 'reference')
    for content in (outputs['HTML'].read_text('utf-8'), word_text(outputs['Word'])):
        assert content.index('vSAN检查结果') < content.index('安全加固（参考）', content.index('vSAN检查结果'))
        start = content.index('优先处理')
        end = content.index('网络检查结果', start)
        assert '限制虚拟机控制台连接数' not in content[start:end]
        assert '50.0%' in content and '参考加固虚拟机' in content
        assert '不作为配置错误' in content
