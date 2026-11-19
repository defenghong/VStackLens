import json

import pytest

from vstacklens.application.report_names import report_name
from vstacklens.reports.report_template import embedded_json, prepare_view, render_view, validate_view, write_view_report


@pytest.mark.parametrize('kind,fields', [('compatibility', ['hosts', 'items', 'devices']), ('deep', ['findings', 'chains'])])
def test_approved_template_has_one_offline_data_entry_and_no_demo_customer(kind, fields):
    view = {'meta': {'title': report_name('', '离线环境', kind='upgrade' if kind == 'compatibility' else 'deep')}}
    view.update({key: [] for key in fields})
    rendered = render_view(kind, view)
    assert '__REPORT_VIEW_JSON__' not in rendered
    assert '效果图演示数据' not in rendered and '示例客户' not in rendered and '192.0.2.111' not in rendered
    assert '<script src=' not in rendered and '<link rel="stylesheet"' not in rendered
    assert 'report-data' in rendered


def test_embedded_data_cannot_escape_the_json_script():
    value = {'text': '</script><script>alert(1)</script>&'}
    serialized = embedded_json(value)
    assert '<' not in serialized and '&' not in serialized
    assert json.loads(serialized) == value


def test_missing_or_ungraded_findings_are_not_silently_normalized():
    with pytest.raises(ValueError, match='冻结名称'):
        validate_view('deep', {'meta': {}})
    with pytest.raises(ValueError, match='资料不足'):
        validate_view('deep', {'meta': {'title': report_name('', '离线环境', kind='deep')},
                               'chains': [], 'findings': [{'level': None}]})


def test_saved_view_is_exact_and_secret_scan_remains_blocking(tmp_path):
    title = report_name('', '离线环境', kind='deep')
    view = {'meta': {'title': title}, 'findings': [], 'chains': []}
    path = write_view_report('deep', view, tmp_path / title)
    assert path.stem == title
    assert json.loads((path.parent / 'data/report_view.json').read_text('utf-8')) == prepare_view('deep', view)
    view['meta']['banner'] = 'fixture-private-secret-991'
    destination = tmp_path / 'blocked'
    with pytest.raises(Exception, match='敏感|sensitive|secret'):
        write_view_report('deep', view, destination, secrets=('fixture-private-secret-991',))
    assert not destination.exists()
