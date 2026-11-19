from copy import deepcopy

import pytest

from vstacklens.application.report_names import report_name
from vstacklens.reports.report_template import prepare_view, render_view


@pytest.mark.parametrize('kind', ['deep', 'compatibility'])
@pytest.mark.parametrize('field', ['banner', 'example'])
def test_banner_aliases_are_explicit_and_do_not_modify_business_input(kind, field):
    source = {'meta': {'title': report_name('', '离线', kind='deep'), field: '示例资料，供版式核对'},
              'findings': [], 'chains': [], 'hosts': [], 'items': [], 'devices': []}
    original = deepcopy(source)
    view = prepare_view(kind, source)
    assert view['meta']['banner'] == view['meta']['example'] == '示例资料，供版式核对'
    assert '示例资料，供版式核对' in render_view(kind, view)
    assert source == original


def test_real_reports_have_no_default_example_banner():
    view = prepare_view('deep', {'meta': {'title': report_name('', '离线', kind='deep')}, 'findings': [], 'chains': []})
    assert view['meta']['banner'] == view['meta']['example'] == ''
